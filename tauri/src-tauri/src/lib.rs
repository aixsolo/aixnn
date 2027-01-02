//! Tauri boundary for the local security domain and an explicitly configured control plane.
mod account_session;
pub mod ai_share;
pub mod aix_control_mcp;
pub mod aix_control_sidecar;
pub(crate) mod child_process_guard;
#[cfg(target_os = "android")]
mod android_pty;
mod android_remote_control;
mod audio_playback;
mod build_identity;
pub(crate) mod clipboard;
mod connection_activity;
mod connection_auth;
mod connection_credentials;
mod connection_window;
mod control_plane_client;
mod credential_vault;
pub mod ctun;
mod debug;
pub mod desktop_control;
mod desktop_stream;
mod native_video;
#[cfg(windows)]
pub use native_video::benchmark as benchmark_video;
mod device_files;
mod device_information;
mod device_remarks;
pub mod direct_offer_agent;
mod domain;
mod embedded_sshd;
mod installation_identity;
#[cfg(target_os = "macos")]
mod mac_startup;
mod interactive_terminal;
mod lan_discovery;
#[allow(dead_code)]
mod local_config;
mod local_files;
mod local_state;
mod mcp;
mod mobile_updater;
pub mod network_proxy;
mod node_directory;
pub mod opaque_relay;
mod opaque_relay_ws;
mod outgoing_window;
pub mod port_forward;
mod quick_network_config;
mod remote_audio;
mod remote_camera;
mod remote_collaboration;
mod remote_host_control;
mod remote_mirror;
mod wireless_cast;
#[allow(dead_code)]
pub mod remote_usb;
mod remote_usb_helper;
mod remote_usb_import;
#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod remote_usb_libusb;
#[cfg(any(target_os = "macos", test))]
mod remote_usb_protocol;
#[cfg(any(target_os = "windows", test))]
#[allow(dead_code)]
mod remote_usb_windows;
mod remote_voice;
pub mod rendezvous_ctun;
pub mod session;
mod shared_files;
#[allow(dead_code, clippy::needless_return)]
mod ssh_bootstrap;
pub mod ssh_ctun;
#[allow(dead_code)]
mod ssh_key_manager;
mod ssh_proxy;
mod ssh_session;
pub mod ssh_tunnel;
mod stun_probe;
mod system_devices;
mod system_proxy;
mod tls;
mod tool_response;
pub(crate) mod turn;
mod usb;
mod virtual_lan;
pub mod webssh_agent;
mod window_geometry;

/// Win32 `CREATE_NO_WINDOW` creation flag: prevents a GUI parent process from
/// allocating a visible console window when spawning console helpers on Windows.
#[cfg(any(windows, test))]
pub(crate) const WINDOWS_CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Configures a background child `Command` so Windows never flashes a console
/// window (e.g. `adb.exe`, `powershell.exe`, `netsh.exe`, `ssh.exe`, `sc.exe`,
/// `ffmpeg.exe`) while keeping redirected stdio pipes intact.
pub(crate) fn configure_background_command(
    command: &mut std::process::Command,
) -> &mut std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(WINDOWS_CREATE_NO_WINDOW);
    }
    command
}

use chrono::{DateTime, Utc};
use control_plane_client::{
    ContactInvitationRequest, ContactUpdateRequest, ControlPlaneClient, ControlPlaneConfig,
    DirectEndpointReadinessState, GrantCreateRequest, Health, IssueRemoteSessionGrantRequest,
    LoginResult, RegistrationResult, RemoteAuditEvent, RemoteContact, RemoteContactInvitation,
    RemoteDevice, RemoteGrant, RemoteSessionGrantState, RemoteTemporaryAccess, SessionStatus,
    TemporaryAccessCreateRequest, TemporaryAccessCreated, TemporaryAccessVerification,
    TurnCredentialState,
};
use domain::{AccountId, Capability, DeviceId, DeviceStatus, LocalControlPlane, McpProfile, Role};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
#[cfg(desktop)]
use tauri::WindowEvent;
use tauri::{Emitter, Listener, Manager, State};

#[derive(Clone, Serialize)]
struct Snapshot {
    device_id: String,
    receive_enabled: bool,
    connection_methods: connection_auth::ConnectionMethods,
    unattended_access_enabled: bool,
    connection_mode: String,
    audit_events: usize,
    device_status: DeviceStatus,
}
#[derive(Clone, Deserialize)]
struct DeviceLifecycleRequest {
    status: DeviceStatus,
    locally_confirmed: bool,
}
#[derive(Clone, Serialize)]
struct EndpointCleanupStatus {
    remote_cleanup_pending: bool,
}
#[derive(Clone, Deserialize)]
struct GrantRequest {
    issuer_account_id: String,
    subject_account_id: String,
    capabilities: Vec<Capability>,
    requires_local_confirmation: bool,
    #[serde(default)]
    starts_at: Option<DateTime<Utc>>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    max_uses: Option<u32>,
}
#[derive(Clone, Deserialize)]
struct AuthorizationRequest {
    account_id: String,
    capability: Capability,
    locally_confirmed: bool,
}
#[derive(Clone, Deserialize)]
struct McpProfileRequest {
    id: String,
    account_id: String,
    device_id: String,
    grant_id: String,
    target_os_user: String,
    host_alias: String,
    scope: Vec<Capability>,
    expires_at: DateTime<Utc>,
}
#[derive(Clone, Deserialize)]
struct QuickNetworkConfigImportRequest {
    serialized: String,
    locally_confirmed: bool,
}
#[derive(Clone, Deserialize)]
struct NodeDirectoryAddRequest {
    entry: node_directory::NodeEntry,
    locally_confirmed: bool,
}
#[derive(Clone, Deserialize)]
struct NodeDirectoryRemoveRequest {
    id: String,
    locally_confirmed: bool,
}
#[derive(Clone, Deserialize)]
struct SessionGrantRequest {
    access_grant_id: String,
    account_id: String,
    device_id: String,
    stream: session::StreamKind,
    nonce: String,
    ttl_seconds: i64,
    locally_confirmed: bool,
}
#[derive(Clone, Deserialize)]
struct SshSessionGrantRequest {
    access_grant_id: String,
    account_id: String,
    device_id: String,
    stream: session::StreamKind,
    capability: Capability,
    nonce: String,
    ttl_seconds: i64,
    locally_confirmed: bool,
}
#[derive(Clone, Deserialize)]
struct SshBootstrapPlanRequest {
    access_grant_id: String,
    account_id: String,
    device_id: String,
    locally_confirmed: bool,
}
#[derive(Clone, Deserialize)]
struct MacosSshBootstrapExecuteRequest {
    access_grant_id: String,
    account_id: String,
    device_id: String,
    /// Must be a fresh click on the target endpoint. A remote grant alone is
    /// deliberately insufficient to start a privileged system operation.
    locally_confirmed: bool,
    configuration_sha256: String,
}
#[derive(Clone, Deserialize)]
struct MacosSshBootstrapRollbackRequest {
    access_grant_id: String,
    account_id: String,
    device_id: String,
    locally_confirmed: bool,
    backup_path: String,
    /// Set true only when the execution result reported
    /// `previous_file_existed: false`; then only the fixed legacy-owned
    /// drop-in may be removed.
    remove_configuration: bool,
}
#[derive(Clone, Deserialize)]
struct NativeSshBootstrapExecuteRequest {
    access_grant_id: String,
    account_id: String,
    device_id: String,
    locally_confirmed: bool,
    configuration_sha256: String,
}
#[derive(Clone, Deserialize)]
struct NativeSshBootstrapRollbackRequest {
    access_grant_id: String,
    account_id: String,
    device_id: String,
    locally_confirmed: bool,
    backup_path: String,
    remove_configuration: bool,
    prior_service_state: String,
}
#[derive(Clone, Deserialize)]
struct PackageVerificationRequest {
    package_bytes: Vec<u8>,
    metadata: ssh_bootstrap::PackageIntegrityMetadata,
    detached_signature: Option<Vec<u8>>,
}
#[derive(Clone, Deserialize)]
struct ApplyManagedSshBlockRequest {
    /// Exact local path selected by the endpoint; no SSH path discovery is performed.
    config_path: String,
    profile: local_config::SshManagedProfile,
    /// Must be a fresh confirmation from this local endpoint.
    locally_confirmed: bool,
}
#[derive(Clone, Deserialize)]
struct TransferDeviceRequest {
    from_account_id: String,
    to_account_id: String,
    locally_confirmed: bool,
}
#[derive(Clone, Deserialize)]
struct UnbindDeviceRequest {
    owner_account_id: String,
    locally_confirmed: bool,
}
#[derive(Clone, Deserialize)]
struct UsbDiagnosticRequest {
    access_grant_id: String,
    account_id: String,
    device_id: String,
    locally_confirmed: bool,
    /// A bounded diagnostic deadline. No caller-provided command is accepted.
    timeout_ms: Option<u64>,
}
#[derive(Clone, Deserialize)]
struct UsbOperationRequest {
    access_grant_id: String,
    account_id: String,
    device_id: String,
    locally_confirmed: bool,
    operation_id: String,
}
#[derive(Clone, Deserialize)]
struct DebugExecuteRequest {
    access_grant_id: String,
    account_id: String,
    device_id: String,
    /// Each debug invocation requires a fresh approval on the endpoint.
    locally_confirmed: bool,
    /// Opaque handle minted by `list_debug_adb_targets`, not an ADB serial.
    target_handle: String,
    action: debug::DebugAction,
    parameters: debug::DebugParameters,
    timeout_ms: Option<u64>,
}
#[derive(Clone, Deserialize)]
struct DebugOperationRequest {
    access_grant_id: String,
    account_id: String,
    device_id: String,
    locally_confirmed: bool,
    operation_id: String,
}
#[derive(Clone, Deserialize)]
struct SshTerminalRequest {
    access_grant_id: String,
    session_grant_id: String,
    session_nonce: String,
    account_id: String,
    device_id: String,
    locally_confirmed: bool,
    target: ssh_session::SshTarget,
    action: ssh_session::TerminalAction,
    timeout_ms: Option<u64>,
}
/// Development-only CTUN loopback probe. The caller supplies only its exact
/// authorization/session binding and one fixed diagnostic enum: no host,
/// port, shell text, certificate, relay, or arbitrary peer address can cross
/// the webview boundary.
#[cfg(debug_assertions)]
#[derive(Clone, Deserialize)]
struct DevCtunLoopbackSshRequest {
    access_grant_id: String,
    session_grant_id: String,
    session_nonce: String,
    account_id: String,
    device_id: String,
    locally_confirmed: bool,
    action: ssh_session::TerminalAction,
    timeout_ms: Option<u64>,
}
#[derive(Clone, Deserialize)]
struct SftpRequest {
    access_grant_id: String,
    session_grant_id: String,
    session_nonce: String,
    account_id: String,
    device_id: String,
    locally_confirmed: bool,
    target: ssh_session::SshTarget,
    operation: ssh_session::SftpOperation,
    remote_path: String,
    write_bytes: Option<Vec<u8>>,
    #[serde(default)]
    task_id: Option<String>,
    #[serde(default)]
    resume: bool,
    timeout_ms: Option<u64>,
}
#[derive(Clone, Deserialize)]
struct SshCancelRequest {
    access_grant_id: String,
    account_id: String,
    device_id: String,
    locally_confirmed: bool,
    capability: Capability,
    operation_id: String,
}
#[derive(Clone, Deserialize)]
struct DirectOfferAgentStartRequest {
    device_id: String,
}
#[derive(Clone, Deserialize)]
struct PortForwardDestinationRequest {
    account_id: String,
    locally_confirmed: bool,
    label: String,
    address: std::net::SocketAddr,
}
#[derive(Clone, Deserialize)]
struct PortForwardDestinationRemoveRequest {
    account_id: String,
    locally_confirmed: bool,
    label: String,
}
#[derive(Clone, Deserialize)]
struct PortForwardDestinationToggleRequest {
    account_id: String,
    locally_confirmed: bool,
    label: String,
    enabled: bool,
}
#[derive(Clone, Deserialize)]
struct DirectNetworkPolicyRequest {
    account_id: String,
    networks: Vec<String>,
    locally_confirmed: bool,
}
#[derive(Clone, Deserialize)]
struct ContactInvitationCommandRequest {
    invitee_account_id: String,
    expires_at: DateTime<Utc>,
    locally_confirmed: bool,
}
#[derive(Clone, Deserialize)]
struct ContactInvitationAcceptanceRequest {
    invitation_id: String,
    locally_confirmed: bool,
}
#[derive(Clone, Deserialize)]
struct ContactAccountCommandRequest {
    account_id: String,
    locally_confirmed: bool,
}
#[derive(Clone, Deserialize)]
struct ContactUpdateCommandRequest {
    account_id: String,
    note: Option<Option<String>>,
    group_name: Option<Option<String>>,
    locally_confirmed: bool,
}
struct AppState {
    control: Mutex<LocalControlPlane>,
    persistence: local_state::LocalStateStore,
    node_directory: node_directory::NodeDirectoryStore,
}

#[cfg(desktop)]
pub(crate) fn local_device_id(app: &tauri::AppHandle) -> Option<String> {
    app.try_state::<AppState>()
        .and_then(|state| state.control.lock().ok().map(|control| control.device.id.0.clone()))
}
#[derive(Default)]
struct SessionState(session::SessionGate);
#[derive(Clone, Default)]
struct ControlPlaneState(Arc<tokio::sync::Mutex<ControlPlaneClient>>);

#[derive(Default)]
struct EmbeddedSshRuntime {
    lan_stop: Option<tokio::sync::watch::Sender<bool>>,
    proxy_ipc: Option<ssh_proxy::SshProxyIpcServer>,
    control_plane_suffix: Arc<Mutex<String>>,
}
#[derive(Default)]
struct EmbeddedSshRuntimeState(tokio::sync::Mutex<EmbeddedSshRuntime>);

impl EmbeddedSshRuntimeState {
    fn update_control_plane_suffix(&self, base_url: &str) {
        if let Ok(guard) = self.0.try_lock() {
            if let Ok(mut suffix) = guard.control_plane_suffix.lock() {
                *suffix = ssh_proxy::control_plane_host_suffix(Some(base_url));
            }
        }
    }

    async fn stop(&self) {
        let mut guard = self.0.lock().await;
        if let Some(stop_tx) = guard.lan_stop.take() {
            let _ = stop_tx.send(true);
        }
        if let Some(mut proxy) = guard.proxy_ipc.take() {
            proxy.stop().await;
        }
    }
}

#[derive(Default)]
struct VirtualLanState(tokio::sync::Mutex<VirtualLanSession>);
#[derive(Default)]
struct VirtualLanSession {
    runtime: Option<virtual_lan::VirtualLanRuntime>,
    network_id: Option<String>,
    error: Option<String>,
}
#[derive(Serialize)]
struct VirtualLanUiStatus {
    running: bool,
    network_id: Option<String>,
    virtual_ip: Option<String>,
    interface_name: Option<String>,
    provider: Option<String>,
    error: Option<String>,
}
impl VirtualLanSession {
    fn status(&self) -> VirtualLanUiStatus {
        VirtualLanUiStatus {
            running: self
                .runtime
                .as_ref()
                .map(|runtime| !runtime.is_finished())
                .unwrap_or(false),
            network_id: self.network_id.clone(),
            virtual_ip: self
                .runtime
                .as_ref()
                .map(|runtime| runtime.status.virtual_ip.to_string()),
            interface_name: self
                .runtime
                .as_ref()
                .map(|runtime| runtime.status.interface_name.clone()),
            error: self.error.clone(),
            provider: self
                .runtime
                .as_ref()
                .map(|runtime| runtime.status.provider.to_owned()),
        }
    }
    async fn stop(&mut self) -> Result<(), String> {
        self.network_id = None;
        if let Some(runtime) = self.runtime.take() {
            if let Err(error) = runtime.stop().await {
                self.error = Some(error);
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct DirectOfferState(direct_offer_agent::DirectOfferAgent);
struct PublishedLocalEndpoint {
    device_id: String,
    service: Arc<direct_offer_agent::LocalEndpointService>,
    /// 记录发布本次端点时对应的已认证 WSS 信令代际号；由于控制面在 WSS 断线时会删除
    /// `device_endpoint_advertisements`，维护协程通过比对代际号在断线重连后立即重新发布。
    signal_generation: u64,
    /// LAN mDNS broadcaster; optional on mobile platforms where multicast sockets may be restricted.
    _lan_publisher: Option<lan_discovery::LanPublisher>,
}
#[derive(Default)]
struct LocalEndpointLifecycle {
    endpoint: Option<PublishedLocalEndpoint>,
    /// Replaced listeners kept alive briefly so an invitation discovered right
    /// before endpoint rotation can still finish its post-consent handshake.
    draining: Vec<Arc<direct_offer_agent::LocalEndpointService>>,
    /// The only retained cleanup state. It is a public device identifier;
    /// candidate, pin, and installation proof never leave Rust-only clients.
    pending_cleanup_device_id: Option<String>,
}
#[derive(Default)]
struct LocalEndpointState {
    lifecycle: Mutex<LocalEndpointLifecycle>,
    operation: tokio::sync::Mutex<()>,
}
struct RemoteCtunConnection {
    /// Native webview that owns this live handle; transfer and close check it atomically.
    owner_window: String,
    connection: ctun::CtunConnection,
    /// Serializes request/response pairs on one CTUN handle. Each QUIC
    /// stream is independent, but these fixed application protocols do not
    /// carry a caller-visible request id; concurrent readers could otherwise
    /// consume each other's response.
    request_lock: Arc<tokio::sync::Mutex<()>>,
    // One-way input uses its own ordered sender. It never reads a response.
    input_lock: Arc<tokio::sync::Mutex<u64>>,
    binding: ctun::GrantBinding,
    capability: String,
    expires_at: DateTime<Utc>,
    session: rendezvous_ctun::RendezvousCtunSession,
    /// Native-only discovery material retained for path re-nomination while
    /// this exact session grant remains active. It is never serialized.
    material: control_plane_client::DirectEndpointMaterial,
    /// Native-only TURN credentials, when this session was established over
    /// TURN. They are retained only until the remote CTUN handle is closed or
    /// expires, and are never exposed to the WebView.
    turn_credentials: Option<turn::TurnCredentials>,
    /// Temporary bearer retained only in native memory so explicit local
    /// close can revoke the matching temporary direct session.
    temporary_credential: Option<String>,
    connection_generation: u64,
    forward_hub: Arc<tokio::sync::Mutex<Option<network_proxy::ForwardHubHandle>>>,
}
#[derive(Default, Clone)]
struct RemoteCtunState(
    Arc<Mutex<HashMap<String, RemoteCtunConnection>>>,
    Arc<Mutex<Vec<ClosedRemoteCtun>>>,
);
#[derive(Clone, Serialize)]
struct RemoteCtunSessionState {
    id: String,
    state: &'static str,
    path_attempts: Vec<rendezvous_ctun::PathAttempt>,
}
#[derive(Deserialize)]
struct RemoteCtunTerminalRequest {
    ctun_id: String,
    action: ssh_session::TerminalAction,
}
#[derive(Deserialize)]
struct RemoteCtunDesktopFrameRequest {
    #[serde(default)]
    quality: Option<u8>,
    #[serde(default)]
    screenshot: bool,
    ctun_id: String,
    #[serde(default)]
    display_index: u32,
    #[serde(default)]
    max_width: Option<u16>,
    #[serde(default)]
    max_height: Option<u16>,
}
#[derive(Deserialize)]
struct RemoteCtunDesktopInputRequest {
    ctun_id: String,
    event: ctun::DesktopInputEvent,
    locally_confirmed: bool,
}
#[derive(Deserialize)]
struct RemoteCtunClipboardWriteRequest {
    ctun_id: String,
    text: String,
    locally_confirmed: bool,
}
#[derive(Serialize)]
struct RemoteDesktopFrame {
    #[serde(skip_serializing_if = "Option::is_none")]
    jpeg_base64: Option<String>,
    sequence: u64,
    captured_at_micros: u64,
    width: u32,
    height: u32,
    stride: u32,
    pixel_format: u8,
    pixels: Vec<u8>,
}
#[derive(Serialize)]
struct RemoteDisplayDescriptor {
    index: u32,
    width: u32,
    height: u32,
    origin_x: i32,
    origin_y: i32,
    input_width: u32,
    input_height: u32,
    primary: bool,
}
#[derive(Clone, Deserialize)]
struct RemoteCtunSftpRequest {
    ctun_id: String,
    action: ssh_session::SftpOperation,
    remote_path: String,
    write_bytes: Option<Vec<u8>>,
    #[serde(default)]
    task_id: Option<String>,
    #[serde(default)]
    resume: bool,
    locally_confirmed: bool,
}
#[derive(Deserialize)]
struct RemoteCtunForwardRequest {
    ctun_id: String,
    destination_label: String,
    #[serde(default)]
    local_port: Option<u16>,
}
#[derive(Deserialize)]
struct RemoteCtunForwardCancelRequest {
    forward_id: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoteNetworkProxyRequest {
    ctun_id: String,
    #[serde(default)]
    share_on_lan: bool,
    #[serde(default)]
    port: Option<u16>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoteNetworkProxyCancelRequest {
    proxy_id: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SystemProxyToggleRequest {
    proxy_id: String,
    enabled: bool,
}
#[derive(Serialize)]
struct RemoteNetworkProxyState {
    id: String,
    local_port: u16,
    username: &'static str,
    password: String,
    address: String,
    mode: &'static str,
}
#[derive(Serialize)]
struct RemoteCtunForwardState {
    id: String,
    local_port: u16,
    state: &'static str,
}
struct ActiveRemoteForward {
    ctun_id: String,
    cancel: tokio::sync::watch::Sender<bool>,
    network_proxy: Option<(String, u16, system_proxy::SystemProxyManager)>,
    listener_active: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
#[derive(Default, Clone)]
struct RemoteForwardState(Arc<Mutex<HashMap<String, ActiveRemoteForward>>>);
#[derive(Default)]
struct SystemProxyState(system_proxy::SystemProxyManager);
#[derive(Default)]
struct UsbState(usb::UsbManager);
#[derive(Default)]
struct DebugState(debug::DebugManager);
#[derive(Default)]
struct SshState(std::sync::Arc<ssh_session::SshManager>);
fn lock(state: &AppState) -> Result<std::sync::MutexGuard<'_, LocalControlPlane>, String> {
    state
        .control
        .lock()
        .map_err(|_| "local state lock unavailable".into())
}
fn persist(state: &AppState, control: &LocalControlPlane) -> Result<(), String> {
    state
        .persistence
        .save(control)
        .map_err(|error| error.to_string())?;
    control.resident_disable_pending.set(false);
    control.resident_forward_disable_pending.set(false);
    control.resident_usb_disable_pending.set(false);
    Ok(())
}
fn rollback_receive_policy(state: &AppState) -> Result<(), String> {
    let mut control = lock(state)?;
    control.set_receive_enabled(false);
    persist(state, &control)
}

fn require_local_device_id(requested: &str, state: &AppState) -> Result<String, String> {
    let current = lock(state)?.device.id.0.clone();
    if requested.trim() != current {
        return Err("The requested device is not this installation".into());
    }
    Ok(current)
}

fn persist_managed_ssh_key_mutation(
    control: &LocalControlPlane,
    persistence: &local_state::LocalStateStore,
    mutation: &ssh_key_manager::KeyMutation,
) -> Result<(), String> {
    if mutation.lifecycle_record().is_none() {
        return persistence.save(control).map_err(|error| error.to_string());
    }
    persistence
        .save(control)
        .map_err(|error| error.to_string())?;
    let committed = mutation
        .policy_committed_record()
        .expect("lifecycle records always have a policy-committed form");
    persistence
        .mark_ssh_key_policy_committed(&committed)
        .map_err(|error| error.to_string())?;
    ssh_key_manager::finalize_lifecycle(&committed).map_err(|error| error.to_string())?;
    persistence
        .clear_ssh_key_lifecycle()
        .map_err(|error| error.to_string())
}

fn build_snapshot(s: &LocalControlPlane) -> Snapshot {
    Snapshot {
        device_id: s.device.id.0.clone(),
        receive_enabled: s.receive_enabled,
        connection_methods: s.connection_methods,
        unattended_access_enabled: s.unattended_access_enabled,
        connection_mode: "No active data path".into(),
        audit_events: s.audit.len(),
        device_status: s.device.status.clone(),
    }
}

#[tauri::command]
fn local_snapshot(state: State<'_, AppState>) -> Result<Snapshot, String> {
    let s = lock(&state)?;
    Ok(build_snapshot(&s))
}
#[tauri::command]
fn recent_audit(state: State<'_, AppState>) -> Result<Vec<domain::AuditEvent>, String> {
    Ok(lock(&state)?.audit.recent(8))
}
/// The UI reads its durable inventory on every refresh.  Returning this from
/// the policy boundary avoids reconstructing ownership from transient React
/// state after a desktop restart.
#[tauri::command]
fn local_accounts(state: State<'_, AppState>) -> Result<Vec<domain::Account>, String> {
    Ok(lock(&state)?.accounts())
}
#[tauri::command]
fn local_access_grants(state: State<'_, AppState>) -> Result<Vec<domain::AccessGrant>, String> {
    Ok(lock(&state)?.grants())
}
#[tauri::command]
fn local_device_owner(state: State<'_, AppState>) -> Result<Option<String>, String> {
    Ok(lock(&state)?
        .device
        .owner
        .as_ref()
        .map(|owner| owner.0.clone()))
}
#[tauri::command]
fn verify_audit_integrity(state: State<'_, AppState>) -> Result<bool, String> {
    Ok(lock(&state)?.audit.verify())
}
/// Returns a bounded metadata-only audit document after a second explicit
/// confirmation. The chain is checked before export; the action itself is
/// subsequently persisted as an audit event. No caller-controlled filesystem
/// path is accepted.
#[tauri::command]
fn export_local_audit(
    confirmation: String,
    state: State<'_, AppState>,
) -> Result<domain::AuditExport, String> {
    let mut control = lock(&state)?;
    let export = control
        .export_audit_metadata(&confirmation)
        .map_err(str::to_string)?;
    persist(&state, &control)?;
    Ok(export)
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SshResidentSettings {
    enabled: bool,
    can_enable: bool,
    disable_pending: bool,
}

async fn verified_resident_identity(
    client: &ControlPlaneClient,
    device: &str,
) -> Option<domain::ResidentSshPolicy> {
    let cfg = client.config();
    let owner = cfg.account_id.filter(|_| cfg.authenticated)?;
    client
        .owned_devices()
        .await
        .ok()?
        .into_iter()
        .any(|d| d.id == device && d.status == "active")
        .then(|| domain::ResidentSshPolicy {
            service: cfg.base_url,
            device: device.into(),
            owner,
        })
}

#[derive(Clone, Copy)]
enum ResidentSettingKind {
    Ssh,
    Forward,
    Usb,
}

async fn read_resident_settings(
    kind: ResidentSettingKind,
    state: &State<'_, AppState>,
    control_plane: &State<'_, ControlPlaneState>,
) -> Result<SshResidentSettings, String> {
    let id = lock(state)?.device.id.0.clone();
    let client = control_plane.0.lock().await;
    let identity = verified_resident_identity(&client, &id).await;
    let local = lock(state)?;
    let can_enable = identity.is_some()
        && local.device.id.0 == id
        && local.receive_enabled
        && local.connection_methods.security_code;
    let (enabled, disable_pending) = match kind {
        ResidentSettingKind::Ssh => (
            local.resident_ssh.is_some(),
            local.resident_disable_pending.get(),
        ),
        ResidentSettingKind::Forward => (
            local.resident_forward.is_some(),
            local.resident_forward_disable_pending.get(),
        ),
        ResidentSettingKind::Usb => (
            local.resident_usb.is_some(),
            local.resident_usb_disable_pending.get(),
        ),
    };
    Ok(SshResidentSettings {
        // Report the configured preference even offline; admission still checks the live identity.
        enabled,
        can_enable,
        disable_pending,
    })
}

async fn write_resident_enabled(
    kind: ResidentSettingKind,
    enabled: bool,
    window: &tauri::WebviewWindow,
    state: &State<'_, AppState>,
    control_plane: &State<'_, ControlPlaneState>,
    direct_offer: &State<'_, DirectOfferState>,
) -> Result<SshResidentSettings, String> {
    if window.label() != "main" {
        return Err("Resident settings require the local settings window".into());
    }
    let apply_agent = |policy: Option<domain::ResidentSshPolicy>| -> Result<(), String> {
        match kind {
            ResidentSettingKind::Ssh => direct_offer.0.set_ssh_resident_policy(policy),
            ResidentSettingKind::Forward => direct_offer.0.set_forward_resident_policy(policy),
            ResidentSettingKind::Usb => direct_offer.0.set_usb_resident_policy(policy),
        }
        .map_err(|e| e.to_string())
    };
    let set_local = |local: &mut domain::LocalControlPlane,
                     policy: Option<domain::ResidentSshPolicy>| {
        match kind {
            ResidentSettingKind::Ssh => local.set_resident_ssh(policy),
            ResidentSettingKind::Forward => local.set_resident_forward(policy),
            ResidentSettingKind::Usb => local.set_resident_usb(policy),
        }
    };
    if !enabled {
        {
            let mut local = lock(state)?;
            apply_agent(None)?;
            set_local(&mut local, None);
            persist(state, &local).map_err(|e| format!("Resident setting stopped for this run, but the disable was not saved; retry before restarting: {e}"))?;
        }
        return read_resident_settings(kind, state, control_plane).await;
    }
    let id = lock(state)?.device.id.0.clone();
    let client = control_plane.0.lock().await;
    let policy = verified_resident_identity(&client, &id)
        .await
        .ok_or("Authenticated device ownership is required")?;
    let mut local = lock(state)?;
    if local.device.id.0 != id
        || !local.receive_enabled
        || !local.connection_methods.security_code
    {
        return Err("Enable receiving and the security-code method first".into());
    }
    apply_agent(None)?;
    set_local(&mut local, Some(policy.clone()));
    if let Err(e) = persist(state, &local) {
        set_local(&mut local, None);
        return Err(e);
    }
    apply_agent(Some(policy))?;
    Ok(SshResidentSettings {
        enabled: true,
        can_enable: true,
        disable_pending: false,
    })
}

#[tauri::command]
async fn get_ssh_resident_settings(
    state: State<'_, AppState>,
    control_plane: State<'_, ControlPlaneState>,
) -> Result<SshResidentSettings, String> {
    read_resident_settings(ResidentSettingKind::Ssh, &state, &control_plane).await
}

#[tauri::command]
async fn set_ssh_resident_enabled(
    enabled: bool,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    control_plane: State<'_, ControlPlaneState>,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<SshResidentSettings, String> {
    write_resident_enabled(
        ResidentSettingKind::Ssh,
        enabled,
        &window,
        &state,
        &control_plane,
        &direct_offer,
    )
    .await
}

#[tauri::command]
async fn get_forward_resident_settings(
    state: State<'_, AppState>,
    control_plane: State<'_, ControlPlaneState>,
) -> Result<SshResidentSettings, String> {
    read_resident_settings(ResidentSettingKind::Forward, &state, &control_plane).await
}

#[tauri::command]
async fn set_forward_resident_enabled(
    enabled: bool,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    control_plane: State<'_, ControlPlaneState>,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<SshResidentSettings, String> {
    write_resident_enabled(
        ResidentSettingKind::Forward,
        enabled,
        &window,
        &state,
        &control_plane,
        &direct_offer,
    )
    .await
}

#[tauri::command]
async fn get_usb_resident_settings(
    state: State<'_, AppState>,
    control_plane: State<'_, ControlPlaneState>,
) -> Result<SshResidentSettings, String> {
    read_resident_settings(ResidentSettingKind::Usb, &state, &control_plane).await
}

#[tauri::command]
async fn set_usb_resident_enabled(
    enabled: bool,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    control_plane: State<'_, ControlPlaneState>,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<SshResidentSettings, String> {
    write_resident_enabled(
        ResidentSettingKind::Usb,
        enabled,
        &window,
        &state,
        &control_plane,
        &direct_offer,
    )
    .await
}

#[tauri::command]
fn set_device_connection_methods(
    methods: connection_auth::ConnectionMethods,
    state: State<'_, AppState>,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<(), String> {
    let mut local = lock(&state)?;
    let previous = local.connection_methods;
    if !methods.security_code {
        direct_offer
            .0
            .set_ssh_resident_policy(None)
            .map_err(|e| e.to_string())?;
        direct_offer
            .0
            .set_forward_resident_policy(None)
            .map_err(|e| e.to_string())?;
        direct_offer
            .0
            .set_usb_resident_policy(None)
            .map_err(|e| e.to_string())?;
        local.clear_resident_ssh();
        local.clear_resident_forward();
        local.clear_resident_usb();
    }
    local.connection_methods = methods;
    local.audit.append(
        "Device connection methods changed",
        "credential contents omitted",
    );
    if let Err(error) = persist(&state, &local) {
        // Do not grant a newly enabled method or roll back a deny while storage is unavailable.
        let restricted = connection_auth::ConnectionMethods {
            security_code: previous.security_code && methods.security_code,
            password: previous.password && methods.password,
            invitation: previous.invitation && methods.invitation,
        };
        local.connection_methods = restricted;
        direct_offer
            .0
            .set_connection_methods(restricted)
            .map_err(|e| e.to_string())?;
        return Err(format!("Connection restrictions applied for this run but not saved; retry before restarting: {error}"));
    }
    direct_offer
        .0
        .set_connection_methods(methods)
        .map_err(|error| error.to_string())
}
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn set_receive_enabled(
    enabled: bool,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    sessions: State<'_, SessionState>,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
    endpoint_state: State<'_, LocalEndpointState>,
    direct_offer: State<'_, DirectOfferState>,
    control_plane: State<'_, ControlPlaneState>,
    lan: State<'_, VirtualLanState>,
) -> Result<(), String> {
    let save_result = {
        let mut control = lock(&state)?;
        control.set_receive_enabled(enabled);
        if !enabled {
            direct_offer.0.stop().map_err(|e| e.to_string())?;
        }
        direct_offer
            .0
            .set_ssh_resident_policy(
                control
                    .resident_ssh
                    .clone()
                    .filter(|_| enabled && control.connection_methods.security_code),
            )
            .map_err(|e| e.to_string())?;
        direct_offer
            .0
            .set_forward_resident_policy(
                control
                    .resident_forward
                    .clone()
                    .filter(|_| enabled && control.connection_methods.security_code),
            )
            .map_err(|e| e.to_string())?;
        direct_offer
            .0
            .set_usb_resident_policy(
                control
                    .resident_usb
                    .clone()
                    .filter(|_| enabled && control.connection_methods.security_code),
            )
            .map_err(|e| e.to_string())?;
        direct_offer
            .0
            .set_connection_methods(control.connection_methods)
            .map_err(|e| e.to_string())?;
        direct_offer
            .0
            .set_unattended_access_enabled(control.unattended_access_enabled)
            .map_err(|e| e.to_string())?;
        let saved = persist(&state, &control);
        if enabled && saved.is_err() {
            control.set_receive_enabled(false);
            direct_offer.0.stop().map_err(|e| e.to_string())?;
        }
        saved
    };
    if enabled {
        save_result?;
        // Enabling the receive policy must also bring up the authenticated
        // signaling listener.  Otherwise the UI would report that manual
        // receiving is enabled while no target-side receiver was running.
        // Publishing the local data endpoint remains an explicit, separate
        // action because it also creates an SSH-backed listener and advertises
        // candidates.
        let agent_running = match direct_offer.0.status() {
            Ok(status) => status.running,
            Err(error) => {
                rollback_receive_policy(&state)?;
                return Err(error.to_string());
            }
        };
        if agent_running {
            return Ok(());
        }
        let device_id = match lock(&state) {
            Ok(control) => control.device.id.0.clone(),
            Err(error) => {
                rollback_receive_policy(&state)?;
                return Err(error);
            }
        };
        let credentials = match control_plane
            .0
            .lock()
            .await
            .device_wss_credentials(&device_id)
        {
            Ok(credentials) => credentials,
            Err(error) => {
                rollback_receive_policy(&state)?;
                return Err(error.to_string());
            }
        };
        let local = lock(&state)?;
        if !local.receive_enabled || local.device.id.0 != device_id {
            return Err("Incoming receive is paused or the device has changed".into());
        }
        let started = direct_offer.0.start(credentials);
        drop(local);
        if let Err(error) = started {
            rollback_receive_policy(&state)?;
            return Err(error.to_string());
        }
        return Ok(());
    }

    // Disabling manual receive is an active security operation, not a UI-only
    // preference. Close every derived local/remote data path, stop signaling,
    // withdraw the endpoint advertisement, and retain retry state if the
    // control plane is temporarily unavailable.
    let _ = lan.0.lock().await.stop().await;
    let _operation = endpoint_state.operation.lock().await;
    let closed_remote = teardown_native_sessions(&sessions, &remote_ctun, &forwards)?;
    let _ = stop_local_endpoint_transport(&endpoint_state)?;
    direct_offer.0.stop().map_err(|error| error.to_string())?;
    connection_window::sync_now(&app);
    let _ = revoke_closed_remote_sessions(&control_plane, &remote_ctun, closed_remote).await;
    if retry_pending_endpoint_cleanup(&control_plane, &endpoint_state)
        .await
        .is_err()
    {
        // The endpoint is already stopped locally; the pending cleanup marker
        // makes the next authenticated lifecycle operation retry withdrawal.
    }
    save_result.map_err(|e|format!("Receiving stopped for this run, but the disable was not saved; retry before restarting: {e}"))
}
#[tauri::command]
fn set_unattended_access_enabled(
    enabled: bool,
    locally_confirmed: bool,
    state: State<'_, AppState>,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<(), String> {
    if !locally_confirmed {
        return Err("Enabling unattended access requires local confirmation".into());
    }
    let mut control = lock(&state)?;
    control
        .set_unattended_access_enabled(enabled)
        .map_err(|error| error.to_string())?;
    persist(&state, &control)?;
    direct_offer
        .0
        .set_unattended_access_enabled(enabled)
        .map_err(|error| error.to_string())
}
#[tauri::command]
fn request_manual_connection(
    device_id: String,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let target = device_id.trim();
    if target.len() < 4
        || target.len() > 96
        || !target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return Err("Enter a valid Device ID or address".into());
    }
    let mut control = lock(&state)?;
    control.record_manual_request(target);
    persist(&state, &control)?;
    Ok("Connection request recorded. Target acceptance and an explicit scoped grant are required; no connection was opened.".into())
}

/// Reports the concrete CTUN boundary exposed by this desktop build.  Opening
/// a remote CTUN connection remains policy-gated by its caller; this command
/// does not mint grants or establish a network session.
#[tauri::command]
fn ctun_transport_status() -> &'static str {
    "QUIC/TLS 1.3 CTUN available: control, terminal, sftp, tcp-forward, bulk; no L3/VPN"
}

#[tauri::command]
fn create_local_account(
    display_name: String,
    role: Role,
    state: State<'_, AppState>,
) -> Result<domain::Account, String> {
    let name = display_name.trim();
    if name.is_empty() || name.len() > 80 {
        return Err("Display name must be 1-80 characters".into());
    }
    let mut control = lock(&state)?;
    let account = control.create_account(name, role);
    persist(&state, &control)?;
    Ok(account)
}
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn set_device_lifecycle(
    request: DeviceLifecycleRequest,
    state: State<'_, AppState>,
    sessions: State<'_, SessionState>,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
    endpoint_state: State<'_, LocalEndpointState>,
    direct_offer: State<'_, DirectOfferState>,
    control_plane: State<'_, ControlPlaneState>,
    lan: State<'_, VirtualLanState>,
) -> Result<EndpointCleanupStatus, String> {
    if !request.locally_confirmed {
        return Err("Local owner confirmation is required".into());
    }
    {
        let mut control = lock(&state)?;
        let revoked = control
            .transition_device_and_revoke(request.status.clone())
            .map_err(|e| e.to_string())?;
        for grant_id in &revoked {
            sessions.0.revoke_access_grant(grant_id);
        }
        persist(&state, &control)?;
    }
    if request.status == DeviceStatus::Active {
        return Ok(EndpointCleanupStatus {
            remote_cleanup_pending: false,
        });
    }
    let _ = lan.0.lock().await.stop().await;
    let _operation = endpoint_state.operation.lock().await;
    let closed_remote = teardown_native_sessions(&sessions, &remote_ctun, &forwards)?;
    let _ = stop_local_endpoint_transport(&endpoint_state)?;
    direct_offer.0.stop().map_err(|error| error.to_string())?;
    let direct_cleanup_pending =
        revoke_closed_remote_sessions(&control_plane, &remote_ctun, closed_remote).await;
    let remote_cleanup_pending = retry_pending_endpoint_cleanup(&control_plane, &endpoint_state)
        .await
        .is_err();
    Ok(EndpointCleanupStatus {
        remote_cleanup_pending: remote_cleanup_pending || direct_cleanup_pending,
    })
}
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn transfer_local_device(
    request: TransferDeviceRequest,
    state: State<'_, AppState>,
    sessions: State<'_, SessionState>,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
    endpoint_state: State<'_, LocalEndpointState>,
    direct_offer: State<'_, DirectOfferState>,
    control_plane: State<'_, ControlPlaneState>,
    lan: State<'_, VirtualLanState>,
) -> Result<EndpointCleanupStatus, String> {
    {
        let mut control = lock(&state)?;
        let revoked = control
            .transfer_device(
                &AccountId(request.from_account_id),
                &AccountId(request.to_account_id),
                request.locally_confirmed,
            )
            .map_err(|e| e.to_string())?;
        for grant_id in &revoked {
            sessions.0.revoke_access_grant(grant_id);
        }
        persist(&state, &control)?;
    }
    let _ = lan.0.lock().await.stop().await;
    let _operation = endpoint_state.operation.lock().await;
    let closed_remote = teardown_native_sessions(&sessions, &remote_ctun, &forwards)?;
    let _ = stop_local_endpoint_transport(&endpoint_state)?;
    direct_offer.0.stop().map_err(|error| error.to_string())?;
    let direct_cleanup_pending =
        revoke_closed_remote_sessions(&control_plane, &remote_ctun, closed_remote).await;
    let remote_cleanup_pending = retry_pending_endpoint_cleanup(&control_plane, &endpoint_state)
        .await
        .is_err();
    Ok(EndpointCleanupStatus {
        remote_cleanup_pending: remote_cleanup_pending || direct_cleanup_pending,
    })
}
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn unbind_local_device(
    request: UnbindDeviceRequest,
    state: State<'_, AppState>,
    sessions: State<'_, SessionState>,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
    endpoint_state: State<'_, LocalEndpointState>,
    direct_offer: State<'_, DirectOfferState>,
    control_plane: State<'_, ControlPlaneState>,
    lan: State<'_, VirtualLanState>,
) -> Result<EndpointCleanupStatus, String> {
    {
        let mut control = lock(&state)?;
        let revoked = control
            .unbind_device(
                &AccountId(request.owner_account_id),
                request.locally_confirmed,
            )
            .map_err(|e| e.to_string())?;
        for grant_id in &revoked {
            sessions.0.revoke_access_grant(grant_id);
        }
        persist(&state, &control)?;
    }
    let _ = lan.0.lock().await.stop().await;
    let _operation = endpoint_state.operation.lock().await;
    let closed_remote = teardown_native_sessions(&sessions, &remote_ctun, &forwards)?;
    let _ = stop_local_endpoint_transport(&endpoint_state)?;
    direct_offer.0.stop().map_err(|error| error.to_string())?;
    let direct_cleanup_pending =
        revoke_closed_remote_sessions(&control_plane, &remote_ctun, closed_remote).await;
    let remote_cleanup_pending = retry_pending_endpoint_cleanup(&control_plane, &endpoint_state)
        .await
        .is_err();
    Ok(EndpointCleanupStatus {
        remote_cleanup_pending: remote_cleanup_pending || direct_cleanup_pending,
    })
}
#[tauri::command]
fn issue_access_grant(
    request: GrantRequest,
    state: State<'_, AppState>,
) -> Result<domain::AccessGrant, String> {
    let mut control = lock(&state)?;
    let grant = control
        .issue_grant_scheduled(
            &AccountId(request.issuer_account_id),
            &AccountId(request.subject_account_id),
            request.capabilities,
            request.requires_local_confirmation,
            request.starts_at,
            request.expires_at,
            request.max_uses,
        )
        .map_err(|e| e.to_string())?;
    persist(&state, &control)?;
    Ok(grant)
}
#[tauri::command]
fn revoke_access_grant(
    issuer_account_id: String,
    grant_id: String,
    state: State<'_, AppState>,
    sessions: State<'_, SessionState>,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<(), String> {
    let mut control = lock(&state)?;
    control
        .revoke_grant(&AccountId(issuer_account_id), &grant_id)
        .map_err(|e| e.to_string())?;
    // This is synchronous cancellation: every active loopback stream derived
    // from this durable grant observes closure before another frame is sent.
    sessions.0.revoke_access_grant(&grant_id);
    direct_offer.0.revoke_access_grant(&grant_id);
    persist(&state, &control)?;
    Ok(())
}
#[tauri::command]
fn desktop_privacy_status() -> desktop_control::DesktopPrivacyStatus {
    desktop_control::privacy_status()
}

#[tauri::command]
fn set_viewer_fullscreen(
    window: tauri::WebviewWindow,
    enabled: bool,
    orientation: Option<String>,
) -> Result<(), String> {
    if window.label() != "main" {
        return Err("Remote viewer requires the main window".into());
    }
    #[cfg(target_os = "android")]
    android_remote_control::set_viewer_fullscreen(enabled, orientation.as_deref().unwrap_or("auto"));
    #[cfg(not(target_os = "android"))]
    let _ = (enabled, orientation);
    Ok(())
}

/// Triggers the Android MediaProjection consent prompt via the native Kotlin bridge.
#[tauri::command]
fn request_android_screen_capture() -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        android_remote_control::request_screen_capture();
        Ok(())
    }
    #[cfg(not(target_os = "android"))]
    {
        Err("Android screen capture is only available on Android".into())
    }
}

/// Stops the foreground Android MediaProjection screen capture service.
#[tauri::command]
fn stop_android_screen_capture() -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        android_remote_control::stop_screen_capture();
        Ok(())
    }
    #[cfg(not(target_os = "android"))]
    {
        Err("Android screen capture is only available on Android".into())
    }
}

/// Opens system Accessibility Settings so the user can authorize Aixnn touch/key input.
#[tauri::command]
fn open_android_accessibility_settings() -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        android_remote_control::open_accessibility_settings();
        Ok(())
    }
    #[cfg(not(target_os = "android"))]
    {
        Err("Android accessibility settings are only available on Android".into())
    }
}
/// Creates a short-lived, single-use session offer only after checking the
/// exact durable grant. It opens no production network transport.
#[tauri::command]
fn prepare_local_session_grant(
    request: SessionGrantRequest,
    state: State<'_, AppState>,
    sessions: State<'_, SessionState>,
) -> Result<session::SessionGrant, String> {
    if !(1..=3600).contains(&request.ttl_seconds) {
        return Err("Session grant lifetime must be between 1 and 3600 seconds".into());
    }
    let subject = AccountId(request.account_id);
    let device = DeviceId(request.device_id);
    let mut control = lock(&state)?;
    control
        .consume_exact_grant(
            &request.access_grant_id,
            &subject,
            &device,
            request.stream.capability(),
            request.locally_confirmed,
        )
        .map_err(|error| error.to_string())?;
    persist(&state, &control)?;
    sessions
        .0
        .mint(
            request.access_grant_id,
            subject,
            device,
            request.stream,
            request.nonce,
            chrono::Duration::seconds(request.ttl_seconds),
        )
        .map_err(|error| error.to_string())
}
/// Mints an SSH/SFTP-specific session offer after consuming the exact high
/// risk grant. Generic terminal/file-transfer grants cannot be substituted.
#[tauri::command]
fn prepare_ssh_session_grant(
    request: SshSessionGrantRequest,
    state: State<'_, AppState>,
    sessions: State<'_, SessionState>,
) -> Result<session::SessionGrant, String> {
    if !(1..=3600).contains(&request.ttl_seconds)
        || !matches!(
            (request.stream, &request.capability),
            (session::StreamKind::Terminal, Capability::SshTerminal)
                | (
                    session::StreamKind::Sftp,
                    Capability::SftpRead | Capability::SftpWrite
                )
        )
    {
        return Err("SSH session grant requires ssh_terminal, sftp_read, or sftp_write with its matching stream".into());
    }
    let subject = AccountId(request.account_id);
    let device = DeviceId(request.device_id);
    let mut control = lock(&state)?;
    control
        .consume_exact_grant(
            &request.access_grant_id,
            &subject,
            &device,
            request.capability,
            request.locally_confirmed,
        )
        .map_err(|error| error.to_string())?;
    persist(&state, &control)?;
    sessions
        .0
        .mint(
            request.access_grant_id,
            subject,
            device,
            request.stream,
            request.nonce,
            chrono::Duration::seconds(request.ttl_seconds),
        )
        .map_err(|error| error.to_string())
}
fn ssh_timeout(timeout_ms: Option<u64>) -> Result<std::time::Duration, String> {
    let milliseconds = timeout_ms.unwrap_or(15_000);
    if !(500..=60_000).contains(&milliseconds) {
        return Err("SSH operation timeout must be between 500 and 60000 ms".into());
    }
    Ok(std::time::Duration::from_millis(milliseconds))
}
fn authorize_ssh_grant(
    control: &mut LocalControlPlane,
    access_grant_id: &str,
    subject: &AccountId,
    device: &DeviceId,
    capability: Capability,
    locally_confirmed: bool,
) -> Result<(), String> {
    control
        .authorize_exact_grant(
            access_grant_id,
            subject,
            device,
            capability.clone(),
            locally_confirmed,
        )
        .map_err(|error| {
            control
                .audit
                .append("SSH/SFTP denied", format!("capability={capability:?}"));
            error.to_string()
        })
}
/// Runs one of three fixed diagnostic commands through the system OpenSSH
/// client. The webview cannot supply an executable, shell text, SSH key, or
/// passphrase; both a durable exact grant and its bound single-use session
/// grant must verify before a child process can start.
#[tauri::command]
fn run_controlled_ssh_command(
    request: SshTerminalRequest,
    state: State<'_, AppState>,
    sessions: State<'_, SessionState>,
    ssh: State<'_, SshState>,
) -> Result<ssh_session::SshCommandResult, String> {
    let timeout = ssh_timeout(request.timeout_ms)?;
    let subject = AccountId(request.account_id);
    let device = DeviceId(request.device_id);
    {
        let mut control = lock(&state)?;
        if let Err(error) = authorize_ssh_grant(
            &mut control,
            &request.access_grant_id,
            &subject,
            &device,
            Capability::SshTerminal,
            request.locally_confirmed,
        ) {
            persist(&state, &control)?;
            return Err(error);
        }
        persist(&state, &control)?;
    }
    let (session_id, _) = sessions
        .0
        .open_for_access_grant(
            &request.session_grant_id,
            &request.session_nonce,
            &subject,
            &device,
            session::StreamKind::Terminal,
            &request.access_grant_id,
        )
        .map_err(|error| error.to_string())?;
    let result = ssh_session::run_terminal(&ssh.0, &request.target, request.action, timeout)
        .map_err(|error| error.to_string());
    let _ = sessions.0.close(&session_id);
    let mut control = lock(&state)?;
    control.audit.append(
        "SSH terminal operation",
        "capability=ssh_terminal; content=omitted",
    );
    persist(&state, &control)?;
    result
}
/// Debug-build-only end-to-end CTUN wiring probe. It consumes the exact
/// single-use SSH terminal session grant before starting either endpoint. The
/// remote side is deliberately fixed to this machine's loopback sshd and the
/// current OS user; it is not a fallback remote connector and cannot be
/// pointed at arbitrary hosts from the webview.
#[cfg(debug_assertions)]
#[tauri::command]
async fn run_dev_ctun_loopback_ssh(
    request: DevCtunLoopbackSshRequest,
    state: State<'_, AppState>,
    sessions: State<'_, SessionState>,
    ssh: State<'_, SshState>,
) -> Result<ssh_session::SshCommandResult, String> {
    let timeout = ssh_timeout(request.timeout_ms)?;
    let subject = AccountId(request.account_id);
    let device = DeviceId(request.device_id);
    {
        let mut control = lock(&state)?;
        if let Err(error) = authorize_ssh_grant(
            &mut control,
            &request.access_grant_id,
            &subject,
            &device,
            Capability::SshTerminal,
            request.locally_confirmed,
        ) {
            persist(&state, &control)?;
            return Err(error);
        }
        persist(&state, &control)?;
    }
    let (session_id, _) = sessions
        .0
        .open_for_access_grant(
            &request.session_grant_id,
            &request.session_nonce,
            &subject,
            &device,
            session::StreamKind::Terminal,
            &request.access_grant_id,
        )
        .map_err(|error| error.to_string())?;
    let user = local_os_username()
        .map_err(|_| "Current OS user is unavailable for the loopback SSH probe".to_owned())?;
    if ssh_session::validate_target(&ssh_session::SshTarget {
        host: "127.0.0.1".into(),
        user: user.clone(),
        port: 22,
    })
    .is_err()
    {
        let _ = sessions.0.close(&session_id);
        return Err("Current OS user cannot be used as a loopback SSH target".into());
    }
    let result = ssh_ctun::dev_loopback_terminal(
        ctun::GrantBinding {
            session_grant_id: request.session_grant_id,
            access_grant_id: request.access_grant_id,
            nonce: request.session_nonce,
        },
        user,
        request.action,
        timeout,
        ssh.0.clone(),
    )
    .await
    .map_err(|error| error.to_string());
    let _ = sessions.0.close(&session_id);
    let mut control = lock(&state)?;
    control.audit.append(
        "CTUN SSH loopback diagnostic",
        "debug_build=true; target=loopback; content=omitted",
    );
    persist(&state, &control)?;
    result
}
/// Executes allowlisted SFTP list/read/write operations only. Remote paths
/// are constrained to the application's fixed managed roots and no file data,
/// endpoint, credential, or command output is ever copied into the audit log.
#[tauri::command]
fn run_allowlisted_sftp(
    request: SftpRequest,
    state: State<'_, AppState>,
    sessions: State<'_, SessionState>,
    ssh: State<'_, SshState>,
) -> Result<ssh_session::SftpResult, String> {
    let timeout = ssh_timeout(request.timeout_ms)?;
    let subject = AccountId(request.account_id);
    let device = DeviceId(request.device_id);
    let capability = match request.operation {
        ssh_session::SftpOperation::List | ssh_session::SftpOperation::Read => Capability::SftpRead,
        ssh_session::SftpOperation::Write => Capability::SftpWrite,
    };
    {
        let mut control = lock(&state)?;
        if let Err(error) = authorize_ssh_grant(
            &mut control,
            &request.access_grant_id,
            &subject,
            &device,
            capability.clone(),
            request.locally_confirmed,
        ) {
            persist(&state, &control)?;
            return Err(error);
        }
        persist(&state, &control)?;
    }
    let (session_id, _) = sessions
        .0
        .open_for_access_grant(
            &request.session_grant_id,
            &request.session_nonce,
            &subject,
            &device,
            session::StreamKind::Sftp,
            &request.access_grant_id,
        )
        .map_err(|error| error.to_string())?;
    let result = ssh_session::run_sftp_bound_task(
        &ssh.0,
        &request.target,
        request.operation,
        &request.remote_path,
        request.write_bytes.as_deref(),
        timeout,
        None,
        request.task_id.as_deref(),
        request.resume,
    )
    .map_err(|error| error.to_string());
    let _ = sessions.0.close(&session_id);
    let mut control = lock(&state)?;
    control.audit.append(
        "SFTP operation",
        format!("capability={capability:?}; content=omitted"),
    );
    persist(&state, &control)?;
    result
}
#[tauri::command]
fn cancel_ssh_operation(
    request: SshCancelRequest,
    state: State<'_, AppState>,
    ssh: State<'_, SshState>,
) -> Result<(), String> {
    if !matches!(
        request.capability,
        Capability::SshTerminal | Capability::SftpRead | Capability::SftpWrite
    ) {
        return Err("Cancellation capability must be SSH terminal or SFTP".into());
    }
    let subject = AccountId(request.account_id);
    let device = DeviceId(request.device_id);
    let mut control = lock(&state)?;
    if let Err(error) = authorize_ssh_grant(
        &mut control,
        &request.access_grant_id,
        &subject,
        &device,
        request.capability,
        request.locally_confirmed,
    ) {
        persist(&state, &control)?;
        return Err(error);
    }
    ssh.0
        .cancel(&request.operation_id)
        .map_err(|error| error.to_string())?;
    control
        .audit
        .append("SSH/SFTP operation cancelled", "content=omitted");
    persist(&state, &control)
}
#[tauri::command]
fn ssh_operation_status(
    request: SshCancelRequest,
    state: State<'_, AppState>,
    ssh: State<'_, SshState>,
) -> Result<ssh_session::OperationProgress, String> {
    if !matches!(
        request.capability,
        Capability::SshTerminal | Capability::SftpRead | Capability::SftpWrite
    ) {
        return Err("Status capability must be SSH terminal or SFTP".into());
    }
    let subject = AccountId(request.account_id);
    let device = DeviceId(request.device_id);
    let mut control = lock(&state)?;
    authorize_ssh_grant(
        &mut control,
        &request.access_grant_id,
        &subject,
        &device,
        request.capability,
        request.locally_confirmed,
    )?;
    let result = ssh
        .0
        .progress(&request.operation_id)
        .map_err(|error| error.to_string());
    persist(&state, &control)?;
    result
}
#[tauri::command]
fn evaluate_local_access(
    request: AuthorizationRequest,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    let s = lock(&state)?;
    s.authorize(
        &AccountId(request.account_id),
        &DeviceId(s.device.id.0.clone()),
        request.capability,
        request.locally_confirmed,
    )
    .map(|_| true)
    .map_err(|e| e.to_string())
}
/// Pure preview: the frontend supplies content it has already obtained through
/// its explicit local-file permission flow. This command does not read SSH
/// config paths, much less discover `~/.ssh`.
#[tauri::command]
fn preview_managed_ssh_block(
    existing_config: String,
    profile: local_config::SshManagedProfile,
) -> Result<local_config::SshPreview, String> {
    local_config::preview_ssh_config(&existing_config, &profile).map_err(|error| error.to_string())
}
/// This is deliberately an explicit path operation; callers must ask for a
/// local confirmation before invoking it. It never starts ssh or a network flow.
#[tauri::command]
fn apply_managed_ssh_block(
    request: ApplyManagedSshBlockRequest,
) -> Result<local_config::SshPreview, String> {
    local_config::apply_ssh_config_confirmed(
        std::path::Path::new(&request.config_path),
        &request.profile,
        request.locally_confirmed,
    )
    .map_err(|error| error.to_string())
}
/// Migrates only the exact named AixLink block at the caller-selected path.
/// Migration is separate from normal apply so a legacy block cannot be
/// replaced without an explicit local confirmation for this operation.
#[tauri::command]
fn migrate_legacy_managed_ssh_block(
    request: ApplyManagedSshBlockRequest,
) -> Result<local_config::SshPreview, String> {
    local_config::migrate_legacy_ssh_config(
        std::path::Path::new(&request.config_path),
        &request.profile,
        request.locally_confirmed,
    )
    .map_err(|error| error.to_string())
}

/// Serializes only the versioned, metadata-only quick-network DTO. The
/// caller cannot use this command to export credentials or transport state.
#[tauri::command]
fn export_quick_network_config(
    config: quick_network_config::QuickNetworkConfig,
) -> Result<String, String> {
    quick_network_config::encode(&config).map_err(|error| error.to_string())
}

#[tauri::command]
fn export_quick_network_config_toml(
    config: quick_network_config::QuickNetworkConfig,
) -> Result<String, String> {
    quick_network_config::encode_toml(&config).map_err(|error| error.to_string())
}

/// Validates an imported quick-network document and returns its safe summary.
/// Applying it to local authorization remains a separate, confirmed action;
/// a failed or unconfirmed import never mutates local policy.
#[tauri::command]
fn preview_quick_network_config_import(
    request: QuickNetworkConfigImportRequest,
) -> Result<quick_network_config::QuickNetworkConfigSummary, String> {
    if !request.locally_confirmed {
        return Err("local confirmation is required before importing configuration".into());
    }
    let config = quick_network_config::decode(&request.serialized, Utc::now())
        .map_err(|error| error.to_string())?;
    Ok(quick_network_config::summary(&config))
}

#[tauri::command]
fn preview_quick_network_config_toml_import(
    request: QuickNetworkConfigImportRequest,
) -> Result<quick_network_config::QuickNetworkConfigSummary, String> {
    if !request.locally_confirmed {
        return Err("local confirmation is required before importing configuration".into());
    }
    let config = quick_network_config::decode_toml(&request.serialized, Utc::now())
        .map_err(|error| error.to_string())?;
    Ok(quick_network_config::summary(&config))
}

#[tauri::command]
fn list_control_plane_nodes(
    state: State<'_, AppState>,
) -> Result<Vec<node_directory::NodeEntry>, String> {
    state
        .node_directory
        .list()
        .map_err(|error| error.to_string())
}

#[tauri::command]
fn add_control_plane_node(
    request: NodeDirectoryAddRequest,
    state: State<'_, AppState>,
) -> Result<node_directory::NodeEntry, String> {
    state
        .node_directory
        .add_custom(request.entry, request.locally_confirmed)
        .map_err(|error| error.to_string())
}

#[tauri::command]
fn remove_control_plane_node(
    request: NodeDirectoryRemoveRequest,
    state: State<'_, AppState>,
) -> Result<(), String> {
    state
        .node_directory
        .remove_custom(&request.id, request.locally_confirmed)
        .map_err(|error| error.to_string())
}

#[tauri::command]
async fn probe_control_plane_node(entry: node_directory::NodeEntry) -> Result<Health, String> {
    node_directory::validate(&entry).map_err(|error| error.to_string())?;
    let mut client = ControlPlaneClient::default();
    client.configure(&entry.origin)?;
    client.health().await
}

/// Generates an Ed25519 identity only after an explicit local approval. On
/// macOS the private part is deposited directly in Keychain; returned JSON is
/// intentionally public metadata only.
#[tauri::command]
fn create_managed_ssh_key(
    request: ssh_key_manager::CreateKeyRequest,
    state: State<'_, AppState>,
) -> Result<ssh_key_manager::SshKeyMetadata, String> {
    let mut control = lock(&state)?;
    let lifecycle = ssh_key_manager::create_lifecycle_preflight(&control, &request)
        .map_err(|error| error.to_string())?;
    state
        .persistence
        .prepare_ssh_key_lifecycle(&lifecycle)
        .map_err(|error| error.to_string())?;
    let locator = lifecycle
        .staged_account
        .expect("create lifecycle always stages an account");
    let mutation = ssh_key_manager::create_staged(&mut control, request, locator)
        .map_err(|error| error.to_string())?;
    let key = mutation
        .metadata()
        .expect("create mutations always include SSH key metadata");
    persist_managed_ssh_key_mutation(&control, &state.persistence, &mutation)?;
    Ok(key)
}
#[tauri::command]
fn list_managed_ssh_keys(
    state: State<'_, AppState>,
) -> Result<Vec<ssh_key_manager::SshKeyMetadata>, String> {
    Ok(lock(&state)?.ssh_keys())
}
#[tauri::command]
fn rotate_managed_ssh_key(
    request: ssh_key_manager::KeyActionRequest,
    state: State<'_, AppState>,
) -> Result<ssh_key_manager::SshKeyMetadata, String> {
    let mut control = lock(&state)?;
    let lifecycle = ssh_key_manager::rotate_lifecycle_preflight(&control, &request)
        .map_err(|error| error.to_string())?;
    state
        .persistence
        .prepare_ssh_key_lifecycle(&lifecycle)
        .map_err(|error| error.to_string())?;
    let locator = lifecycle
        .staged_account
        .expect("rotation lifecycle always stages an account");
    let mutation = ssh_key_manager::rotate_staged(&mut control, request, locator)
        .map_err(|error| error.to_string())?;
    let key = mutation
        .metadata()
        .expect("rotate mutations always include SSH key metadata");
    persist_managed_ssh_key_mutation(&control, &state.persistence, &mutation)?;
    Ok(key)
}
#[tauri::command]
fn revoke_managed_ssh_key(
    request: ssh_key_manager::KeyActionRequest,
    state: State<'_, AppState>,
) -> Result<ssh_key_manager::SshKeyMetadata, String> {
    let mut control = lock(&state)?;
    let mutation = ssh_key_manager::revoke_pending(&mut control, request)
        .map_err(|error| error.to_string())?;
    let key = mutation
        .metadata()
        .expect("revoke mutations always include SSH key metadata");
    persist_managed_ssh_key_mutation(&control, &state.persistence, &mutation)?;
    Ok(key)
}
#[tauri::command]
fn delete_managed_ssh_key(
    request: ssh_key_manager::KeyActionRequest,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let mut control = lock(&state)?;
    let lifecycle = ssh_key_manager::delete_lifecycle_preflight(&control, &request)
        .map_err(|error| error.to_string())?;
    state
        .persistence
        .prepare_ssh_key_lifecycle(&lifecycle)
        .map_err(|error| error.to_string())?;
    let mutation = ssh_key_manager::delete_pending(&mut control, request)
        .map_err(|error| error.to_string())?;
    persist_managed_ssh_key_mutation(&control, &state.persistence, &mutation)
}
/// Pure, locally-approved authorized_keys rendering. It is not a remote write
/// API and its `remote_write_performed` result is always false.
#[tauri::command]
fn preview_restricted_authorized_key(
    request: ssh_key_manager::KeyActionRequest,
    state: State<'_, AppState>,
) -> Result<ssh_key_manager::AuthorizedKeysPreview, String> {
    let control = lock(&state)?;
    ssh_key_manager::preview_authorized_key(&control, request).map_err(|e| e.to_string())
}
#[tauri::command]
fn create_local_mcp_profile(
    request: McpProfileRequest,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let profile = McpProfile {
        id: request.id,
        account: AccountId(request.account_id),
        device: DeviceId(request.device_id),
        grant_id: request.grant_id,
        target_os_user: request.target_os_user,
        host_alias: request.host_alias,
        scope: request.scope,
        expires_at: request.expires_at,
        revoked: false,
    };
    let mut control = lock(&state)?;
    let profile = control
        .create_mcp_profile(profile)
        .map_err(|error| error.to_string())?;
    persist(&state, &control)?;
    local_config::render_mcp_stdio_config(&profile.id).map_err(|error| error.to_string())
}
#[tauri::command]
fn revoke_local_mcp_profile(profile_id: String, state: State<'_, AppState>) -> Result<(), String> {
    let mut control = lock(&state)?;
    control
        .revoke_mcp_profile(&profile_id)
        .map_err(|error| error.to_string())?;
    persist(&state, &control)
}
#[tauri::command]
fn effective_local_mcp_tools(
    profile_id: String,
    state: State<'_, AppState>,
) -> Result<Vec<Capability>, String> {
    lock(&state)?
        .effective_mcp_scope(&profile_id, Utc::now())
        .map_err(|error| error.to_string())
}

fn usb_timeout(request: &UsbDiagnosticRequest) -> Result<std::time::Duration, String> {
    let milliseconds = request.timeout_ms.unwrap_or(3_000);
    if !(100..=10_000).contains(&milliseconds) {
        return Err("USB diagnostic timeout must be between 100 and 10000 ms".into());
    }
    Ok(std::time::Duration::from_millis(milliseconds))
}
fn authorize_usb_diagnostic(
    control: &mut LocalControlPlane,
    request: &UsbDiagnosticRequest,
) -> Result<(), String> {
    control
        .authorize_exact_grant(
            &request.access_grant_id,
            &AccountId(request.account_id.clone()),
            &DeviceId(request.device_id.clone()),
            Capability::UsbView,
            request.locally_confirmed,
        )
        .map_err(|error| {
            // Audit the category, never grant/account values or client data.
            control
                .audit
                .append("USB diagnostic denied", "capability=usb_view");
            error.to_string()
        })
}
/// Fixed, read-only `adb devices -l` inventory only. This command cannot open
/// a debugging shell or accept a webview-supplied executable/argument.
#[tauri::command]
fn inspect_adb_devices(
    request: UsbDiagnosticRequest,
    state: State<'_, AppState>,
    usb_state: State<'_, UsbState>,
) -> Result<usb::UsbDiagnostic, String> {
    let timeout = usb_timeout(&request)?;
    let mut control = lock(&state)?;
    if let Err(error) = authorize_usb_diagnostic(&mut control, &request) {
        persist(&state, &control)?;
        return Err(error);
    }
    let result = usb::adb_inventory(&usb_state.0, timeout).map_err(|error| error.to_string())?;
    control.audit.append(
        "USB diagnostic",
        usb::audit_summary(usb::UsbDiagnosticKind::Adb, &result),
    );
    persist(&state, &control)?;
    Ok(result)
}
/// Lists candidate CDC paths but never opens or writes a serial endpoint.
#[tauri::command]
fn inspect_serial_cdc_devices(
    request: UsbDiagnosticRequest,
    state: State<'_, AppState>,
    usb_state: State<'_, UsbState>,
) -> Result<usb::UsbDiagnostic, String> {
    let timeout = usb_timeout(&request)?;
    let mut control = lock(&state)?;
    if let Err(error) = authorize_usb_diagnostic(&mut control, &request) {
        persist(&state, &control)?;
        return Err(error);
    }
    let result =
        usb::serial_cdc_inventory(&usb_state.0, timeout).map_err(|error| error.to_string())?;
    control.audit.append(
        "USB diagnostic",
        usb::audit_summary(usb::UsbDiagnosticKind::SerialCdc, &result),
    );
    persist(&state, &control)?;
    Ok(result)
}
#[tauri::command]
fn cancel_usb_diagnostic(
    request: UsbOperationRequest,
    state: State<'_, AppState>,
    usb_state: State<'_, UsbState>,
) -> Result<(), String> {
    let mut control = lock(&state)?;
    let authorization = UsbDiagnosticRequest {
        access_grant_id: request.access_grant_id,
        account_id: request.account_id,
        device_id: request.device_id,
        locally_confirmed: request.locally_confirmed,
        timeout_ms: None,
    };
    if let Err(error) = authorize_usb_diagnostic(&mut control, &authorization) {
        persist(&state, &control)?;
        return Err(error);
    }
    // Cancellation only reduces access, but it is still capability-gated so a
    // caller cannot use guessed operation ids to interfere with another user.
    usb_state
        .0
        .cancel(&request.operation_id)
        .map_err(|error| error.to_string())?;
    control
        .audit
        .append("USB diagnostic cancelled", "capability=usb_view");
    persist(&state, &control)
}
#[tauri::command]
fn usb_diagnostic_status(
    request: UsbOperationRequest,
    state: State<'_, AppState>,
    usb_state: State<'_, UsbState>,
) -> Result<usb::UsbOperationStatus, String> {
    let mut control = lock(&state)?;
    let authorization = UsbDiagnosticRequest {
        access_grant_id: request.access_grant_id,
        account_id: request.account_id,
        device_id: request.device_id,
        locally_confirmed: request.locally_confirmed,
        timeout_ms: None,
    };
    if let Err(error) = authorize_usb_diagnostic(&mut control, &authorization) {
        persist(&state, &control)?;
        return Err(error);
    }
    usb_state
        .0
        .status(&request.operation_id)
        .map_err(|error| error.to_string())
}

fn debug_timeout(timeout_ms: Option<u64>) -> Result<std::time::Duration, String> {
    let milliseconds = timeout_ms.unwrap_or(3_000);
    if !(100..=10_000).contains(&milliseconds) {
        return Err("Debug operation timeout must be between 100 and 10000 ms".into());
    }
    Ok(std::time::Duration::from_millis(milliseconds))
}

fn authorize_debug_execute(
    control: &mut LocalControlPlane,
    access_grant_id: &str,
    account_id: &str,
    device_id: &str,
    locally_confirmed: bool,
) -> Result<(), String> {
    // Debug execution is intentionally stricter than the grant's optional
    // confirmation flag: every inventory, execution, cancellation, and
    // status read requires a fresh endpoint confirmation. A remote caller
    // cannot convert a broadly issued capability into an unattended shell.
    if !locally_confirmed {
        control.audit.append(
            "Debug execution denied",
            "capability=usb_debug_execute; local_confirmation=required; content=omitted",
        );
        return Err("Debug execution requires local endpoint confirmation".into());
    }
    control
        .authorize_exact_grant(
            access_grant_id,
            &AccountId(account_id.into()),
            &DeviceId(device_id.into()),
            Capability::UsbDebugExecute,
            locally_confirmed,
        )
        .map_err(|error| {
            control.audit.append(
                "Debug execution denied",
                "capability=usb_debug_execute; content=omitted",
            );
            error.to_string()
        })
}

/// Enumerates only ADB targets that may be used by a subsequent declared
/// debug action. Returned handles are opaque and expire quickly; raw ADB
/// serials are never accepted by `execute_declared_debug_action`.
#[tauri::command]
fn list_debug_adb_targets(
    request: UsbDiagnosticRequest,
    state: State<'_, AppState>,
    debug_state: State<'_, DebugState>,
) -> Result<debug::DebugTargetInventory, String> {
    let timeout = usb_timeout(&request)?;
    {
        let mut control = lock(&state)?;
        if let Err(error) = authorize_debug_execute(
            &mut control,
            &request.access_grant_id,
            &request.account_id,
            &request.device_id,
            request.locally_confirmed,
        ) {
            persist(&state, &control)?;
            return Err(error);
        }
        persist(&state, &control)?;
    }
    // Do not hold the policy mutex while a child process runs: cancellation
    // must be able to re-enter the Tauri boundary and mark the operation.
    let result =
        debug::list_adb_targets(&debug_state.0, timeout).map_err(|error| error.to_string())?;
    let mut control = lock(&state)?;
    control.audit.append(
        "Debug target inventory",
        format!(
            "status={:?}; target_count={}",
            result.status,
            result.targets.len()
        ),
    );
    persist(&state, &control)?;
    Ok(result)
}

/// Executes one read-only, declared ADB diagnostic action. It intentionally
/// has no command/program/argv/payload field; authorization and local endpoint
/// confirmation are checked before the opaque target is resolved.
#[tauri::command]
fn execute_declared_debug_action(
    request: DebugExecuteRequest,
    state: State<'_, AppState>,
    debug_state: State<'_, DebugState>,
) -> Result<debug::DebugResult, String> {
    let timeout = debug_timeout(request.timeout_ms)?;
    {
        let mut control = lock(&state)?;
        if let Err(error) = authorize_debug_execute(
            &mut control,
            &request.access_grant_id,
            &request.account_id,
            &request.device_id,
            request.locally_confirmed,
        ) {
            persist(&state, &control)?;
            return Err(error);
        }
        persist(&state, &control)?;
    }
    // Release the policy lock before running the bounded child so a separate
    // authorized cancellation request can take effect.
    let result = debug::execute(
        &debug_state.0,
        &request.target_handle,
        request.action,
        request.parameters,
        timeout,
    );
    let mut control = lock(&state)?;
    let result = match result {
        Ok(result) => result,
        Err(error) => {
            control.audit.append(
                "Debug execution",
                "status=failed_or_denied; content=omitted",
            );
            persist(&state, &control)?;
            return Err(error.to_string());
        }
    };
    control
        .audit
        .append("Debug execution", debug::audit_summary(&result));
    persist(&state, &control)?;
    Ok(result)
}

#[tauri::command]
fn cancel_debug_operation(
    request: DebugOperationRequest,
    state: State<'_, AppState>,
    debug_state: State<'_, DebugState>,
) -> Result<(), String> {
    let mut control = lock(&state)?;
    if let Err(error) = authorize_debug_execute(
        &mut control,
        &request.access_grant_id,
        &request.account_id,
        &request.device_id,
        request.locally_confirmed,
    ) {
        persist(&state, &control)?;
        return Err(error);
    }
    debug_state
        .0
        .cancel(&request.operation_id)
        .map_err(|error| error.to_string())?;
    control.audit.append(
        "Debug execution cancelled",
        "capability=usb_debug_execute; content=omitted",
    );
    persist(&state, &control)
}

#[tauri::command]
fn debug_operation_status(
    request: DebugOperationRequest,
    state: State<'_, AppState>,
    debug_state: State<'_, DebugState>,
) -> Result<usb::UsbOperationStatus, String> {
    let mut control = lock(&state)?;
    if let Err(error) = authorize_debug_execute(
        &mut control,
        &request.access_grant_id,
        &request.account_id,
        &request.device_id,
        request.locally_confirmed,
    ) {
        persist(&state, &control)?;
        return Err(error);
    }
    debug_state
        .0
        .status(&request.operation_id)
        .map_err(|error| error.to_string())
}

// Remote control-plane commands are deliberately separate from the local
// policy commands above. Configuration and bearer sessions are process-memory
// only; neither is read from backend .env nor persisted to the webview.
async fn retry_pending_endpoint_cleanup(
    control_plane: &ControlPlaneState,
    endpoint_state: &LocalEndpointState,
) -> Result<(), String> {
    let device_id = endpoint_state
        .lifecycle
        .lock()
        .map_err(|_| "Local endpoint state unavailable".to_owned())?
        .pending_cleanup_device_id
        .clone();
    let Some(device_id) = device_id else {
        return Ok(());
    };
    control_plane
        .0
        .lock()
        .await
        .unpublish_direct_endpoint(&device_id)
        .await?;
    let mut lifecycle = endpoint_state
        .lifecycle
        .lock()
        .map_err(|_| "Local endpoint state unavailable".to_owned())?;
    if lifecycle.pending_cleanup_device_id.as_deref() == Some(&device_id) {
        lifecycle.pending_cleanup_device_id = None;
    }
    Ok(())
}

/// Always closes local capability before attempting remote cleanup. A remote
/// failure can leave only a public device ID queued for retry, never an open
/// listener or active direct binding.
fn stop_local_endpoint_transport(
    endpoint_state: &LocalEndpointState,
) -> Result<Option<String>, String> {
    let mut lifecycle = endpoint_state
        .lifecycle
        .lock()
        .map_err(|_| "Local endpoint state unavailable".to_owned())?;
    for retired in lifecycle.draining.drain(..) {
        retired.stop_transport();
    }
    let endpoint = lifecycle.endpoint.take();
    let device_id = endpoint.as_ref().map(|endpoint| endpoint.device_id.clone());
    if let Some(endpoint) = endpoint {
        endpoint.service.stop();
    }
    if let Some(device_id) = &device_id {
        lifecycle.pending_cleanup_device_id = Some(device_id.clone());
    }
    Ok(device_id)
}

/// Stops every local session representation before a control-plane identity or
/// endpoint ownership relationship is discarded. Remote withdrawal remains a
/// separate retryable operation because it depends on network availability.
fn teardown_native_sessions(
    sessions: &SessionState,
    remote_ctun: &RemoteCtunState,
    forwards: &RemoteForwardState,
) -> Result<Vec<ClosedRemoteCtun>, String> {
    sessions.0.revoke_all();
    close_all_remote_ctun_sessions(remote_ctun, forwards)
}

struct ClosedRemoteCtun {
    material: control_plane_client::DirectEndpointMaterial,
    temporary_credential: Option<String>,
}

async fn revoke_closed_remote_sessions(
    control_plane: &ControlPlaneState,
    remote_ctun: &RemoteCtunState,
    closed: Vec<ClosedRemoteCtun>,
) -> bool {
    let mut work = match remote_ctun.1.lock() {
        Ok(mut pending) => {
            let mut work = std::mem::take(&mut *pending);
            work.extend(closed);
            work
        }
        Err(_) => return true,
    };
    if work.is_empty() {
        return false;
    }
    let client = control_plane.0.lock().await;
    let mut pending = false;
    let mut failed = Vec::new();
    for entry in work.drain(..) {
        let result = match entry.temporary_credential.as_deref() {
            Some(credential) => {
                client
                    .disconnect_temporary_access(&entry.material, credential)
                    .await
            }
            None => {
                client
                    .revoke_direct_session(&entry.material.direct_session_id)
                    .await
            }
        };
        if result.is_err() {
            pending = true;
            failed.push(entry);
        }
    }
    if let Ok(mut queued) = remote_ctun.1.lock() {
        queued.extend(failed);
    }
    pending
}

/// Removes an expired remote handle and withdraws the exact server-side
/// session. The generation check is important: a reconnect may replace the
/// connection while this timer is already queued, and an old timer must not
/// tear down the replacement.
fn spawn_remote_ctun_expiry_cleanup(
    remote_ctun: RemoteCtunState,
    control_plane: Arc<tokio::sync::Mutex<ControlPlaneClient>>,
    ctun_id: String,
    generation: u64,
    expires_at: DateTime<Utc>,
) {
    tokio::spawn(async move {
        if expires_at.timestamp() == 253402300799 {
            return;
        }
        let delay = expires_at.signed_duration_since(Utc::now()).to_std();
        let Ok(delay) = delay else {
            return;
        };
        tokio::time::sleep(delay).await;

        let closed = {
            let mut entries = match remote_ctun.0.lock() {
                Ok(entries) => entries,
                Err(_) => return,
            };
            let Some(entry) = entries.get(&ctun_id) else {
                return;
            };
            if entry.connection_generation != generation || entry.expires_at > Utc::now() {
                return;
            }
            let entry = entries.remove(&ctun_id).expect("entry checked above");
            stop_local_voice_binding(&entry.binding);
            entry.session.revoke();
            entry.connection.close();
            ClosedRemoteCtun {
                material: entry.material,
                temporary_credential: entry.temporary_credential,
            }
        };

        download_sinks().clear_session(&ctun_id);
        let control_plane = ControlPlaneState(control_plane);
        let _ = revoke_closed_remote_sessions(&control_plane, &remote_ctun, vec![closed]).await;
    });
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn configure_control_plane(
    base_url: String,
    state: State<'_, ControlPlaneState>,
    endpoint_state: State<'_, LocalEndpointState>,
    direct_offer: State<'_, DirectOfferState>,
    sessions: State<'_, SessionState>,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
    lan: State<'_, VirtualLanState>,
    ssh_runtime: State<'_, EmbeddedSshRuntimeState>,
) -> Result<ControlPlaneConfig, String> {
    let _ = lan.0.lock().await.stop().await;
    configure_control_plane_inner(
        base_url,
        &state,
        &endpoint_state,
        &direct_offer,
        &sessions,
        &remote_ctun,
        &forwards,
        &ssh_runtime,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn configure_control_plane_inner(
    base_url: String,
    state: &ControlPlaneState,
    endpoint_state: &LocalEndpointState,
    direct_offer: &DirectOfferState,
    sessions: &SessionState,
    remote_ctun: &RemoteCtunState,
    forwards: &RemoteForwardState,
    ssh_runtime: &EmbeddedSshRuntimeState,
) -> Result<ControlPlaneConfig, String> {
    let _operation = endpoint_state.operation.lock().await;
    let closed_remote = teardown_native_sessions(sessions, remote_ctun, forwards)?;
    let _ = stop_local_endpoint_transport(endpoint_state)?;
    direct_offer.0.stop().map_err(|error| error.to_string())?;
    let _ = revoke_closed_remote_sessions(state, remote_ctun, closed_remote).await;
    // A URL switch must not preserve an authenticated remote path. If its old
    // server is unavailable, the endpoint stays locally closed and reports the
    // queued public-ID withdrawal through local_direct_endpoint_status.
    let _ = retry_pending_endpoint_cleanup(state, endpoint_state).await;
    let configured = state.0.lock().await.configure(&base_url)?;
    ssh_runtime.update_control_plane_suffix(&configured.base_url);
    let _ = ssh_proxy::sync_managed_ssh_config(Some(&configured.base_url));
    Ok(configured)
}

/// Applies a previously validated quick-network document only at the
/// control-plane-origin boundary. Account, endpoint, grant and capability
/// fields remain descriptive metadata; they are never imported as authority.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn apply_quick_network_config(
    request: QuickNetworkConfigImportRequest,
    state: State<'_, AppState>,
    control_plane: State<'_, ControlPlaneState>,
    endpoint_state: State<'_, LocalEndpointState>,
    direct_offer: State<'_, DirectOfferState>,
    sessions: State<'_, SessionState>,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
    lan: State<'_, VirtualLanState>,
    ssh_runtime: State<'_, EmbeddedSshRuntimeState>,
) -> Result<ControlPlaneConfig, String> {
    let _ = lan.0.lock().await.stop().await;
    if !request.locally_confirmed {
        return Err("local confirmation is required before applying configuration".into());
    }
    let config = quick_network_config::decode(&request.serialized, Utc::now())
        .map_err(|error| error.to_string())?;
    apply_quick_network_config_inner(
        config,
        &state,
        &control_plane,
        &endpoint_state,
        &direct_offer,
        &sessions,
        &remote_ctun,
        &forwards,
        &ssh_runtime,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn apply_quick_network_config_inner(
    config: quick_network_config::QuickNetworkConfig,
    state: &State<'_, AppState>,
    control_plane: &State<'_, ControlPlaneState>,
    endpoint_state: &State<'_, LocalEndpointState>,
    direct_offer: &State<'_, DirectOfferState>,
    sessions: &State<'_, SessionState>,
    remote_ctun: &State<'_, RemoteCtunState>,
    forwards: &State<'_, RemoteForwardState>,
    ssh_runtime: &State<'_, EmbeddedSshRuntimeState>,
) -> Result<ControlPlaneConfig, String> {
    let applied = configure_control_plane_inner(
        config.control_plane_origin,
        control_plane,
        endpoint_state,
        direct_offer,
        sessions,
        remote_ctun,
        forwards,
        ssh_runtime,
    )
    .await?;
    let mut local = lock(state)?;
    local.audit.append(
        "Quick-network configuration applied",
        format!(
            "origin_configured=true; account_endpoint_metadata_only=true; capabilities={}",
            config.requested_capabilities.len()
        ),
    );
    persist(state, &local)?;
    Ok(applied)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn apply_quick_network_config_toml(
    request: QuickNetworkConfigImportRequest,
    state: State<'_, AppState>,
    control_plane: State<'_, ControlPlaneState>,
    endpoint_state: State<'_, LocalEndpointState>,
    direct_offer: State<'_, DirectOfferState>,
    sessions: State<'_, SessionState>,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
    lan: State<'_, VirtualLanState>,
    ssh_runtime: State<'_, EmbeddedSshRuntimeState>,
) -> Result<ControlPlaneConfig, String> {
    let _ = lan.0.lock().await.stop().await;
    if !request.locally_confirmed {
        return Err("local confirmation is required before applying configuration".into());
    }
    let config = quick_network_config::decode_toml(&request.serialized, Utc::now())
        .map_err(|error| error.to_string())?;
    apply_quick_network_config_inner(
        config,
        &state,
        &control_plane,
        &endpoint_state,
        &direct_offer,
        &sessions,
        &remote_ctun,
        &forwards,
        &ssh_runtime,
    )
    .await
}
// Only the two account readers may use a restored session before the device
// is unlocked. Device commands still require the registered ControlPlaneState.
fn account_reader(app: &tauri::AppHandle) -> Result<ControlPlaneState, String> {
    if let Some(state) = app.try_state::<ControlPlaneState>() {
        return Ok(state.inner().clone());
    }
    #[cfg(target_os = "macos")]
    if let Some(account) = app.try_state::<mac_startup::PendingAccount>() {
        return Ok(account.0.clone());
    }
    Err("Account is not ready".to_owned())
}
#[tauri::command]
async fn control_plane_config(app: tauri::AppHandle) -> Result<ControlPlaneConfig, String> {
    let mut config = account_reader(&app)?.0.lock().await.config();
    if let (Some(local_state), Some(account)) = (
        app.try_state::<AppState>(), config.account_id.as_deref().filter(|_| config.authenticated)
    ) {
        config.local_owner_mismatch = lock(&local_state)?.different_signed_in_owner(&config.base_url, account);
    }
    Ok(config)
}
#[tauri::command]
async fn control_plane_health(state: State<'_, ControlPlaneState>) -> Result<Health, String> {
    state.0.lock().await.health().await
}
#[tauri::command]
async fn control_plane_account_profile(
    app: tauri::AppHandle,
) -> Result<control_plane_client::AccountProfile, String> {
    let state = account_reader(&app)?;
    let reader = state.0.lock().await.primary_request_client();
    let result = reader.fetch_account_profile().await;
    let mut current = state.0.lock().await;
    if !reader.account_epoch_live() {
        return Err("Control plane account changed".to_owned());
    }
    current.apply_account_profile(result)
}
#[tauri::command]
async fn control_plane_set_initial_password(
    password: String,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    state.0.lock().await.set_initial_password(password).await
}
#[tauri::command]
async fn control_plane_register(
    email: String,
    password: String,
    state: State<'_, ControlPlaneState>,
) -> Result<RegistrationResult, String> {
    state.0.lock().await.register(email, password).await
}
#[tauri::command]
async fn control_plane_verify(
    token: String,
    password: Option<String>,
    check_only: Option<bool>,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    state
        .0
        .lock()
        .await
        .verify(token, password, check_only.unwrap_or(false))
        .await
}
#[tauri::command]
async fn control_plane_login(
    email: String,
    password: String,
    state: State<'_, ControlPlaneState>,
    lan: State<'_, VirtualLanState>,
) -> Result<LoginResult, String> {
    let _ = lan.0.lock().await.stop().await;
    state.0.lock().await.login(email, password).await
}
#[tauri::command]
async fn control_plane_request_email_signin(
    email: String,
    state: State<'_, ControlPlaneState>,
) -> Result<chrono::DateTime<chrono::Utc>, String> {
    state.0.lock().await.request_email_signin(email).await
}
#[tauri::command]
async fn control_plane_confirm_email_signin(
    code: String,
    state: State<'_, ControlPlaneState>,
    lan: State<'_, VirtualLanState>,
) -> Result<LoginResult, String> {
    let _ = lan.0.lock().await.stop().await;
    state.0.lock().await.confirm_email_signin(code).await
}
#[tauri::command]
async fn control_plane_verify_mfa(
    code: String,
    state: State<'_, ControlPlaneState>,
    lan: State<'_, VirtualLanState>,
) -> Result<SessionStatus, String> {
    let _ = lan.0.lock().await.stop().await;
    state.0.lock().await.verify_mfa_challenge(code).await
}
#[tauri::command]
async fn control_plane_request_password_reset(
    email: String,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    state.0.lock().await.request_password_reset(email).await
}
#[tauri::command]
async fn control_plane_confirm_password_reset(
    token: String,
    password: String,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    state
        .0
        .lock()
        .await
        .confirm_password_reset(token, password)
        .await
}
#[tauri::command]
async fn control_plane_mfa_status(
    state: State<'_, ControlPlaneState>,
) -> Result<control_plane_client::MfaStatus, String> {
    state.0.lock().await.mfa_status().await
}
#[tauri::command]
async fn control_plane_start_totp_enrollment(
    state: State<'_, ControlPlaneState>,
) -> Result<control_plane_client::TotpEnrollment, String> {
    state.0.lock().await.start_totp_enrollment().await
}
#[tauri::command]
async fn control_plane_verify_totp_enrollment(
    enrollment_id: String,
    code: String,
    state: State<'_, ControlPlaneState>,
) -> Result<control_plane_client::RecoveryCodes, String> {
    state
        .0
        .lock()
        .await
        .verify_totp_enrollment(enrollment_id, code)
        .await
}
#[tauri::command]
async fn control_plane_disable_totp(
    password: String,
    code: String,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    state.0.lock().await.disable_totp(password, code).await
}
#[tauri::command]
async fn control_plane_rotate_recovery_codes(
    password: String,
    code: String,
    state: State<'_, ControlPlaneState>,
) -> Result<control_plane_client::RecoveryCodes, String> {
    state
        .0
        .lock()
        .await
        .rotate_recovery_codes(password, code)
        .await
}
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn control_plane_logout(
    state: State<'_, ControlPlaneState>,
    local_state: State<'_, AppState>,
    endpoint_state: State<'_, LocalEndpointState>,
    direct_offer: State<'_, DirectOfferState>,
    sessions: State<'_, SessionState>,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
    lan: State<'_, VirtualLanState>,
) -> Result<EndpointCleanupStatus, String> {
    let saved = {
        let mut local = lock(&local_state)?;
        local.set_receive_enabled(false);
        direct_offer.0.stop().map_err(|e| e.to_string())?;
        persist(&local_state, &local)
    };
    let _ = lan.0.lock().await.stop().await;
    let _operation = endpoint_state.operation.lock().await;
    let closed_remote = teardown_native_sessions(&sessions, &remote_ctun, &forwards)?;
    let _ = stop_local_endpoint_transport(&endpoint_state)?;
    direct_offer.0.stop().map_err(|error| error.to_string())?;
    let direct_cleanup_pending =
        revoke_closed_remote_sessions(&state, &remote_ctun, closed_remote).await;
    let remote_cleanup_pending = retry_pending_endpoint_cleanup(&state, &endpoint_state)
        .await
        .is_err();
    // Logout is a local security boundary even if remote revoke is unavailable:
    // tokens, installation proofs, and pending grants cannot remain resident.
    let mut client = state.0.lock().await;
    client.forget_saved_session()?;
    let remote_logout = client.logout().await;
    if remote_logout.is_err() {
        client.clear_session();
    }
    saved.map_err(|e| {
        format!("Signed out, but the receive disable was not saved; retry before restarting: {e}")
    })?;
    Ok(EndpointCleanupStatus {
        remote_cleanup_pending: remote_cleanup_pending || direct_cleanup_pending,
    })
}
#[tauri::command]
async fn control_plane_register_device(
    device_id: String,
    display_name: Option<String>,
    local_state: State<'_, AppState>,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    let device_id = require_local_device_id(&device_id, &local_state)?;
    let install_proof =
        installation_identity::existing_proof(&device_id).map_err(|error| error.to_string())?;
    state
        .0
        .lock()
        .await
        .register_device(
            device_id,
            install_proof,
            Some(
                display_name
                    .filter(|name| !name.trim().is_empty())
                    .unwrap_or_else(device_information::hostname),
            ),
        )
        .await
}
/// Enroll this installation and synchronize its local owner after sign-in.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn control_plane_ensure_local_device(
    device_id: String,
    account_id: Option<String>,
    local_state: State<'_, AppState>,
    state: State<'_, ControlPlaneState>,
    sessions: State<'_, SessionState>,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
    endpoint_state: State<'_, LocalEndpointState>,
    direct_offer: State<'_, DirectOfferState>,
    lan: State<'_, VirtualLanState>,
) -> Result<(), String> {
    let device_id = require_local_device_id(&device_id, &local_state)?;
    let mut client = state.0.lock().await;
    require_local_device_id(&device_id, &local_state)?;
    if account_id.is_some() && account_id != client.config().account_id {
        return Err("Control plane account changed".to_owned());
    }
    let owned = client.owned_devices().await?;
    let existing = owned.iter().find(|device| device.id == device_id);
    if existing.is_none() {
        // The authenticated inventory takes precedence after an approved
        // transfer. A different login alone cannot enroll this installation.
        let config = client.config();
        let account = config.account_id.as_deref().ok_or("Sign in to synchronize this device")?;
        if lock(&local_state)?.different_signed_in_owner(&config.base_url, account) {
            return Err("Local device is linked to another account".into());
        }
        if installation_identity::is_legacy_ax_id(&device_id) {
            return Err("Legacy device requires its original account".into());
        }
        let proof = client.installation_proof(&device_id)?;
        if let Err(error) = client
            .register_device(
                device_id.clone(),
                proof.clone(),
                Some(device_information::hostname()),
            )
            .await
        {
            // A previous attempt may already have registered the installation.
            if !error.contains("409") {
                return Err(error);
            }
        }
        client.claim(device_id.clone(), true, Some(proof)).await?;
    }
    if existing.is_none_or(|device| device.status == "active") {
        if let Err(error) = client.bind_device_session(&device_id).await {
            // Older control planes do not expose installation-scoped logout.
            if !error.contains("(404)") {
                return Err(error);
            }
        }
    }
    let config = client.config();
    if !config.authenticated {
        return Err("Sign in to synchronize this device".into());
    }
    let account_id = config
        .account_id
        .ok_or("Signed-in account is unavailable")?;
    let (owner_changed, saved) = {
        let mut control = lock(&local_state)?;
        let previous_owner = control.device.owner.clone();
        if let Some(revoked) = control.sync_authenticated_owner(
            &config.base_url,
            &account_id,
            config.email.as_deref().unwrap_or(&account_id),
        ) {
            for grant_id in &revoked {
                sessions.0.revoke_access_grant(grant_id);
            }
        }
        // Retry persistence even when the in-memory identity already matches:
        // a previous write may have failed after the ownership update.
        (
            previous_owner.is_some() && previous_owner != control.device.owner,
            persist(&local_state, &control),
        )
    };
    drop(client);
    if owner_changed {
        let _ = lan.0.lock().await.stop().await;
        let _operation = endpoint_state.operation.lock().await;
        let closed_remote = teardown_native_sessions(&sessions, &remote_ctun, &forwards)?;
        let _ = stop_local_endpoint_transport(&endpoint_state)?;
        direct_offer.0.stop().map_err(|error| error.to_string())?;
        revoke_closed_remote_sessions(&state, &remote_ctun, closed_remote).await;
        let _ = retry_pending_endpoint_cleanup(&state, &endpoint_state).await;
    }
    // Ownership changes must close the old sessions even if saving failed.
    saved
}

fn local_reset_device_id(state: &AppState, client: &ControlPlaneClient) -> Result<String, String> {
    let config = client.config();
    let signed_in_scope = config
        .account_id
        .as_deref()
        .filter(|_| config.authenticated)
        .map(|account| (config.base_url.as_str(), account));
    let local = lock(state)?;
    if !local.permits_identity_reset(signed_in_scope) {
        return Err("Sign in with the account linked to this device before resetting its ID".into());
    }
    Ok(local.device.id.0.clone())
}

/// Rotates this installation to a brand-new 12-digit device ID and install proof,
/// tearing down active transport/LAN sessions first so no stale receiver state
/// remains bound to the previous device ID.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn reset_local_device_id(
    local_state: State<'_, AppState>,
    state: State<'_, ControlPlaneState>,
    sessions: State<'_, SessionState>,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
    endpoint_state: State<'_, LocalEndpointState>,
    direct_offer: State<'_, DirectOfferState>,
    lan: State<'_, VirtualLanState>,
) -> Result<Snapshot, String> {
    let prepared_device_id = {
        let client = state.0.lock().await;
        let device_id = local_reset_device_id(&local_state, &client)?;
        // Isolation and primary selection share a server-side lock. Rejecting
        // isolation of a primary must not tear down its local connections.
        client.make_device_ineligible_for_reset(&device_id).await?;
        device_id
    };
    let _ = lan.0.lock().await.stop().await;
    let _operation = endpoint_state.operation.lock().await;
    let closed_remote = teardown_native_sessions(&sessions, &remote_ctun, &forwards)?;
    let _ = stop_local_endpoint_transport(&endpoint_state)?;
    direct_offer.0.stop().map_err(|error| error.to_string())?;
    revoke_closed_remote_sessions(&state, &remote_ctun, closed_remote).await;
    let _ = retry_pending_endpoint_cleanup(&state, &endpoint_state).await;

    // Recheck account and installation after teardown before discarding the
    // prepared identity. A second reset cannot rotate a replacement ID.
    let mut client = state.0.lock().await;
    let old_device_id = local_reset_device_id(&local_state, &client)?;
    if old_device_id != prepared_device_id {
        return Err("The device ID changed during reset. Try again from the current device.".into());
    }
    // Repeat the isolation check while holding the enrollment mutex in case a
    // previously unclaimed device became owned during the teardown.
    client.make_device_ineligible_for_reset(&old_device_id).await?;
    let (identity, fresh) =
        installation_identity::reset_device_identity(&local_state.persistence, &old_device_id)
            .map_err(|error| error.to_string())?;
    {
        let mut guard = lock(&local_state)?;
        *guard = fresh;
    }

    // Best-effort control-plane enrollment when signed in; if offline or transient
    // network errors occur, keep the new local identity and let App.tsx's
    // `control_plane_ensure_local_device` effect retry enrollment automatically.
    client.set_local_device_id(identity.device_id.clone());
    let config = client.config();
    if config.authenticated {
        if let Some(account_id) = config.account_id.clone() {
            let enrolled = match client
                .register_device(
                    identity.device_id.clone(),
                    identity.proof.clone(),
                    Some(device_information::hostname()),
                )
                .await
            {
                Ok(()) => true,
                Err(error) if error.contains("409") => true,
                Err(_) => false,
            };
            if enrolled
                && client
                    .claim(
                        identity.device_id.clone(),
                        true,
                        Some(identity.proof.clone()),
                    )
                    .await
                    .is_ok()
            {
                let mut guard = lock(&local_state)?;
                let _ = guard.sync_authenticated_owner(
                    &config.base_url,
                    &account_id,
                    config.email.as_deref().unwrap_or(&account_id),
                );
                let _ = persist(&local_state, &guard);
            }
        }
    }
    drop(client);

    let guard = lock(&local_state)?;
    Ok(build_snapshot(&guard))
}
fn require_primary_device_settings_window(window: &tauri::WebviewWindow) -> Result<(), String> {
    if window.label() != "main" {
        return Err("Open the main app to manage primary device approval".into());
    }
    Ok(())
}

#[tauri::command]
fn present_main_prompt(window: tauri::WebviewWindow) -> Result<(), String> {
    require_primary_device_settings_window(&window)?;
    #[cfg(desktop)]
    {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
    Ok(())
}

#[tauri::command]
async fn primary_device_status(
    pending_only: Option<bool>,
    window: tauri::WebviewWindow,
    state: State<'_, ControlPlaneState>,
) -> Result<control_plane_client::PrimaryDeviceStatus, String> {
    require_primary_device_settings_window(&window)?;
    let client = state.0.lock().await.primary_status_reader();
    let status = client.primary_device_status(pending_only.unwrap_or(false)).await?;
    if !client.account_epoch_live() {
        return Err("Account changed during request".into());
    }
    Ok(status)
}

#[tauri::command]
async fn request_primary_recovery_code(
    window: tauri::WebviewWindow,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    require_primary_device_settings_window(&window)?;
    state.0.lock().await.request_primary_recovery_code().await
}

#[tauri::command]
async fn set_primary_device(
    target_device_id: String,
    recovery_code: Option<String>,
    password: Option<String>,
    totp_code: Option<String>,
    window: tauri::WebviewWindow,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    require_primary_device_settings_window(&window)?;
    state.0.lock().await.set_primary_device(
        &target_device_id, recovery_code.as_deref(), password.as_deref(), totp_code.as_deref(),
    ).await
}

#[tauri::command]
async fn decide_primary_device_request(
    request_id: String,
    decision: control_plane_client::PrimaryDeviceDecision,
    password: Option<String>,
    totp_code: Option<String>,
    window: tauri::WebviewWindow,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    require_primary_device_settings_window(&window)?;
    state.0.lock().await.decide_primary_device_request(
        &request_id, decision, password.as_deref(), totp_code.as_deref(),
    ).await
}

#[tauri::command]
async fn control_plane_device_presence(
    device_id: String,
    online: bool,
    local_state: State<'_, AppState>,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    let device_id = require_local_device_id(&device_id, &local_state)?;
    let mut client = state.0.lock().await;
    require_local_device_id(&device_id, &local_state)?;
    let install_proof = client.installation_proof(&device_id)?;
    client.presence(device_id, install_proof, online).await
}
#[tauri::command]
async fn control_plane_claim_device(
    device_id: String,
    local_confirmation: bool,
    local_state: State<'_, AppState>,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    if !local_confirmation {
        return Err("Local confirmation is required before claiming this device".into());
    }
    let device_id = require_local_device_id(&device_id, &local_state)?;
    // Local confirmation is a UI intent gate. The server independently verifies
    // the installation proof, which must remain in native memory.
    let install_proof =
        Some(installation_identity::existing_proof(&device_id).map_err(|error| error.to_string())?);
    let client = state.0.lock().await;
    require_local_device_id(&device_id, &local_state)?;
    client.claim(device_id, local_confirmation, install_proof).await
}
/// Starts the target-side rendezvous WSS receiver using device credentials
/// held only inside the Rust control-plane client. The webview supplies an ID
/// only; it cannot read, replace, or serialize the installation proof.
#[tauri::command]
async fn start_direct_offer_agent(
    request: DirectOfferAgentStartRequest,
    control_plane: State<'_, ControlPlaneState>,
    direct_offer: State<'_, DirectOfferState>,
    local_state: State<'_, AppState>,
) -> Result<direct_offer_agent::DirectOfferStatus, String> {
    let device_id = require_local_device_id(&request.device_id, &local_state)?;
    if device_id.is_empty()
        || device_id.len() > 128
        || !device_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err("Invalid device ID".into());
    }
    let credentials = control_plane
        .0
        .lock()
        .await
        .device_wss_credentials(&device_id)?;
    {
        let local = lock(&local_state)?;
        if local.device.status != DeviceStatus::Active {
            return Err("Device must be active to receive connections".into());
        }
        if !local.receive_enabled || local.device.id.0 != device_id {
            return Err("Incoming receive is paused; enable manual receiving before starting the offer agent".into());
        }
        direct_offer
            .0
            .set_connection_methods(local.connection_methods)
            .map_err(|e| e.to_string())?;
        direct_offer
            .0
            .set_ssh_resident_policy(
                local
                    .resident_ssh
                    .clone()
                    .filter(|_| local.connection_methods.security_code),
            )
            .map_err(|e| e.to_string())?;
        direct_offer
            .0
            .set_forward_resident_policy(
                local
                    .resident_forward
                    .clone()
                    .filter(|_| local.connection_methods.security_code),
            )
            .map_err(|e| e.to_string())?;
        direct_offer
            .0
            .set_usb_resident_policy(
                local
                    .resident_usb
                    .clone()
                    .filter(|_| local.connection_methods.security_code),
            )
            .map_err(|e| e.to_string())?;
        let mut persisted_usb = local.usb_policy();
        if persisted_usb.enabled && !remote_usb::sharing_supported() {
            persisted_usb.enabled = false;
        }
        let _ = direct_offer.0.configure_usb(persisted_usb);
        direct_offer
            .0
            .set_unattended_access_enabled(local.unattended_access_enabled)
            .map_err(|e| e.to_string())?;
        direct_offer
            .0
            .start(credentials)
            .map_err(|error| error.to_string())?;
    }
    direct_offer.0.status().map_err(|error| error.to_string())
}
#[tauri::command]
async fn stop_direct_offer_agent(
    app: tauri::AppHandle,
    control_plane: State<'_, ControlPlaneState>,
    direct_offer: State<'_, DirectOfferState>,
    endpoint_state: State<'_, LocalEndpointState>,
    sessions: State<'_, SessionState>,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
) -> Result<EndpointCleanupStatus, String> {
    // The local listener only accepts bindings installed by this signal agent.
    // Stop local transport before the best-effort remote withdrawal, even when
    // the control plane is unavailable.
    let _operation = endpoint_state.operation.lock().await;
    let closed_remote = teardown_native_sessions(&sessions, &remote_ctun, &forwards)?;
    let _ = stop_local_endpoint_transport(&endpoint_state)?;
    direct_offer.0.stop().map_err(|error| error.to_string())?;
    connection_window::sync_now(&app);
    let direct_cleanup_pending =
        revoke_closed_remote_sessions(&control_plane, &remote_ctun, closed_remote).await;
    let remote_cleanup_pending = retry_pending_endpoint_cleanup(&control_plane, &endpoint_state)
        .await
        .is_err();
    Ok(EndpointCleanupStatus {
        remote_cleanup_pending: remote_cleanup_pending || direct_cleanup_pending,
    })
}
#[tauri::command]
fn direct_offer_agent_status(
    direct_offer: State<'_, DirectOfferState>,
) -> Result<direct_offer_agent::DirectOfferStatus, String> {
    direct_offer.0.status().map_err(|error| error.to_string())
}
/// Decides a target-side pending direct offer using only its opaque session id.
/// Offer contents and signaling credentials remain inside the Rust agent.
#[tauri::command]
async fn decide_pending_direct_offer(
    session_id: String,
    locally_confirmed: bool,
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    direct_offer: State<'_, DirectOfferState>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    require_connection_panel_caller(&window)?;
    if session_id.len() != 36
        || !session_id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    {
        return Err("Invalid pending direct session id".into());
    }
    direct_offer
        .0
        .decide_pending_offer(&session_id, locally_confirmed)
        .map_err(|error| error.to_string())?;
    connection_window::sync_now(&app);
    let mut control = lock(&state)?;
    control.audit.append(
        "Pending direct offer decision",
        if locally_confirmed {
            "approved=true; session_id=redacted"
        } else {
            "approved=false; session_id=redacted"
        },
    );
    persist(&state, &control)
}

#[tauri::command]
async fn present_device_connection_invitation(
    session_id: String,
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<(), String> {
    require_connection_panel_caller(&window)?;
    let status = direct_offer.0.status().map_err(|error| error.to_string())?;
    if status.pending_direct_session.as_deref() != Some(&session_id) {
        return Err("Invitation is no longer pending".into());
    }
    connection_window::synchronize(&app, &status, None, None)?;
    Ok(())
}

fn require_connection_panel_caller(window: &tauri::WebviewWindow) -> Result<(), String> {
    if matches!(window.label(), "main" | connection_window::LABEL) {
        Ok(())
    } else {
        Err("Connection controls are only available in local windows".into())
    }
}

#[tauri::command]
async fn synchronize_device_control_window(
    collapsed: Option<bool>,
    detail_expanded: Option<bool>,
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<bool, String> {
    require_connection_panel_caller(&window)?;
    let status = direct_offer.0.status().map_err(|error| error.to_string())?;
    connection_window::synchronize(&app, &status, collapsed, detail_expanded)
}

#[tauri::command]
async fn configure_device_control_dock(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    auto_hide: bool,
) -> Result<(), String> {
    require_connection_panel_caller(&window)?;
    connection_window::configure_dock(&app, auto_hide)
}

#[tauri::command]
async fn move_floating_surface(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    dx: f64,
    dy: f64,
    finished: bool,
    snap: bool,
) -> Result<&'static str, String> {
    connection_window::move_surface(&app, &window, dx, dy, finished, snap)
}

#[tauri::command]
async fn session_fab_state(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
) -> Result<connection_window::FabPresentation, String> {
    if window.label() != connection_window::FAB_LABEL {
        return Err("Only the settings FAB can read its presentation".into());
    }
    connection_window::fab_presentation(&app)
}

#[tauri::command]
async fn configure_session_fab(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    expanded: Option<bool>,
    auto_hide: Option<bool>,
) -> Result<(), String> {
    if window.label() != connection_window::FAB_LABEL {
        return Err("Only the settings FAB can change its presentation".into());
    }
    connection_window::configure_fab(&app, expanded, auto_hide)
}

#[tauri::command]
fn connection_activity_snapshot(
    window: tauri::WebviewWindow,
) -> Result<connection_activity::Snapshot, String> {
    require_connection_panel_caller(&window)?;
    Ok(connection_activity::snapshot())
}

#[tauri::command]
fn clear_connection_activity(window: tauri::WebviewWindow) -> Result<(), String> {
    require_connection_panel_caller(&window)?;
    connection_activity::clear_finished();
    Ok(())
}

/// 关闭被控端悬浮窗上的敏感操作跳动提醒。
/// 当 `alert_id` 为 `None` 时清除所有活跃提醒，并同步触发原生窗口几何尺寸回缩。
#[tauri::command]
fn dismiss_sensitive_alert(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    alert_id: Option<String>,
) -> Result<(), String> {
    require_connection_panel_caller(&window)?;
    connection_activity::dismiss_alert(alert_id.as_deref());
    connection_window::sync_now(&app);
    Ok(())
}

/// 经被控端用户在右下角悬浮窗显式点击确认后，尝试安全解除指定的 USB 锁盘并刷新提示状态。
#[tauri::command]
async fn resolve_usb_lock_alert(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    alert_id: String,
) -> Result<remote_usb::UsbLockResolution, String> {
    require_connection_panel_caller(&window)?;
    let alert = connection_activity::get_usb_lock_alert(&alert_id)
        .ok_or_else(|| "USB lock alert not found or expired".to_string())?;
    connection_activity::update_usb_lock_alert(
        &alert_id,
        "resolving",
        None,
        std::time::Duration::from_secs(30),
    );
    connection_window::sync_now(&app);
    let busid = alert.busid.clone();
    let instance_id = alert.device_instance_id.clone();
    let drive_letter = alert.drive_letter.clone();
    let blocker_process = alert.blocker_process.clone();
    let blocker_pid = alert.blocker_pid;
    let resolution = tauri::async_runtime::spawn_blocking(move || {
        remote_usb::resolve_usb_lock(
            &busid,
            instance_id.as_deref(),
            drive_letter.as_deref(),
            blocker_process.as_deref(),
            blocker_pid,
        )
    })
    .await
    .map_err(|error| error.to_string())?;
    if resolution.resolved {
        connection_activity::update_usb_lock_alert(
            &alert_id,
            "resolved",
            Some(resolution.detail_code.clone()),
            std::time::Duration::from_secs(12),
        );
    } else {
        connection_activity::update_usb_lock_alert(
            &alert_id,
            "needs_manual",
            Some(resolution.detail_code.clone()),
            std::time::Duration::from_secs(45),
        );
    }
    connection_window::sync_now(&app);
    Ok(resolution)
}

/// 关闭被控端悬浮窗上的 USB 锁盘确认提醒。
#[tauri::command]
fn dismiss_usb_lock_alert(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    alert_id: Option<String>,
) -> Result<(), String> {
    require_connection_panel_caller(&window)?;
    connection_activity::dismiss_usb_lock_alert(alert_id.as_deref());
    connection_window::sync_now(&app);
    Ok(())
}

#[tauri::command]
async fn open_local_media_settings(panel: system_devices::LocalMediaPanel) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || system_devices::open_media_settings(panel))
        .await
        .map_err(|e| e.to_string())?
}

/// 枚举本机显示器与当前分辨率，供被控端顶部悬停工具栏按需展示。
#[tauri::command]
async fn local_display_inventory() -> Result<Vec<RemoteDisplayDescriptor>, String> {
    let displays = tokio::task::spawn_blocking(desktop_control::enumerate_displays)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(displays
        .into_iter()
        .map(|display| RemoteDisplayDescriptor {
            index: display.index,
            width: display.width,
            height: display.height,
            origin_x: display.origin_x,
            origin_y: display.origin_y,
            input_width: display.input_width,
            input_height: display.input_height,
            primary: display.primary,
        })
        .collect())
}

/// 列出本机指定显示器的系统真实可用分辨率模式列表。
#[tauri::command]
async fn list_local_display_modes(
    display_index: u32,
) -> Result<remote_host_control::DisplayModesPayload, String> {
    tokio::task::spawn_blocking(move || remote_host_control::list_display_modes(display_index))
        .await
        .map_err(|e| e.to_string())?
}

/// 在本机真正切换指定显示器的物理/系统分辨率。
#[tauri::command]
async fn set_local_display_resolution(
    display_index: u32,
    width: u32,
    height: u32,
    refresh_hz: Option<u32>,
) -> Result<remote_host_control::DisplayModeOption, String> {
    tokio::task::spawn_blocking(move || {
        remote_host_control::set_display_resolution(display_index, width, height, refresh_hz)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// 读取被控端本机主机控制状态（扬声器静音、物理键鼠屏蔽、隐私屏及平台支持能力）。
#[tauri::command]
async fn get_local_host_control_state(
    direct_offer: State<'_, DirectOfferState>,
) -> Result<remote_host_control::HostControlState, String> {
    let host_ctl = direct_offer.0.host_control().clone();
    tokio::task::spawn_blocking(move || host_ctl.state())
        .await
        .map_err(|e| e.to_string())
}

/// 在被控端本地工具栏切换本机扬声器静音状态。
#[tauri::command]
async fn set_local_host_speaker_mute(
    muted: bool,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<remote_host_control::HostControlState, String> {
    let host_ctl = direct_offer.0.host_control().clone();
    tokio::task::spawn_blocking(move || host_ctl.set_local_speaker_mute(muted))
        .await
        .map_err(|e| e.to_string())?
}

/// 在被控端本地工具栏直接触发真实系统快捷动作（锁屏、任务管理器、系统设置等）。
#[tauri::command]
async fn run_local_system_action(
    action: remote_host_control::HostSystemAction,
) -> Result<String, String> {
    tokio::task::spawn_blocking(move || remote_host_control::execute_system_action(action))
        .await
        .map_err(|e| e.to_string())?
}

/// 被控端本机用户主动退出防录屏隐私遮罩窗口。
#[tauri::command]
async fn exit_local_privacy_screen(
    direct_offer: State<'_, DirectOfferState>,
) -> Result<(), String> {
    direct_offer.0.host_control().exit_local_privacy_screen()
}

#[tauri::command]
async fn device_control_window_state(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
) -> Result<connection_window::Presentation, String> {
    require_connection_panel_caller(&window)?;
    connection_window::presentation(&app)
}
/// 清洗并去重前端确认弹窗提交的 USB busid 列表，空列表返回 None。
fn normalize_approved_usb_busids(usb_busids: Option<Vec<String>>) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for raw in usb_busids? {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    (!out.is_empty()).then_some(out)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn accept_device_connection(
    session_id: String,
    permissions: direct_offer_agent::ConnectionPermissions,
    remember: Option<bool>,
    ai_tools: Option<Vec<String>>,
    default_token_limit: Option<u64>,
    usb_busids: Option<Vec<String>>,
    window: tauri::WebviewWindow,
    direct_offer: State<'_, DirectOfferState>,
    ai_share: State<'_, ai_share::AiShareState>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    require_connection_panel_caller(&window)?;
    if !lock(&state)?.receive_enabled {
        return Err("Receiving is paused".into());
    }
    // 先校验并应用本机确认窗勾选的 USB 共享策略，避免接受连接后才配置导致自撤销刚建立的会话。
    let approved_usb_policy = if permissions.usb {
        normalize_approved_usb_busids(usb_busids).map(|busids| remote_usb::UsbPolicy {
            enabled: true,
            allowed_busids: busids,
        })
    } else {
        None
    };
    if let Some(ref next_usb) = approved_usb_policy {
        direct_offer.0.configure_usb(next_usb.clone())?;
    }
    direct_offer
        .0
        .decide_device_connection(&session_id, permissions, remember.unwrap_or(false))
        .map_err(|error| error.to_string())?;
    // Sync per-session AI tool sharing allowlist & default 10M token limit after acceptance.
    if permissions.ai_share {
        if let Some((peer_id, peer_label, _host_id)) =
            direct_offer.0.active_peer_metadata(&session_id)
        {
            let _ = ai_share.sync_peer_session_grant(
                &session_id,
                &peer_id,
                &peer_label,
                true,
                ai_tools,
                default_token_limit,
            );
        }
    } else {
        ai_share.revoke_peer_session(&session_id);
    }
    let mut control = lock(&state)?;
    if let Some(next_usb) = approved_usb_policy {
        control.set_usb_policy(next_usb).map_err(|e| e.to_string())?;
    }
    control.audit.append("Device invitation accepted", format!("remember={}; desktop={}; clipboard={}; files={}; ssh={}; screenshot={}; mouse={}; keyboard={}; audio={}; microphone={}; camera={}; mirror={}; voice={}; collaboration={}; usb={}; ai_share={}; aix_control={}", remember.unwrap_or(false), permissions.desktop,permissions.clipboard,permissions.files,permissions.ssh,permissions.screenshot,permissions.mouse,permissions.keyboard,permissions.audio,permissions.microphone,permissions.camera,permissions.mirror,permissions.voice,permissions.collaboration,permissions.usb,permissions.ai_share,permissions.aix_control));
    persist(&state, &control)
}
#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn set_device_connection_permissions(
    session_id: String,
    permissions: direct_offer_agent::ConnectionPermissions,
    ai_tools: Option<Vec<String>>,
    default_token_limit: Option<u64>,
    usb_busids: Option<Vec<String>>,
    window: tauri::WebviewWindow,
    direct_offer: State<'_, DirectOfferState>,
    ai_share: State<'_, ai_share::AiShareState>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    require_connection_panel_caller(&window)?;
    // 在线调整权限时保留当前会话并同步持久化新批准的 USB busid，使远端可立即刷新/重试。
    let approved_usb_policy = if permissions.usb {
        normalize_approved_usb_busids(usb_busids).map(|busids| remote_usb::UsbPolicy {
            enabled: true,
            allowed_busids: busids,
        })
    } else {
        None
    };
    if let Some(ref next_usb) = approved_usb_policy {
        direct_offer
            .0
            .apply_usb_policy_for_session(&session_id, next_usb.clone())?;
    }
    direct_offer
        .0
        .set_connection_permissions(&session_id, permissions)
        .map_err(|error| error.to_string())?;
    if permissions.ai_share {
        if let Some((peer_id, peer_label, _host_id)) =
            direct_offer.0.active_peer_metadata(&session_id)
        {
            let _ = ai_share.sync_peer_session_grant(
                &session_id,
                &peer_id,
                &peer_label,
                true,
                ai_tools,
                default_token_limit,
            );
        }
    } else {
        ai_share.revoke_peer_session(&session_id);
    }
    let mut control = lock(&state)?;
    if let Some(next_usb) = approved_usb_policy {
        control.set_usb_policy(next_usb).map_err(|e| e.to_string())?;
    }
    control.audit.append("Device connection permissions changed", format!("desktop={}; clipboard={}; files={}; ssh={}; screenshot={}; mouse={}; keyboard={}; audio={}; microphone={}; camera={}; mirror={}; voice={}; collaboration={}; usb={}; ai_share={}; aix_control={}", permissions.desktop,permissions.clipboard,permissions.files,permissions.ssh,permissions.screenshot,permissions.mouse,permissions.keyboard,permissions.audio,permissions.microphone,permissions.camera,permissions.mirror,permissions.voice,permissions.collaboration,permissions.usb,permissions.ai_share,permissions.aix_control));
    persist(&state, &control)
}
#[tauri::command]
fn end_device_connection(
    session_id: Option<String>,
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<(), String> {
    require_connection_panel_caller(&window)?;
    match session_id {
        Some(id) => direct_offer.0.revoke_connection(&id),
        None => direct_offer.0.revoke_current_binding(),
    }
    .map_err(|error| error.to_string())?;
    connection_window::sync_now(&app);
    Ok(())
}
#[tauri::command]
fn configure_desktop_consent(
    locally_confirmed: bool,
    direct_offer: State<'_, DirectOfferState>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if !locally_confirmed {
        return Err("Desktop capture/input requires local confirmation".into());
    }
    direct_offer
        .0
        .set_desktop_consent(true)
        .map_err(|error| error.to_string())?;
    let mut control = lock(&state)?;
    control.audit.append(
        "Desktop endpoint consent changed",
        "enabled=true; content=omitted",
    );
    persist(&state, &control)
}
#[tauri::command]
fn revoke_desktop_consent(
    locally_confirmed: bool,
    direct_offer: State<'_, DirectOfferState>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if !locally_confirmed {
        return Err("Revoking desktop consent requires local confirmation".into());
    }
    direct_offer
        .0
        .set_desktop_consent(false)
        .map_err(|error| error.to_string())?;
    let mut control = lock(&state)?;
    control.audit.append(
        "Desktop endpoint consent revoked",
        "enabled=false; content=omitted",
    );
    persist(&state, &control)
}
#[tauri::command]
fn configure_clipboard_consent(
    locally_confirmed: bool,
    direct_offer: State<'_, DirectOfferState>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if !locally_confirmed {
        return Err("Clipboard consent requires local confirmation".into());
    }
    direct_offer
        .0
        .set_clipboard_consent(true)
        .map_err(|error| error.to_string())?;
    let mut control = lock(&state)?;
    control.audit.append(
        "Clipboard endpoint consent changed",
        "enabled=true; content=omitted",
    );
    persist(&state, &control)
}
#[tauri::command]
fn revoke_clipboard_consent(
    locally_confirmed: bool,
    direct_offer: State<'_, DirectOfferState>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if !locally_confirmed {
        return Err("Revoking clipboard consent requires local confirmation".into());
    }
    direct_offer
        .0
        .set_clipboard_consent(false)
        .map_err(|error| error.to_string())?;
    let mut control = lock(&state)?;
    control.audit.append(
        "Clipboard endpoint consent revoked",
        "enabled=false; content=omitted",
    );
    persist(&state, &control)
}
/// Explicit local action that creates a short-lived, ephemeral pinned CTUN
/// endpoint and publishes authenticated candidates, including native STUN,
/// TURN, and opaque relay fallback when configured, with the public DER pin
/// through the proof-authenticated control-plane API.
#[tauri::command]
async fn start_local_direct_endpoint(
    request: DirectOfferAgentStartRequest,
    control_plane: State<'_, ControlPlaneState>,
    direct_offer: State<'_, DirectOfferState>,
    endpoint_state: State<'_, LocalEndpointState>,
    ssh: State<'_, SshState>,
    state: State<'_, AppState>,
) -> Result<direct_offer_agent::BrowserLocalEndpointStatus, String> {
    start_local_direct_endpoint_inner(
        &request.device_id,
        &control_plane,
        &direct_offer,
        &endpoint_state,
        &ssh,
        &state,
    )
    .await
}

/// Emits sanitized non-secret diagnostic messages to Android `logcat` (`aixnn_rust` tag).
/// Android app processes discard `stderr`/`eprintln!`, so native transport diagnostics route
/// through `__android_log_write` in `liblog.so`. Never pass tokens, proofs, or credentials.
pub(crate) fn android_diag_log(message: &str) {
    #[cfg(target_os = "android")]
    {
        #[link(name = "log")]
        extern "C" {
            fn __android_log_write(
                prio: libc::c_int,
                tag: *const libc::c_char,
                text: *const libc::c_char,
            ) -> libc::c_int;
        }
        const ANDROID_LOG_INFO: libc::c_int = 4;
        let sanitized = message.replace('\0', " ");
        if let Ok(c_msg) = std::ffi::CString::new(sanitized) {
            unsafe {
                __android_log_write(ANDROID_LOG_INFO, c"aixnn_rust".as_ptr(), c_msg.as_ptr());
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = message;
    }
}

/// Selects the first non-empty OS username from environment candidates.
fn resolve_local_os_username(
    env_user: Option<&str>,
    env_username: Option<&str>,
    env_logname: Option<&str>,
) -> Option<String> {
    [env_user, env_username, env_logname]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|value| !value.is_empty())
        .map(str::to_owned)
}

/// Resolves the local OS username for embedded/loopback SSH binding without
/// failing inside Android/iOS sandboxes where `USER` is omitted from environ.
fn local_os_username() -> Result<String, String> {
    let valid_ssh_user = |candidate: &str| {
        ssh_session::validate_target(&ssh_session::SshTarget {
            host: "127.0.0.1".into(),
            user: candidate.to_owned(),
            port: 22,
        })
        .is_ok()
    };

    if let Some(name) = resolve_local_os_username(
        std::env::var("USER").ok().as_deref(),
        std::env::var("USERNAME").ok().as_deref(),
        std::env::var("LOGNAME").ok().as_deref(),
    )
    .filter(|candidate| valid_ssh_user(candidate))
    {
        return Ok(name);
    }

    #[cfg(unix)]
    {
        // Android/iOS app sandboxes strip USER/LOGNAME from environ, so inspect
        // the effective uid entry (`getpwuid(getuid())`) when available.
        let pw = unsafe { libc::getpwuid(libc::getuid()) };
        if !pw.is_null() {
            let name_ptr = unsafe { (*pw).pw_name };
            if !name_ptr.is_null() {
                if let Ok(name) = unsafe { std::ffi::CStr::from_ptr(name_ptr) }.to_str() {
                    let trimmed = name.trim();
                    if !trimmed.is_empty() && valid_ssh_user(trimmed) {
                        return Ok(trimmed.to_owned());
                    }
                }
            }
        }
    }

    #[cfg(target_os = "android")]
    return Ok("android".to_owned());

    #[cfg(target_os = "ios")]
    return Ok("mobile".to_owned());

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Err("Current OS user is unavailable for the local endpoint SSH service".to_owned())
}

async fn start_local_direct_endpoint_inner(
    requested_device_id: &str,
    control_plane: &ControlPlaneState,
    direct_offer: &DirectOfferState,
    endpoint_state: &LocalEndpointState,
    ssh: &SshState,
    state: &AppState,
) -> Result<direct_offer_agent::BrowserLocalEndpointStatus, String> {
    let device_id = require_local_device_id(requested_device_id, state)?;
    if device_id.is_empty() || device_id.len() > 128 {
        return Err("Invalid device ID".into());
    }
    if !lock(state)?.receive_enabled {
        return Err(
            "Incoming receive is paused; enable manual receiving before starting the endpoint"
                .into(),
        );
    }
    let current_signal_generation = direct_offer.0.ready_signal_generation();
    let _operation = endpoint_state.operation.lock().await;
    let needs_hard_reset = {
        let mut lifecycle = endpoint_state
            .lifecycle
            .lock()
            .map_err(|_| "Local endpoint state unavailable".to_owned())?;
        lifecycle.draining.retain(|service| !service.is_stopped());
        let same_device_running = lifecycle
            .endpoint
            .as_ref()
            .filter(|ep| ep.device_id == device_id)
            .map(|ep| {
                (
                    ep.service.status(),
                    ep.service.relay_needs_rotation(),
                    ep.signal_generation,
                )
            });
        if let Some((live_status, relay_needs_rotation, published_signal_generation)) =
            same_device_running.filter(|(s, _, _)| s.running)
        {
            // Keep the listener untouched only while a consent prompt is awaiting
            // user approval, its relay registration is still healthy/fresh, AND
            // it belongs to the current authenticated signaling connection.
            // Active sessions no longer block rotation because retire_gracefully()
            // keeps existing QUIC listeners alive in `lifecycle.draining`.
            if direct_offer.0.has_pending_consent()
                && !relay_needs_rotation
                && current_signal_generation == Some(published_signal_generation)
            {
                return Ok(live_status.into());
            }
        }
        lifecycle
            .endpoint
            .as_ref()
            .is_some_and(|ep| ep.device_id != device_id)
            || lifecycle.pending_cleanup_device_id.is_some()
    };
    if needs_hard_reset {
        let _ = stop_local_endpoint_transport(endpoint_state)?;
        retry_pending_endpoint_cleanup(control_plane, endpoint_state).await?;
    }
    direct_offer
        .0
        .require_ready()
        .map_err(|error| error.to_string())?;
    // 在调用 publish_direct_endpoint 之前捕获当前代际号：若发布 HTTP 请求在途期间
    // WSS 恰好闪断并重连，保存的代际号将落后于最新的 ready_signal_generation()，
    // 维护协程即可立即感知并触发干净的重新发布。
    let published_signal_generation = direct_offer
        .0
        .ready_signal_generation()
        .ok_or_else(|| direct_offer_agent::DirectOfferError::NotReady.to_string())?;
    let user = local_os_username()?;
    let (direct_networks, port_forwards) = {
        let local = lock(state)?;
        (
            local.direct_network_policy().networks,
            local.port_forward_destinations(),
        )
    };
    let turn_credentials = if std::env::var("AIXNN_TURN_SERVER")
        .ok()
        .is_some_and(|value| !value.trim().is_empty())
        && (std::env::var("AIXNN_TURN_USERNAME").is_err()
            || std::env::var("AIXNN_TURN_CREDENTIAL").is_err())
    {
        Some(
            control_plane
                .0
                .lock()
                .await
                .issue_device_turn_credentials(&device_id)
                .await?,
        )
    } else {
        None
    };
    let mut route_nonce = [0u8; 32];
    getrandom::fill(&mut route_nonce).map_err(|_| "Unable to create relay route")?;
    let relay_route = format!(
        "relay-{}",
        route_nonce
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    // Request a 9-minute relay assignment (within the server's 10-minute cap)
    // while publishing a 5-minute advertisement rotated at 3.5 minutes, so a
    // 60-second consent prompt near rotation never outlives its relay route.
    let managed_relay = control_plane
        .0
        .lock()
        .await
        .assign_device_relay(
            &device_id,
            &relay_route,
            chrono::Utc::now() + chrono::Duration::minutes(9),
        )
        .await?;
    match &managed_relay {
        Some(assigned) => android_diag_log(&format!(
            "assign_device_relay: managed addr={} has_wss={}",
            assigned.address,
            assigned.websocket_url.is_some()
        )),
        None => android_diag_log("assign_device_relay: none (legacy)"),
    }
    let service = Arc::new(
        direct_offer_agent::LocalEndpointService::start_with_managed_relay(
            direct_offer.0.clone(),
            ssh.0.clone(),
            user,
            port_forwards,
            direct_networks,
            turn_credentials,
            managed_relay.as_ref(),
        )
        .map_err(|error| error.to_string())?,
    );
    if let Some(assigned) = &managed_relay {
        if let Err(error) = service.register_relay(&assigned.registration).await {
            android_diag_log(&format!("register_relay failed: {error}"));
            service.stop_transport();
            return Err(error.to_string());
        }
        android_diag_log("register_relay ok");
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let lan_publisher = Some(
        lan_discovery::LanPublisher::start(
            &device_id,
            &device_id,
            std::env::consts::OS,
            service.fingerprint(),
            &service.candidates(),
        )
        .inspect_err(|_| service.stop_transport())?,
    );
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let lan_publisher = {
        // Mobile sandboxes may forbid mDNS multicast sockets; treat LAN discovery
        // as best-effort so direct QUIC and managed relay endpoints stay reachable.
        lan_discovery::LanPublisher::start(
            &device_id,
            &device_id,
            std::env::consts::OS,
            service.fingerprint(),
            &service.candidates(),
        )
        .ok()
    };
    let relay_metadata = service.relay_metadata();
    let relay = relay_metadata
        .as_ref()
        .map(|(address, route)| (address.as_str(), route.as_str()));
    let turn_candidate = service
        .turn_candidate()
        .map(|candidate| candidate.to_string());
    let publish = control_plane
        .0
        .lock()
        .await
        .publish_direct_endpoint(control_plane_client::DirectEndpointPublication {
            device_id: &device_id,
            candidates: &service.candidates(),
            certificate_der_b64: service.certificate_der_b64(),
            certificate_fingerprint: service.fingerprint(),
            expires_at: service.expires_at(),
            relay,
            relay_node_id: managed_relay
                .as_ref()
                .map(|assigned| assigned.node_id.as_str()),
            turn_candidate: turn_candidate.as_deref(),
            allow_public_candidates: service.allow_public_sources,
        })
        .await;
    let relay_registration = match publish {
        Ok(registration) => {
            android_diag_log(&format!(
                "publish_direct_endpoint ok: candidates={:?} has_relay={} has_turn={} allow_public={} has_legacy_reg={}",
                service.candidates(),
                relay.is_some(),
                turn_candidate.is_some(),
                service.allow_public_sources,
                registration.is_some()
            ));
            registration
        }
        Err(error) => {
            android_diag_log(&format!("publish_direct_endpoint failed: {error}"));
            service.stop_transport();
            return Err(error);
        }
    };
    match (relay_metadata.is_some(), relay_registration) {
        (false, None) => {}
        (true, Some(registration)) => {
            // Managed relays are already registered above with the longer
            // assignment lease; legacy relays receive their token here.
            if managed_relay.is_none() {
                if let Err(error) = service.register_relay(&registration).await {
                    service.stop_transport();
                    let _ = control_plane
                        .0
                        .lock()
                        .await
                        .unpublish_direct_endpoint(&device_id)
                        .await;
                    return Err(error.to_string());
                }
            }
        }
        _ => {
            service.stop_transport();
            let _ = control_plane
                .0
                .lock()
                .await
                .unpublish_direct_endpoint(&device_id)
                .await;
            return Err("Control plane returned incomplete relay registration metadata".into());
        }
    }
    let status = service.status();
    let mut lifecycle = endpoint_state
        .lifecycle
        .lock()
        .map_err(|_| "Local endpoint state unavailable".to_owned())?;
    lifecycle.draining.retain(|retired| !retired.is_stopped());
    if let Some(previous) = lifecycle.endpoint.replace(PublishedLocalEndpoint {
        device_id: device_id.to_owned(),
        service,
        signal_generation: published_signal_generation,
        _lan_publisher: lan_publisher,
    }) {
        previous
            .service
            .retire_gracefully(std::time::Duration::from_secs(75));
        lifecycle.draining.push(previous.service);
    }
    Ok(status.into())
}
/// Evaluates whether the currently published local endpoint must be refreshed.
/// Crucially, a change in `signal_generation` means the control-plane WSS
/// reconnected after `close_device_receiver` deleted `device_endpoint_advertisements`,
/// so the endpoint must be republished immediately rather than waiting up to 3.5 minutes.
fn evaluate_published_endpoint_refresh(
    running: bool,
    relay_needs_rotation: bool,
    published_signal_generation: u64,
    current_signal_generation: u64,
    expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> (bool, bool, bool) {
    let signal_reconnected = published_signal_generation != current_signal_generation;
    let published_valid = running && !relay_needs_rotation && !signal_reconnected;
    let needs_refresh = !running
        || relay_needs_rotation
        || signal_reconnected
        || expires_at.is_none_or(|expires| expires <= now + chrono::Duration::seconds(90));
    (published_valid, signal_reconnected, needs_refresh)
}

fn receiving_device_id(state: &AppState) -> Option<String> {
    let local = lock(state).ok()?;
    (local.receive_enabled
        && local.device.status == DeviceStatus::Active
        && !local.device.id.0.is_empty())
    .then(|| local.device.id.0.clone())
}

// Relay renewal and endpoint publication can still be in flight when a
// heartbeat expires. Give signaling its own waiter so it can reconnect then.
fn spawn_signal_maintenance(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let direct_offer = app.state::<DirectOfferState>();
        let notifier = direct_offer.0.signal_state_notifier();
        loop {
            let changed = notifier.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if direct_offer.0.status().is_ok_and(|status| !status.running) {
                if let Some(device_id) = receiving_device_id(&state) {
                    // Recheck the local identity and receive policy after loading
                    // credentials. The agent rejects concurrent start attempts.
                    let _ = start_direct_offer_agent(
                        DirectOfferAgentStartRequest { device_id },
                        app.state::<ControlPlaneState>(),
                        direct_offer.clone(),
                        state.clone(),
                    )
                    .await;
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
            }
            tokio::select! {
                _ = changed => {}
                _ = tokio::time::sleep(std::time::Duration::from_secs(15)) => {}
            }
        }
    });
}

fn spawn_local_endpoint_maintenance(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));
        // A slow control plane must not trigger a burst of overdue publishes.
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut publish_retry_secs = 2u64;
        // 先消耗首次立即触发的 tick，使循环尾部统一在 15 秒定时器与 WSS 状态通知间等待。
        interval.tick().await;
        loop {
            // 在读取运行状态与端点代际前预先启用 Notify，防止检查与 await 之间丢失唤醒。
            let notifier = app
                .try_state::<DirectOfferState>()
                .map(|direct_offer| direct_offer.0.signal_state_notifier());
            let notified = notifier.as_deref().map(tokio::sync::Notify::notified);
            tokio::pin!(notified);
            if let Some(fut) = notified.as_mut().as_pin_mut() {
                fut.enable();
            }

            if let (
                Some(state),
                Some(direct_offer),
                Some(endpoint_state),
                Some(control_plane),
                Some(ssh),
            ) = (
                app.try_state::<AppState>(),
                app.try_state::<DirectOfferState>(),
                app.try_state::<LocalEndpointState>(),
                app.try_state::<ControlPlaneState>(),
                app.try_state::<SshState>(),
            ) {
                if let (Some(device_id), Ok(agent_status)) =
                    (receiving_device_id(&state), direct_offer.0.status())
                {
                    if let Some(current_signal_generation) =
                        direct_offer.0.ready_signal_generation()
                    {
                        // Renew relay capability tokens on draining listeners that still carry
                        // live QUIC connections so tunnels longer than 9 minutes never drop.
                        let draining_renewals: Vec<(
                            Arc<direct_offer_agent::LocalEndpointService>,
                            String,
                        )> = endpoint_state
                            .lifecycle
                            .lock()
                            .map(|lifecycle| {
                                lifecycle
                                    .draining
                                    .iter()
                                    .filter(|service| {
                                        service.has_live_connections()
                                            && service.relay_needs_renewal()
                                    })
                                    .filter_map(|service| {
                                        service
                                            .relay_route()
                                            .map(|route| (service.clone(), route))
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        for (draining_service, route) in draining_renewals {
                            match control_plane
                                .0
                                .lock()
                                .await
                                .assign_device_relay(
                                    &device_id,
                                    &route,
                                    chrono::Utc::now() + chrono::Duration::minutes(9),
                                )
                                .await
                            {
                                Ok(Some(assigned)) => {
                                    match draining_service
                                        .register_relay(&assigned.registration)
                                        .await
                                    {
                                        Ok(()) => android_diag_log("draining relay renewal ok"),
                                        Err(error) => android_diag_log(&format!(
                                            "draining relay re-register failed: {error}"
                                        )),
                                    }
                                }
                                Ok(None) => {}
                                Err(error) => android_diag_log(&format!(
                                    "draining relay assign failed: {error}"
                                )),
                            }
                        }
                        let (
                            published_valid,
                            relay_needs_rotation,
                            signal_reconnected,
                            prev_gen,
                            needs_refresh,
                        ) = endpoint_state
                            .lifecycle
                            .lock()
                            .map(|lifecycle| match &lifecycle.endpoint {
                                Some(published) if published.device_id == device_id => {
                                    let status = published.service.status();
                                    let relay_rotate = published.service.relay_needs_rotation();
                                    let (valid, reconnected, refresh) =
                                        evaluate_published_endpoint_refresh(
                                            status.running,
                                            relay_rotate,
                                            published.signal_generation,
                                            current_signal_generation,
                                            status.expires_at,
                                            chrono::Utc::now(),
                                        );
                                    (
                                        valid,
                                        relay_rotate,
                                        reconnected,
                                        published.signal_generation,
                                        refresh,
                                    )
                                }
                                _ => (false, false, false, 0, true),
                            })
                            .unwrap_or((false, false, false, 0, false));
                        // Pause rotation only while a consent prompt awaits user decision AND
                        // the published endpoint + relay registration + signal gen are still healthy.
                        if agent_status.pending_direct_session.is_some() && published_valid {
                            android_diag_log("maintenance skipped: pending_consent=true");
                        } else if needs_refresh {
                            if signal_reconnected {
                                android_diag_log(&format!(
                                    "maintenance republishing endpoint: signal_reconnected prev_gen={prev_gen} cur_gen={current_signal_generation}"
                                ));
                                desktop_control::append_desktop_stream_diag(&format!(
                                    "endpoint_maint republish reason=signal_reconnected prev_gen={prev_gen} cur_gen={current_signal_generation}"
                                ));
                            } else if relay_needs_rotation {
                                android_diag_log(
                                    "maintenance rotating endpoint: relay_needs_rotation=true",
                                );
                            }
                            if let Err(error) = start_local_direct_endpoint_inner(
                                &device_id,
                                &control_plane,
                                &direct_offer,
                                &endpoint_state,
                                &ssh,
                                &state,
                            )
                            .await
                            {
                                android_diag_log(&format!(
                                    "maintenance start_local_direct_endpoint err={error}"
                                ));
                                if !published_valid {
                                    desktop_control::append_desktop_stream_diag(&format!(
                                        "endpoint_maint publish_failed generation={current_signal_generation} retry_s={publish_retry_secs}"
                                    ));
                                    interval.reset_after(std::time::Duration::from_secs(publish_retry_secs));
                                    publish_retry_secs = (publish_retry_secs * 2).min(15);
                                }
                            } else {
                                publish_retry_secs = 2;
                                if !published_valid {
                                    desktop_control::append_desktop_stream_diag(&format!(
                                        "endpoint_maint published generation={current_signal_generation}"
                                    ));
                                }
                            }
                        }
                    }
                }
            }

            match notified.as_pin_mut() {
                Some(fut) => {
                    tokio::select! {
                        _ = interval.tick() => {}
                        _ = fut => {}
                    }
                }
                None => {
                    interval.tick().await;
                }
            }
        }
    });
}

#[tauri::command]
async fn stop_local_direct_endpoint(
    control_plane: State<'_, ControlPlaneState>,
    endpoint_state: State<'_, LocalEndpointState>,
    sessions: State<'_, SessionState>,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
) -> Result<EndpointCleanupStatus, String> {
    let _operation = endpoint_state.operation.lock().await;
    let closed_remote = teardown_native_sessions(&sessions, &remote_ctun, &forwards)?;
    let _ = stop_local_endpoint_transport(&endpoint_state)?;
    let remote_cleanup_pending = retry_pending_endpoint_cleanup(&control_plane, &endpoint_state)
        .await
        .is_err();
    Ok(EndpointCleanupStatus {
        remote_cleanup_pending: remote_cleanup_pending
            || revoke_closed_remote_sessions(&control_plane, &remote_ctun, closed_remote).await,
    })
}
fn browser_local_endpoint_status(
    status: Option<direct_offer_agent::LocalEndpointStatus>,
) -> direct_offer_agent::BrowserLocalEndpointStatus {
    status
        .map(direct_offer_agent::BrowserLocalEndpointStatus::from)
        .unwrap_or(direct_offer_agent::BrowserLocalEndpointStatus {
            running: false,
            state: "stopped",
            candidate_count: 0,
            expires_at: None,
            reachability: "not running; direct endpoint stopped",
            cleanup_pending: false,
        })
}

#[tauri::command]
fn local_direct_endpoint_status(
    endpoint_state: State<'_, LocalEndpointState>,
) -> Result<direct_offer_agent::BrowserLocalEndpointStatus, String> {
    let mut lifecycle = endpoint_state
        .lifecycle
        .lock()
        .map_err(|_| "Local endpoint state unavailable".to_owned())?;
    let status = lifecycle.endpoint.as_ref().map(|endpoint| {
        let mut status = endpoint.service.status();
        // Mark unhealthy relay endpoints as stopped so frontend polling recovers promptly.
        if endpoint.service.relay_needs_rotation() && !endpoint.service.is_relay_healthy() {
            status.running = false;
        }
        status
    });
    if status.as_ref().is_some_and(|status| !status.running) {
        if let Some(endpoint) = lifecycle.endpoint.take() {
            lifecycle.pending_cleanup_device_id = Some(endpoint.device_id);
        }
    }
    let mut browser = browser_local_endpoint_status(status);
    if lifecycle.pending_cleanup_device_id.is_some() {
        browser.reachability = "stopped locally; control-plane withdrawal pending retry";
        browser.cleanup_pending = true;
    }
    Ok(browser)
}

/// Browses the real mDNS service and returns only browser-safe metadata.
/// Resolved candidates and certificate pins remain native-only for the
/// authenticated, exact-pinned CTUN connection path.
#[tauri::command]
async fn discover_lan_devices(
    duration_ms: Option<u64>,
) -> Result<Vec<lan_discovery::BrowserLanPeer>, String> {
    let duration =
        std::time::Duration::from_millis(duration_ms.unwrap_or(3_000).clamp(250, 10_000));
    let peers = tokio::task::spawn_blocking(move || lan_discovery::browse(duration))
        .await
        .map_err(|_| "LAN discovery task failed".to_owned())??;
    Ok(peers
        .iter()
        .map(lan_discovery::NativeLanPeer::browser_metadata)
        .collect())
}

#[tauri::command]
async fn retry_local_direct_endpoint_cleanup(
    control_plane: State<'_, ControlPlaneState>,
    endpoint_state: State<'_, LocalEndpointState>,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<EndpointCleanupStatus, String> {
    let _operation = endpoint_state.operation.lock().await;
    let direct_cleanup_pending =
        revoke_closed_remote_sessions(&control_plane, &remote_ctun, Vec::new()).await;
    let endpoint_cleanup_pending = retry_pending_endpoint_cleanup(&control_plane, &endpoint_state)
        .await
        .is_err();
    Ok(EndpointCleanupStatus {
        remote_cleanup_pending: endpoint_cleanup_pending || direct_cleanup_pending,
    })
}
#[tauri::command]
fn configure_port_forward_destination(
    request: PortForwardDestinationRequest,
    state: State<'_, AppState>,
    endpoint_state: State<'_, LocalEndpointState>,
) -> Result<(), String> {
    if !request.locally_confirmed {
        return Err("Local owner confirmation is required".into());
    }
    let updated = {
        let mut control = lock(&state)?;
        if control
            .device
            .owner
            .as_ref()
            .is_none_or(|owner| owner.0 != request.account_id)
        {
            return Err("Only the local device owner can configure port forwarding".into());
        }
        control
            .set_port_forward_destination(domain::PortForwardDestinationPolicy {
                label: request.label,
                address: request.address,
                // Newly configured destinations start enabled until toggled off.
                enabled: true,
            })
            .map_err(|error| error.to_string())?;
        persist(&state, &control)?;
        control.port_forward_destinations()
    };
    if let Ok(lifecycle) = endpoint_state.lifecycle.lock() {
        if let Some(ep) = lifecycle.endpoint.as_ref() {
            ep.service.update_forwards(updated);
        }
    }
    Ok(())
}
#[tauri::command]
fn remove_port_forward_destination(
    request: PortForwardDestinationRemoveRequest,
    state: State<'_, AppState>,
    endpoint_state: State<'_, LocalEndpointState>,
) -> Result<bool, String> {
    if !request.locally_confirmed {
        return Err("Local owner confirmation is required".into());
    }
    let (removed, updated) = {
        let mut control = lock(&state)?;
        if control
            .device
            .owner
            .as_ref()
            .is_none_or(|owner| owner.0 != request.account_id)
        {
            return Err("Only the local device owner can configure port forwarding".into());
        }
        let removed = control
            .remove_port_forward_destination(&request.label)
            .map_err(|error| error.to_string())?;
        if removed {
            persist(&state, &control)?;
        }
        (removed, control.port_forward_destinations())
    };
    if removed {
        if let Ok(lifecycle) = endpoint_state.lifecycle.lock() {
            if let Some(ep) = lifecycle.endpoint.as_ref() {
                ep.service.update_forwards(updated);
            }
        }
    }
    Ok(removed)
}
/// Toggles a saved port-forward destination on or off without deleting it,
/// immediately updating live endpoint forward maps.
#[tauri::command]
fn set_port_forward_destination_enabled(
    request: PortForwardDestinationToggleRequest,
    state: State<'_, AppState>,
    endpoint_state: State<'_, LocalEndpointState>,
) -> Result<bool, String> {
    if !request.locally_confirmed {
        return Err("Local owner confirmation is required".into());
    }
    let (updated_flag, updated_list) = {
        let mut control = lock(&state)?;
        if control
            .device
            .owner
            .as_ref()
            .is_none_or(|owner| owner.0 != request.account_id)
        {
            return Err("Only the local device owner can configure port forwarding".into());
        }
        let changed = control
            .set_port_forward_destination_enabled(&request.label, request.enabled)
            .map_err(|error| error.to_string())?;
        if changed {
            persist(&state, &control)?;
        }
        (changed, control.port_forward_destinations())
    };
    if updated_flag {
        if let Ok(lifecycle) = endpoint_state.lifecycle.lock() {
            if let Some(ep) = lifecycle.endpoint.as_ref() {
                ep.service.update_forwards(updated_list);
            }
        }
    }
    Ok(updated_flag)
}
#[tauri::command]
fn local_port_forward_destinations(
    state: State<'_, AppState>,
) -> Result<Vec<domain::PortForwardDestinationPolicy>, String> {
    Ok(lock(&state)?.port_forward_destinations())
}

#[tauri::command]
fn configure_direct_network_policy(
    request: DirectNetworkPolicyRequest,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if !request.locally_confirmed {
        return Err("Local owner confirmation is required".into());
    }
    let mut control = lock(&state)?;
    if control
        .device
        .owner
        .as_ref()
        .is_none_or(|owner| owner.0 != request.account_id)
    {
        return Err("Only the local device owner can configure direct networks".into());
    }
    control
        .set_direct_network_policy(domain::DirectNetworkPolicy {
            networks: request.networks,
        })
        .map_err(|error| error.to_string())?;
    persist(&state, &control)
}

#[tauri::command]
fn local_direct_network_policy(
    state: State<'_, AppState>,
) -> Result<domain::DirectNetworkPolicy, String> {
    Ok(lock(&state)?.direct_network_policy())
}
#[tauri::command]
async fn control_plane_list_grants(
    device_id: String,
    state: State<'_, ControlPlaneState>,
) -> Result<Vec<RemoteGrant>, String> {
    state.0.lock().await.grants(device_id).await
}
#[tauri::command]
async fn control_plane_create_grant(
    device_id: String,
    grant: GrantCreateRequest,
    state: State<'_, ControlPlaneState>,
) -> Result<RemoteGrant, String> {
    state.0.lock().await.create_grant(device_id, grant).await
}
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn control_plane_revoke_grant(
    grant_id: String,
    state: State<'_, ControlPlaneState>,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<(), String> {
    state.0.lock().await.revoke_grant(grant_id.clone()).await?;
    close_remote_ctun_grant(&grant_id, &remote_ctun.0, &forwards.0)?;
    direct_offer.0.revoke_access_grant(&grant_id);
    Ok(())
}
#[tauri::command]
async fn control_plane_create_temporary_access(
    device_id: String,
    request: TemporaryAccessCreateRequest,
    state: State<'_, ControlPlaneState>,
    local_state: State<'_, AppState>,
) -> Result<TemporaryAccessCreated, String> {
    let client = state.0.lock().await;
    let device_id = require_local_device_id(&device_id, &local_state)?;
    client.create_temporary_access(device_id, request).await
}
#[tauri::command]
async fn control_plane_list_temporary_access(
    device_id: String,
    state: State<'_, ControlPlaneState>,
) -> Result<Vec<RemoteTemporaryAccess>, String> {
    ControlPlaneClient::temporary_access(&state.0, device_id).await
}
#[tauri::command]
async fn control_plane_revoke_temporary_access(
    device_id: String,
    access_id: String,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    state
        .0
        .lock()
        .await
        .revoke_temporary_access(device_id, access_id)
        .await
}
#[tauri::command]
async fn control_plane_verify_temporary_access(
    device_id: String,
    credential: String,
    capability: String,
    state: State<'_, ControlPlaneState>,
) -> Result<TemporaryAccessVerification, String> {
    state
        .0
        .lock()
        .await
        .verify_temporary_access(device_id, credential, capability)
        .await
}
#[tauri::command]
async fn control_plane_create_ssh_token(
    device_id: String,
    request: control_plane_client::CreateDeviceSshTokenRequest,
    state: State<'_, ControlPlaneState>,
) -> Result<control_plane_client::DeviceSshTokenCreated, String> {
    state
        .0
        .lock()
        .await
        .create_device_ssh_token(&device_id, request)
        .await
}
#[tauri::command]
async fn control_plane_list_ssh_tokens(
    device_id: String,
    state: State<'_, ControlPlaneState>,
) -> Result<Vec<control_plane_client::DeviceSshTokenSummary>, String> {
    state
        .0
        .lock()
        .await
        .list_device_ssh_tokens(&device_id)
        .await
}
/// 列出当前登录账号名下所有设备的 MagicDNS SSH Token，供独立 MagicDNS 管理页签展示与吊销。
#[tauri::command]
async fn control_plane_list_all_ssh_tokens(
    state: State<'_, ControlPlaneState>,
) -> Result<Vec<control_plane_client::AccountDeviceSshTokenSummary>, String> {
    state.0.lock().await.list_account_ssh_tokens().await
}
#[tauri::command]
async fn control_plane_update_ssh_token_label(
    device_id: String,
    token_id: String,
    label: String,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    state
        .0
        .lock()
        .await
        .update_ssh_token_label(&device_id, &token_id, &label)
        .await
}
#[tauri::command]
async fn control_plane_revoke_ssh_token(
    device_id: String,
    token_id: String,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    state
        .0
        .lock()
        .await
        .revoke_device_ssh_token(&device_id, &token_id)
        .await
}
#[tauri::command]
async fn control_plane_grants_shared_with_me(
    state: State<'_, ControlPlaneState>,
) -> Result<Vec<RemoteGrant>, String> {
    let reader = state.0.lock().await.primary_request_client();
    let result = reader.grants_shared_with_me().await;
    if !reader.account_epoch_live() {
        return Err("Control plane account changed".to_owned());
    }
    result
}
#[tauri::command]
async fn control_plane_grants_shared_by_me(
    state: State<'_, ControlPlaneState>,
) -> Result<Vec<RemoteGrant>, String> {
    let reader = state.0.lock().await.primary_request_client();
    let result = reader.grants_shared_by_me().await;
    if !reader.account_epoch_live() {
        return Err("Control plane account changed".to_owned());
    }
    result
}
#[tauri::command]
async fn control_plane_delete_device(
    device_id: String,
    account_id: String,
    base_url: String,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    let client = state.0.lock().await;
    let config = client.config();
    if config.account_id.as_deref() != Some(account_id.as_str()) || config.base_url != base_url {
        return Err("Control plane account changed".into());
    }
    client.delete_device(&device_id).await?;
    drop(client);
    // Local keychain failures cannot roll back a successful server deletion.
    let _ = connection_credentials::forget(&base_url, &account_id, &device_id);
    let _ = connection_credentials::remove_recent(&base_url, &account_id, &device_id);
    Ok(())
}
#[tauri::command]
async fn control_plane_owned_devices(
    state: State<'_, ControlPlaneState>,
) -> Result<Vec<RemoteDevice>, String> {
    let reader = state.0.lock().await.primary_request_client();
    let result = reader.fetch_owned_devices().await;
    let current = state.0.lock().await;
    if !reader.account_epoch_live() {
        return Err("Control plane account changed".to_owned());
    }
    let devices = result?;
    current.cache_owned_devices(&devices);
    Ok(devices)
}
#[tauri::command]
async fn virtual_lan_start(
    network_id: String,
    local: State<'_, AppState>,
    control_plane: State<'_, ControlPlaneState>,
    lan: State<'_, VirtualLanState>,
) -> Result<VirtualLanUiStatus, String> {
    let mut session = lan.0.lock().await;
    let device_id = {
        let control = lock(&local)?;
        if !control.receive_enabled {
            return Err("Enable receiving before starting the virtual LAN".into());
        }
        if !matches!(
            control.device.status,
            DeviceStatus::Active | DeviceStatus::Unclaimed
        ) {
            return Err("This local device is suspended, isolated, or retired".into());
        }
        control.device.id.0.clone()
    };
    let config = control_plane
        .0
        .lock()
        .await
        .virtual_lan_runtime_config(&network_id, &device_id)
        .await?;
    session.stop().await?;
    session.error = None;
    match virtual_lan::VirtualLanRuntime::start(config).await {
        Ok(runtime) => {
            session.runtime = Some(runtime);
            session.network_id = Some(network_id);
            Ok(session.status())
        }
        Err(error) => {
            session.error = Some(error.clone());
            Err(error)
        }
    }
}
#[tauri::command]
async fn virtual_lan_stop(lan: State<'_, VirtualLanState>) -> Result<VirtualLanUiStatus, String> {
    let mut session = lan.0.lock().await;
    session.stop().await?;
    Ok(session.status())
}
#[tauri::command]
async fn virtual_lan_status(lan: State<'_, VirtualLanState>) -> Result<VirtualLanUiStatus, String> {
    let mut session = lan.0.lock().await;
    if session
        .runtime
        .as_ref()
        .map(|runtime| runtime.is_finished())
        .unwrap_or(false)
    {
        let _ = session.stop().await;
    }
    Ok(session.status())
}
#[derive(Clone, Default)]
struct OrcaBridgeRegistry(
    Arc<tokio::sync::Mutex<HashMap<String, tauri::async_runtime::JoinHandle<()>>>>,
);

#[tauri::command]
async fn orca_relay_link(
    state: State<'_, ControlPlaneState>,
    bridges: State<'_, OrcaBridgeRegistry>,
    local_port: Option<u16>,
    certificate: Option<String>,
    node_id: Option<String>,
    target: Option<String>,
    label: Option<String>,
) -> Result<serde_json::Value, String> {
    let port = local_port.unwrap_or(6768);
    if port == 0 {
        return Err("Invalid Orca runtime port".into());
    }
    let upstream = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await;
    if !matches!(upstream, Ok(Ok(_))) {
        return Err(format!("Orca is not listening on local port {port}. Open mobile pairing in Orca and check the port."));
    }
    let client = state.0.lock().await.primary_request_client();
    let link = client
        .orca_relay_link(target.as_deref(), label.as_deref())
        .await?;
    if !client.account_epoch_live() {
        return Err("Account changed".into());
    }
    let url = link["url"]
        .as_str()
        .ok_or("Missing Orca relay URL")?
        .to_owned();
    let link_id = link["id"].as_str().map(str::to_owned);
    let is_personal = link["personal"].as_bool().unwrap_or(false);
    let endpoint = reqwest::Url::parse(&url).map_err(|_| "Invalid Orca relay URL")?;
    if target.as_deref() == Some("platform") {
        // Platform relay always terminates on the control plane's public TLS host.
        if is_personal {
            return Err("Expected a platform Orca relay endpoint".into());
        }
    } else if let Some(node_id) = node_id {
        let cf_host = format!("urelay-{node_id}.aixnn.com");
        let legacy_host = format!("urelay-{node_id}.tun.aixnn.com");
        let host = endpoint.host_str();
        if host != Some(cf_host.as_str()) && host != Some(legacy_host.as_str()) {
            return Err("The selected personal relay is unavailable".into());
        }
    }
    // `expires_at: null` means permanent until manually revoked or account changes.
    let expires = match link.get("expires_at") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .ok_or("Invalid relay expiry")?
                .parse::<chrono::DateTime<chrono::Utc>>()
                .map_err(|_| "Invalid relay expiry")?,
        ),
    };
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    // Platform relay always uses publicly trusted TLS; never pin a self-signed cert to it.
    let certificate = if is_personal {
        certificate
            .filter(|path| !path.trim().is_empty())
            .map(std::path::PathBuf::from)
    } else {
        None
    };
    let registry_cleanup = bridges.0.clone();
    let cleanup_id = link_id.clone();
    let bridge = tauri::async_runtime::spawn(async move {
        // Keep the official Orca runtime's pairing and encrypted RPC unchanged.
        tokio::select! {
            _ = aixnn_node::orca_host::connect_host(&url, port, Some(ready_tx), certificate) => {},
            _ = async {
                while client.account_epoch_live()
                    && expires.is_none_or(|deadline| chrono::Utc::now() < deadline)
                {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            } => {},
        }
        if let Some(id) = cleanup_id {
            registry_cleanup.lock().await.remove(&id);
        }
    });
    if !matches!(
        tokio::time::timeout(std::time::Duration::from_secs(20), ready_rx).await,
        Ok(Ok(()))
    ) {
        bridge.abort();
        return Err("Could not connect to Orca relay. Check DNS, TLS trust and port.".into());
    }
    if let Some(id) = link_id {
        if let Some(previous) = bridges.0.lock().await.insert(id, bridge) {
            previous.abort();
        }
    }
    Ok(link)
}

#[tauri::command]
async fn orca_relay_links(
    state: State<'_, ControlPlaneState>,
    bridges: State<'_, OrcaBridgeRegistry>,
) -> Result<serde_json::Value, String> {
    let client = state.0.lock().await.primary_request_client();
    let mut payload = client.orca_relay_links().await?;
    let running: std::collections::HashSet<String> = {
        let mut map = bridges.0.lock().await;
        map.retain(|_, handle| !handle.inner().is_finished());
        map.keys().cloned().collect()
    };
    if let Some(items) = payload.get_mut("items").and_then(|v| v.as_array_mut()) {
        for item in items {
            let is_running = item
                .get("id")
                .and_then(|v| v.as_str())
                .is_some_and(|id| running.contains(id));
            item["bridge_running"] = serde_json::Value::Bool(is_running);
        }
    }
    Ok(payload)
}

#[tauri::command]
async fn orca_relay_revoke(
    id: String,
    state: State<'_, ControlPlaneState>,
    bridges: State<'_, OrcaBridgeRegistry>,
) -> Result<serde_json::Value, String> {
    let client = state.0.lock().await.primary_request_client();
    let result = client.orca_relay_revoke(&id).await?;
    // Abort the local host bridge immediately so no waiting socket lingers.
    if let Some(handle) = bridges.0.lock().await.remove(&id) {
        handle.abort();
    }
    Ok(result)
}

#[tauri::command]
async fn personal_relay(
    action: String,
    id: Option<String>,
    input: Option<serde_json::Value>,
    state: State<'_, ControlPlaneState>,
) -> Result<serde_json::Value, String> {
    state.0.lock().await.personal_relay(&action, id.as_deref(), input).await
}

#[tauri::command]
async fn virtual_lan_list(
    state: State<'_, ControlPlaneState>,
) -> Result<Vec<control_plane_client::VirtualLan>, String> {
    state.0.lock().await.virtual_lans().await
}
#[tauri::command]
async fn virtual_lan_create(
    name: String,
    duration_hours: u16,
    state: State<'_, ControlPlaneState>,
) -> Result<control_plane_client::VirtualLan, String> {
    state
        .0
        .lock()
        .await
        .create_virtual_lan(name, duration_hours)
        .await
}
#[tauri::command]
async fn virtual_lan_invite(
    network_id: String,
    account_id: String,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    state
        .0
        .lock()
        .await
        .invite_virtual_lan(&network_id, account_id)
        .await
}
#[tauri::command]
async fn virtual_lan_accept(
    network_id: String,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    state.0.lock().await.accept_virtual_lan(&network_id).await
}
#[tauri::command]
async fn virtual_lan_join(
    network_id: String,
    device_id: String,
    state: State<'_, ControlPlaneState>,
) -> Result<control_plane_client::VirtualLanPeer, String> {
    state
        .0
        .lock()
        .await
        .join_virtual_lan(&network_id, &device_id)
        .await
}
#[tauri::command]
async fn virtual_lan_peers(
    network_id: String,
    state: State<'_, ControlPlaneState>,
) -> Result<Vec<control_plane_client::VirtualLanPeer>, String> {
    state.0.lock().await.virtual_lan_peers(&network_id).await
}
#[tauri::command]
async fn virtual_lan_leave(
    network_id: String,
    device_id: String,
    state: State<'_, ControlPlaneState>,
    local: State<'_, AppState>,
    lan: State<'_, VirtualLanState>,
) -> Result<(), String> {
    let local_id = lock(&local)?.device.id.0.clone();
    if device_id == local_id {
        let mut session = lan.0.lock().await;
        if session.network_id.as_deref() == Some(network_id.as_str()) {
            let _ = session.stop().await;
        }
    }

    state
        .0
        .lock()
        .await
        .leave_virtual_lan(&network_id, &device_id)
        .await
}
#[tauri::command]
async fn virtual_lan_revoke_member(
    network_id: String,
    account_id: String,
    state: State<'_, ControlPlaneState>,
    lan: State<'_, VirtualLanState>,
) -> Result<(), String> {
    let current = state.0.lock().await.config().account_id;
    if current.as_deref() == Some(account_id.as_str()) {
        let mut session = lan.0.lock().await;
        if session.network_id.as_deref() == Some(network_id.as_str()) {
            let _ = session.stop().await;
        }
    }

    state
        .0
        .lock()
        .await
        .revoke_virtual_lan_member(&network_id, &account_id)
        .await
}
#[tauri::command]
async fn virtual_lan_delete(
    network_id: String,
    state: State<'_, ControlPlaneState>,
    lan: State<'_, VirtualLanState>,
) -> Result<(), String> {
    {
        let mut session = lan.0.lock().await;
        if session.network_id.as_deref() == Some(network_id.as_str()) {
            let _ = session.stop().await;
        }
    }

    state.0.lock().await.delete_virtual_lan(&network_id).await
}
#[tauri::command]
async fn control_plane_contacts(
    state: State<'_, ControlPlaneState>,
) -> Result<Vec<RemoteContact>, String> {
    state.0.lock().await.contacts().await
}
#[tauri::command]
async fn control_plane_contact_invitations(
    state: State<'_, ControlPlaneState>,
) -> Result<Vec<RemoteContactInvitation>, String> {
    state.0.lock().await.invitations().await
}
fn authorize_contact_management(
    control: &mut LocalControlPlane,
    locally_confirmed: bool,
    action: &str,
) -> Result<(), String> {
    if !locally_confirmed {
        control.audit.append(
            "Contact management denied",
            format!("action={action}; local_confirmation=required; content=omitted"),
        );
        return Err("Local confirmation is required for contact management".into());
    }
    control.audit.append(
        "Contact management locally confirmed",
        format!("action={action}; content=omitted"),
    );
    Ok(())
}

fn confirm_contact_management(
    locally_confirmed: bool,
    action: &str,
    state: &State<'_, AppState>,
) -> Result<(), String> {
    let mut control = lock(state)?;
    let authorization = authorize_contact_management(&mut control, locally_confirmed, action);
    persist(state, &control)?;
    authorization
}

#[tauri::command]
async fn control_plane_invite_contact(
    request: ContactInvitationCommandRequest,
    state: State<'_, ControlPlaneState>,
    app_state: State<'_, AppState>,
) -> Result<RemoteContactInvitation, String> {
    confirm_contact_management(request.locally_confirmed, "invite", &app_state)?;
    state
        .0
        .lock()
        .await
        .invite_contact(ContactInvitationRequest {
            invitee_account_id: request.invitee_account_id,
            expires_at: request.expires_at,
        })
        .await
}
#[tauri::command]
async fn control_plane_accept_contact_invitation(
    request: ContactInvitationAcceptanceRequest,
    state: State<'_, ControlPlaneState>,
    app_state: State<'_, AppState>,
) -> Result<(), String> {
    confirm_contact_management(request.locally_confirmed, "accept", &app_state)?;
    state
        .0
        .lock()
        .await
        .accept_contact_invitation(request.invitation_id)
        .await
}
#[tauri::command]
async fn control_plane_block_contact(
    request: ContactAccountCommandRequest,
    state: State<'_, ControlPlaneState>,
    app_state: State<'_, AppState>,
) -> Result<(), String> {
    confirm_contact_management(request.locally_confirmed, "block", &app_state)?;
    state.0.lock().await.block_contact(request.account_id).await
}
#[tauri::command]
async fn control_plane_unblock_contact(
    request: ContactAccountCommandRequest,
    state: State<'_, ControlPlaneState>,
    app_state: State<'_, AppState>,
) -> Result<(), String> {
    confirm_contact_management(request.locally_confirmed, "unblock", &app_state)?;
    state
        .0
        .lock()
        .await
        .unblock_contact(request.account_id)
        .await
}
#[tauri::command]
async fn control_plane_update_contact(
    request: ContactUpdateCommandRequest,
    state: State<'_, ControlPlaneState>,
    app_state: State<'_, AppState>,
) -> Result<RemoteContact, String> {
    confirm_contact_management(request.locally_confirmed, "update", &app_state)?;
    state
        .0
        .lock()
        .await
        .update_contact(
            request.account_id,
            ContactUpdateRequest {
                note: request.note,
                group_name: request.group_name,
            },
        )
        .await
}
#[tauri::command]
async fn control_plane_audit(
    device_id: Option<String>,
    state: State<'_, ControlPlaneState>,
) -> Result<Vec<RemoteAuditEvent>, String> {
    state.0.lock().await.audit(device_id.as_deref()).await
}
fn is_complete_remote_session_capability(capability: &str) -> bool {
    control_plane_client::require_remote_session_capability(capability).is_ok()
}

/// Returns only an opaque local handle and expiry. The bearer artifact remains
/// in Rust process memory until the handle is consumed or Aixnn exits.
#[tauri::command]
async fn control_plane_issue_session_grant(
    request: IssueRemoteSessionGrantRequest,
    state: State<'_, ControlPlaneState>,
) -> Result<RemoteSessionGrantState, String> {
    if !is_complete_remote_session_capability(&request.capability) {
        return Err("This capability is unavailable for remote sessions".into());
    }
    state.0.lock().await.issue_session_grant(request).await
}
#[tauri::command]
async fn control_plane_consume_session_grant(
    session_grant_id: String,
    state: State<'_, ControlPlaneState>,
) -> Result<RemoteSessionGrantState, String> {
    state
        .0
        .lock()
        .await
        .consume_session_grant(&session_grant_id)
        .await
}

/// Fetches a one-use TURN credential into native process memory. The response
/// contains no username, relay URL, credential, or shared-secret material and
/// explicitly reports that this build has no QUIC-over-TURN adapter.
#[tauri::command]
async fn control_plane_issue_turn_credentials(
    session_grant_id: String,
    state: State<'_, ControlPlaneState>,
) -> Result<TurnCredentialState, String> {
    state
        .0
        .lock()
        .await
        .issue_turn_credentials(&session_grant_id)
        .await
}
/// Reports whether the existing LAN direct path appears live for an already
/// issued local session handle. This read-only preflight does not consume the
/// handle or expose endpoint, certificate, proof, or bearer material.
#[tauri::command]
async fn control_plane_direct_endpoint_readiness(
    session_grant_id: String,
    state: State<'_, ControlPlaneState>,
) -> Result<DirectEndpointReadinessState, String> {
    state
        .0
        .lock()
        .await
        .direct_endpoint_readiness(&session_grant_id)
        .await
}
/// Connects a discovered direct endpoint.  The webview supplies only the
/// already-issued local session handle; endpoint address, certificate and
/// bearer material remain in Rust memory.  The resulting connection is held
/// under another opaque handle for fixed-scope tools.
#[tauri::command]
async fn control_plane_connect_direct_ctun(
    session_grant_id: String,
    control_plane: State<'_, ControlPlaneState>,
    remote_ctun: State<'_, RemoteCtunState>,
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<RemoteCtunSessionState, String> {
    let material = control_plane
        .0
        .lock()
        .await
        .discover_direct_endpoint(&session_grant_id)
        .await?;
    outgoing_window::authorize_target(&app, window.label(), &material.device_id)?;
    let capability = material.capability.clone();
    let (session, connection) =
        // 将大状态机 Future 装箱至堆上，避免 Windows 主线程 1 MB 默认栈或快速构建下栈溢出。
        match Box::pin(rendezvous_ctun::connect_discovered_direct(material.clone())).await {
            Ok(result) => result,
            Err(error) => {
                let _ = control_plane
                    .0
                    .lock()
                    .await
                    .revoke_direct_session(&material.direct_session_id)
                    .await;
                return Err(error.to_string());
            }
        };
    let transport = session.transport;
    let expires_at = session.expires_at;
    let path_attempts = session.path_attempts.clone();
    let id = format!(
        "ctun-{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    );
    remote_ctun
        .0
        .lock()
        .map_err(|_| "remote CTUN state lock unavailable")?
        .insert(
            id.clone(),
            RemoteCtunConnection {
                owner_window: window.label().to_owned(),
                binding: session.binding.clone(),
                capability,
                expires_at: session.expires_at,
                connection,
                request_lock: Arc::new(tokio::sync::Mutex::new(())),
                input_lock: Arc::new(tokio::sync::Mutex::new(0)),
                session,
                material,
                turn_credentials: None,
                temporary_credential: None,
                connection_generation: 0,
                forward_hub: Arc::new(tokio::sync::Mutex::new(None)),
            },
        );
    spawn_remote_ctun_expiry_cleanup(
        (*remote_ctun).clone(),
        control_plane.0.clone(),
        id.clone(),
        0,
        expires_at,
    );
    spawn_remote_ctun_watchdog(
        (*remote_ctun).clone(),
        control_plane.0.clone(),
        id.clone(),
        0,
        remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?
            .get(&id)
            .ok_or_else(|| "remote CTUN state was lost after connect".to_owned())?
            .connection
            .clone(),
    );
    outgoing_window::track_connection(&app, window.label(), &id).await?;
    Ok(RemoteCtunSessionState {
        id,
        state: transport,
        path_attempts,
    })
}

fn connection_vault_identity(config: &ControlPlaneConfig) -> Result<(&str, &str), String> {
    Ok((
        &config.base_url,
        config.account_id.as_deref().ok_or("Sign in to connect")?,
    ))
}
#[tauri::command]
async fn device_security_code_saved(
    device_id: String,
    state: State<'_, ControlPlaneState>,
) -> Result<bool, String> {
    let config = state.0.lock().await.config();
    let (base, account) = connection_vault_identity(&config)?;
    Ok(connection_credentials::load(base, account, &device_id)?.is_some())
}
/// 判断目标设备是否归属于当前已登录账号，供前端点击设备功能时跳过授权框直接发起同账号连接。
#[tauri::command]
async fn device_is_owned(
    device_id: String,
    state: State<'_, ControlPlaneState>,
) -> Result<bool, String> {
    Ok(state.0.lock().await.is_owned_device(&device_id).await)
}
#[tauri::command]
async fn recently_connected_devices(
    state: State<'_, ControlPlaneState>,
) -> Result<Vec<connection_credentials::RecentDevice>, String> {
    let config = state.0.lock().await.config();
    let (base, account) = connection_vault_identity(&config)?;
    #[cfg(target_os = "macos")]
    return mac_startup::silent(|| connection_credentials::recent(base, account))
        .unwrap_or_else(|| Err("Recent devices unavailable".into()));
    #[cfg(not(target_os = "macos"))]
    connection_credentials::recent(base, account)
}
#[tauri::command]
async fn forget_device_security_code(
    device_id: String,
    state: State<'_, ControlPlaneState>,
) -> Result<(), String> {
    let config = state.0.lock().await.config();
    let (base, account) = connection_vault_identity(&config)?;
    connection_credentials::forget(base, account, &device_id)
}
#[derive(Serialize)]
struct DeviceConnectionResult {
    session: RemoteCtunSessionState,
    security_code_saved: bool,
}

#[derive(Clone, Serialize)]
struct ConnectProgressEvent {
    attempt_id: String,
    device_id: String,
    tool: Option<String>,
    stage: &'static str,
    auth_kind: Option<String>,
    transport: Option<String>,
}

/// 封装单次连接尝试的进度推送上下文，将真实鉴权、信令与隧道协商阶段实时推送到发起窗口。
#[derive(Clone)]
struct ConnectProgressContext {
    app: tauri::AppHandle,
    window_label: String,
    attempt_id: String,
    device_id: String,
    tool: Option<String>,
    auth_kind: Option<String>,
}

impl ConnectProgressContext {
    fn emit(&self, stage: &'static str, transport: Option<&str>) {
        if self.attempt_id.is_empty() {
            return;
        }
        let _ = self.app.emit_to(
            &self.window_label,
            "aixnn-connect-progress",
            ConnectProgressEvent {
                attempt_id: self.attempt_id.clone(),
                device_id: self.device_id.clone(),
                tool: self.tool.clone(),
                stage,
                auth_kind: self.auth_kind.clone(),
                transport: transport.map(str::to_owned),
            },
        );
    }

    fn with_auth_kind(&self, auth_kind: &str) -> Self {
        let mut next = self.clone();
        next.auth_kind = Some(auth_kind.to_owned());
        next
    }
}

/// 无竞态连接取消注册表：通过 `attempt_id` 关联在途 `connect_device` 任务；
/// 若前端在 Rust 尚未进入 `connect_device` 前就先发起取消，会先暂存在 `early_cancelled` 中（60 秒 TTL），
/// 注册时立即命中已取消态，彻底消除事件先发后听导致的取消信号丢失。
#[derive(Default)]
struct ConnectionCancellationRegistry {
    inner: Mutex<ConnectionCancellationMap>,
}

#[derive(Default)]
struct ConnectionCancellationMap {
    active: HashMap<String, tokio::sync::watch::Sender<bool>>,
    early_cancelled: HashMap<String, std::time::Instant>,
}

struct ConnectionCancellationState(Arc<ConnectionCancellationRegistry>);

impl Default for ConnectionCancellationState {
    fn default() -> Self {
        Self(Arc::new(ConnectionCancellationRegistry::default()))
    }
}

struct ConnectionCancellationGuard {
    registry: Arc<ConnectionCancellationRegistry>,
    attempt_id: String,
    rx: tokio::sync::watch::Receiver<bool>,
}

impl ConnectionCancellationRegistry {
    fn prune_early(map: &mut ConnectionCancellationMap) {
        let now = std::time::Instant::now();
        map.early_cancelled
            .retain(|_, created| now.saturating_duration_since(*created) < Duration::from_secs(60));
    }

    fn register(self: &Arc<Self>, attempt_id: String) -> ConnectionCancellationGuard {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_early(&mut guard);
        let already_cancelled = guard.early_cancelled.remove(&attempt_id).is_some();
        let (tx, rx) = tokio::sync::watch::channel(already_cancelled);
        if !already_cancelled {
            guard.active.insert(attempt_id.clone(), tx);
        }
        ConnectionCancellationGuard {
            registry: self.clone(),
            attempt_id,
            rx,
        }
    }

    fn cancel(&self, attempt_id: &str) {
        if attempt_id.trim().is_empty() {
            return;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_early(&mut guard);
        if let Some(tx) = guard.active.get(attempt_id) {
            let _ = tx.send(true);
        } else {
            guard
                .early_cancelled
                .insert(attempt_id.to_owned(), std::time::Instant::now());
        }
    }
}

impl Drop for ConnectionCancellationGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.registry.inner.lock() {
            guard.active.remove(&self.attempt_id);
        }
    }
}

#[tauri::command]
fn cancel_connection_attempt(
    attempt_id: String,
    cancellations: State<'_, ConnectionCancellationState>,
) {
    cancellations.0.cancel(&attempt_id);
}

/// 判断控制平面返回的错误是否属于设备安全码/连接密码鉴权失败（区别于设备离线或账号会话失效）。
fn is_device_credential_auth_error(error: &str) -> bool {
    error == "Device security code or password is invalid or expired"
        || error == "Control plane request failed (401)"
}

/// 生成单次连接所需的随机 24 字节十六进制 nonce。
fn generate_connection_nonce() -> Result<String, String> {
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).map_err(|_| "Unable to create connection nonce")?;
    Ok(nonce.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// 长时间等待时才展示下一阶段，取消请求时一并丢弃计时器。
async fn request_temporary_access_with_progress(
    client: &ControlPlaneClient,
    device_id: &str,
    credential: &str,
    nonce: &str,
    kind: Option<&str>,
    requested_tool: Option<&str>,
    require_same_account: bool,
    progress: Option<&Arc<ConnectProgressContext>>,
    delayed_stage: &'static str,
) -> Result<control_plane_client::DirectEndpointMaterial, String> {
    let request = client.connect_temporary_access_with_policy(
        device_id, credential, "device.connect", nonce, kind, requested_tool, require_same_account,
    );
    tokio::pin!(request);
    if let Some(ctx) = progress {
        tokio::select! {
            result = &mut request => return result,
            _ = tokio::time::sleep(Duration::from_millis(1200)) => ctx.emit(delayed_stage, None),
        }
    }
    request.await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn connect_device(
    device_id: String,
    mode: String,
    credential: Option<String>,
    display_name: Option<String>,
    requested_tool: Option<String>,
    attempt_id: Option<String>,
    control_plane: State<'_, ControlPlaneState>,
    remote_ctun: State<'_, RemoteCtunState>,
    cancellations: State<'_, ConnectionCancellationState>,
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<DeviceConnectionResult, String> {
    outgoing_window::authorize_target(&app, window.label(), &device_id)?;
    let progress = attempt_id
        .filter(|id| !id.trim().is_empty())
        .map(|attempt_id| {
            Arc::new(ConnectProgressContext {
                app: app.clone(),
                window_label: window.label().to_owned(),
                attempt_id,
                device_id: device_id.clone(),
                tool: requested_tool.clone(),
                auth_kind: Some(mode.clone()),
            })
        });
    let mut cancellation_guard = progress
        .as_deref()
        .map(|ctx| cancellations.0.register(ctx.attempt_id.clone()));
    let window_label = window.label().to_owned();
    let wait_app = app.clone();
    let cancelled = async move {
        if let Some(guard) = cancellation_guard.as_mut() {
            if *guard.rx.borrow() {
                return;
            }
            loop {
                tokio::select! {
                    changed = guard.rx.changed() => {
                        if changed.is_err() || *guard.rx.borrow() {
                            return;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {
                        if wait_app.get_webview_window(&window_label).is_none() {
                            return;
                        }
                    }
                }
            }
        }
        std::future::pending::<()>().await
    };
    tokio::pin!(cancelled);
    let client = control_plane.0.lock().await;
    let config = client.config();
    let (base, account) = connection_vault_identity(&config)?;
    if let Some(ctx) = &progress {
        ctx.emit("authenticating", None);
    }

    let (material, credential, entered, auth_kind_used) = if mode == "invitation" {
        let invitation = client.primary_request_client();
        drop(client);
        let flow = async {
            let credential = invitation.create_device_invitation(&device_id, true).await?.credential;
            let nonce = generate_connection_nonce()?;
            if let Some(ctx) = &progress {
                ctx.emit("awaiting_approval", None);
            }
            let material = invitation
                .connect_temporary_access_with_policy(
                    &device_id,
                    &credential,
                    "device.connect",
                    &nonce,
                    Some("invitation"),
                    requested_tool.as_deref(),
                    false,
                )
                .await?;
            if !invitation.account_epoch_live() {
                return Err("Account changed during connection".into());
            }
            Ok::<_, String>((material, credential))
        };
        let (material, credential) = tokio::select! {
            biased;
            _ = &mut cancelled => return Err("Connection cancelled".into()),
            outcome = flow => outcome?,
        };
        (material, credential.clone(), credential, mode.clone())
    } else if mode == "same_account" || mode == "reconnect" {
        let reconnect = mode == "reconnect";
        // 非同账号设备严禁使用 same_account 通道连接；发起前实时确认所有权，避免旧缓存绕过临时请求/验证码约束。
        if !reconnect && !client.is_owned_device(&device_id).await {
            client.invalidate_owned_device_cache();
            return Err(
                "Same-account connection is only allowed for devices owned by your account".into(),
            );
        }
        // A user asking the primary device for ongoing access must not
        // silently connect with a cached code instead. Reconnect may reuse it.
        let saved_code = if reconnect {
            connection_credentials::load(base, account, &device_id)?
        } else {
            None
        };
        // 提前克隆独立请求客户端并释放全局 control_plane 互斥锁，避免长达 75 秒的网络等待阻塞主设备审批等其他操作。
        let mut req_client = client.primary_request_client();
        drop(client);
        let mut selected: Option<(control_plane_client::DirectEndpointMaterial, String, String)> =
            None;
        // 若发起的是远程 USB 请求且对端尚未预批 USB 设备，延迟超过 1.2s 后提示等待对方弹窗确认。
        let same_account_delayed_stage = if requested_tool.as_deref() == Some("usb") {
            "awaiting_approval"
        } else {
            "signaling"
        };
        if let Some(code) = saved_code {
            let nonce = generate_connection_nonce()?;
            let sec_progress = progress
                .as_ref()
                .map(|ctx| Arc::new(ctx.with_auth_kind("security_code")));
            let saved_attempt = tokio::select! {
                biased;
                _ = &mut cancelled => return Err("Connection cancelled".into()),
                outcome = request_temporary_access_with_progress(
                    &req_client,
                    &device_id,
                    &code,
                    &nonce,
                    Some("security_code"),
                    requested_tool.as_deref(),
                    !reconnect,
                    sec_progress.as_ref(),
                    same_account_delayed_stage,
                ) => outcome,
            };
            match saved_attempt {
                Ok(material) => {
                    if !req_client.account_epoch_live() {
                        return Err("Account changed during connection".into());
                    }
                    selected = Some((material, code, "security_code".to_owned()));
                }
                Err(err) if is_device_credential_auth_error(&err) => {
                    // 安全码被吊销或过期时仅清除本地缓存条目，避免下次继续命中死码。
                    if err == "Device security code or password is invalid or expired"
                        || req_client.account_profile().await.is_ok()
                    {
                        if req_client.account_epoch_live() {
                            let _ = connection_credentials::forget(base, account, &device_id);
                        }
                    } else {
                        return Err(err);
                    }
                }
                // An old saved code does not prevent an explicitly requested
                // primary-device connection; it is never reused for that path.
                Err(err) if err == control_plane_client::CREDENTIAL_REISSUE_MESSAGE => {}
                Err(err) => return Err(err),
            }
        }
        if let Some((material, cred, kind_label)) = selected {
            let entered = cred.clone();
            (material, cred, entered, kind_label)
        } else {
            // Only the account-authenticated, passwordless path needs primary
            // approval. This is not a fallback to target-side manual consent.
            let authorize = async {
                if reconnect {
                    // Admission rechecks the same installation, target and tool under lock.
                    if !req_client.has_device_approval(&device_id, requested_tool.as_deref()).await? {
                        return Err("reconnect_authorization_required".to_owned());
                    }
                } else {
                    req_client
                        .check_primary_approval(
                            &device_id,
                            "device.connect",
                            requested_tool.as_deref(),
                            || {
                                if let Some(ctx) = &progress {
                                    ctx.emit("awaiting_primary", None);
                                }
                            },
                        )
                        .await?;
                }
                if !req_client.account_epoch_live() {
                    return Err("Account changed during connection".to_owned());
                }
                if let Some(ctx) = &progress {
                    ctx.emit("signaling", None);
                }
                let credential = req_client.create_device_invitation(&device_id, false).await?.credential;
                let nonce = generate_connection_nonce()?;
                let material = request_temporary_access_with_progress(
                    &req_client,
                    &device_id,
                    &credential,
                    &nonce,
                    Some("invitation"),
                    requested_tool.as_deref(),
                    true,
                    progress.as_ref(),
                    "awaiting_approval",
                )
                .await?;
                if !req_client.account_epoch_live() {
                    return Err("Account changed during connection".to_owned());
                }
                Ok((material, credential))
            };
            let (material, inv_cred) = tokio::select! {
                biased;
                _ = &mut cancelled => return Err("Connection cancelled".into()),
                result = authorize => result?,
            };
            let entered = inv_cred.clone();
            (material, inv_cred, entered, "same_account".to_owned())
        }
    } else {
        let mut used_saved_security_code = false;
        let (credential, kind, delayed_stage): (String, Option<&str>, &'static str) =
            match mode.as_str() {
                "auto" => (
                    credential
                        .filter(|value| !value.is_empty())
                        .ok_or("Enter a security key or temporary password")?,
                    Some("auto"),
                    "awaiting_approval",
                ),
                "security_code" => {
                    let code = match credential.filter(|code| !code.is_empty()) {
                        Some(code) => code,
                        None => {
                            used_saved_security_code = true;
                            connection_credentials::load(base, account, &device_id)?
                                .ok_or("Enter the device security code")?
                        }
                    };
                    (code, Some("security_code"), "awaiting_approval")
                }
                "temporary_password" | "one_time_code" => (
                    credential
                        .filter(|code| !code.is_empty())
                        .ok_or("Enter the temporary password")?,
                    Some(if mode == "one_time_code" {
                        "one_time_code"
                    } else {
                        "password"
                    }),
                    "awaiting_approval",
                ),
                _ => return Err("Invalid device connection method".into()),
            };
        let entered = credential.clone();
        let nonce = generate_connection_nonce()?;
        // 克隆固定了当前账号 epoch 的请求客户端并释放全局锁，防止长连接等待阻塞应用内其他控制面请求。
        let mut req_client = client.primary_request_client();
        drop(client);
        if let Some(ctx) = &progress {
            ctx.emit("authenticating", None);
        }
        let attempt = tokio::select! {
            biased;
            _ = &mut cancelled => return Err("Connection cancelled".into()),
            outcome = request_temporary_access_with_progress(
                &req_client,
                &device_id,
                &credential,
                &nonce,
                kind,
                requested_tool.as_deref(),
                false,
                progress.as_ref(),
                delayed_stage,
            ) => outcome,
        };
        let material = match attempt {
            Ok(material) => {
                if !req_client.account_epoch_live() {
                    return Err("Account changed during connection".into());
                }
                material
            }
            Err(err) if used_saved_security_code && is_device_credential_auth_error(&err) => {
                // 仅在确认为安全码鉴权失败（而非账号掉线或对端离线）时清理已失效的本地安全码缓存。
                if err == "Device security code or password is invalid or expired"
                    || req_client.account_profile().await.is_ok()
                {
                    if req_client.account_epoch_live() {
                        let _ = connection_credentials::forget(base, account, &device_id);
                    }
                    return Err("Saved security code is invalid or expired".into());
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        (material, credential, entered, mode.clone())
    };
    let tunnel_progress = progress.map(|ctx| Arc::new(ctx.with_auth_kind(&auth_kind_used)));
    let cancel_material = material.clone();
    let cancel_credential = credential.clone();
    let cleanup_cp = control_plane.0.clone();
    // 将大状态机 Future 装箱至堆上，缩小 Tauri 命令在主线程 IPC 分发时的栈帧占用；
    // 隧道拨号阶段同样响应取消信号，避免用户取消后继续在远端建立会话并写入凭据记录。
    let result = tokio::select! {
        biased;
        _ = &mut cancelled => {
            let cleanup_client = cleanup_cp.lock().await.primary_request_client();
            let _ = cleanup_client
                .disconnect_temporary_access(&cancel_material, &cancel_credential)
                .await;
            return Err("Connection cancelled".into());
        }
        established = Box::pin(establish_temporary_ctun(
            material,
            credential,
            tunnel_progress,
            control_plane.clone(),
            remote_ctun.clone(),
            window,
            app,
        )) => established?,
    };
    // Only a fully established, target-approved connection can be remembered.
    let mut security_code_saved = false;
    let verified_kind = remote_ctun
        .0
        .lock()
        .map_err(|_| "Remote connection state unavailable")?
        .get(&result.id)
        .and_then(|entry| entry.material.credential_kind.clone());
    // Temporary passwords, one-time keys, and manual approval are not remembered.
    let client = control_plane.0.lock().await;
    let current = client.config();
    if current.base_url == config.base_url && current.account_id == config.account_id {
        if verified_kind.as_deref() == Some("security_code") {
            security_code_saved =
                connection_credentials::save(base, account, &device_id, &entered).is_ok();
        }
        let _ = connection_credentials::record(
            base,
            account,
            &device_id,
            display_name.as_deref().unwrap_or(&device_id),
        );
    }
    Ok(DeviceConnectionResult {
        session: result,
        security_code_saved,
    })
}
/// Establishes the native CTUN path authorized by a short-lived temporary
/// credential.  All credential, endpoint and certificate material remains in
/// Rust; the WebView receives only the same opaque live-session summary used by
/// authenticated grant flows.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn control_plane_connect_temporary_ctun(
    device_id: String,
    credential: String,
    capability: String,
    nonce: String,
    credential_kind: Option<String>,
    requested_tool: Option<String>,
    control_plane: State<'_, ControlPlaneState>,
    remote_ctun: State<'_, RemoteCtunState>,
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<RemoteCtunSessionState, String> {
    outgoing_window::authorize_target(&app, window.label(), &device_id)?;
    control_plane_client::require_remote_session_capability(&capability)?;
    let material = control_plane
        .0
        .lock()
        .await
        .connect_temporary_access_of_kind(
            &device_id,
            &credential,
            &capability,
            &nonce,
            credential_kind.as_deref(),
            requested_tool.as_deref(),
        )
        .await?;
    // 装箱临时隧道建立 Future，防止 connect 系列命令 Future 体积膨胀导致栈溢出。
    Box::pin(establish_temporary_ctun(
        material,
        credential,
        None,
        control_plane,
        remote_ctun,
        window,
        app,
    ))
    .await
}

/// Dials a temporary CTUN session using direct/relay candidates with TURN fallback.
/// Never holds `control_plane` across network connection attempts.
async fn connect_temporary_ctun_transport(
    material: &control_plane_client::DirectEndpointMaterial,
    credential: &str,
    control_plane: &Arc<tokio::sync::Mutex<ControlPlaneClient>>,
) -> Result<
    (
        rendezvous_ctun::RendezvousCtunSession,
        ctun::CtunConnection,
        Option<turn::TurnCredentials>,
    ),
    String,
> {
    Box::pin(connect_temporary_ctun_transport_with_progress(
        material,
        credential,
        control_plane,
        None,
    ))
    .await
}

/// 带真实阶段进度通知的临时 CTUN 传输建链：依次发射直连、中继与 TURN 回退阶段。
async fn connect_temporary_ctun_transport_with_progress(
    material: &control_plane_client::DirectEndpointMaterial,
    credential: &str,
    control_plane: &Arc<tokio::sync::Mutex<ControlPlaneClient>>,
    progress: Option<Arc<ConnectProgressContext>>,
) -> Result<
    (
        rendezvous_ctun::RendezvousCtunSession,
        ctun::CtunConnection,
        Option<turn::TurnCredentials>,
    ),
    String,
> {
    // 将直连与 TURN 建链状态机装箱到堆上，避免与上层命令状态机叠加大栈帧。
    let progress_for_direct = progress.clone();
    match Box::pin(rendezvous_ctun::connect_discovered_direct_with_progress(
        material.clone(),
        move |stage| {
            if let Some(ctx) = &progress_for_direct {
                ctx.emit(stage, None);
            }
        },
    ))
    .await
    {
        Ok((session, connection)) => Ok((session, connection, None)),
        Err(direct_error) => {
            if material.turn_candidate.is_none() {
                let _ = control_plane
                    .lock()
                    .await
                    .disconnect_temporary_access(material, credential)
                    .await;
                return Err(format!(
                    "direct and opaque relay paths failed and no TURN candidate is available: {direct_error}"
                ));
            }
            if let Some(ctx) = &progress {
                ctx.emit("fallback_turn", None);
            }
            let credentials = match control_plane
                .lock()
                .await
                .issue_temporary_turn_credentials(material, credential)
                .await
            {
                Ok(credentials) => credentials,
                Err(turn_error) => {
                    let _ = control_plane
                        .lock()
                        .await
                        .disconnect_temporary_access(material, credential)
                        .await;
                    return Err(format!(
                        "direct and opaque relay paths failed: {direct_error}; TURN path unavailable: {turn_error}"
                    ));
                }
            };
            let result = match Box::pin(rendezvous_ctun::connect_turn_pinned(
                material.clone(),
                credentials.clone(),
            ))
            .await
            {
                Ok(result) => result,
                Err(turn_error) => {
                    let _ = control_plane
                        .lock()
                        .await
                        .disconnect_temporary_access(material, credential)
                        .await;
                    return Err(format!(
                        "direct and opaque relay paths failed: {direct_error}; TURN path failed: {turn_error}"
                    ));
                }
            };
            Ok((result.0, result.1, Some(credentials)))
        }
    }
}

async fn request_device_ssh_invitation(
    client: &ControlPlaneClient,
    device_id: &str,
    nonce: &str,
    on_status: &ssh_proxy::StatusCallback,
) -> Result<(control_plane_client::DirectEndpointMaterial, String), String> {
    // A failed ownership lookup is not permission to show a target prompt.
    let same_account = client
        .owned_devices()
        .await?
        .iter()
        .any(|device| device.id == device_id);
    if same_account {
        client
            .check_primary_approval(device_id, "device.connect", Some("terminal"), || {
                on_status("Waiting for primary device approval...");
            })
            .await?;
    }
    let invitation = client.create_device_invitation(device_id, !same_account).await?;
    let material = client
        .connect_temporary_access_with_policy(
            device_id,
            &invitation.credential,
            "device.connect",
            nonce,
            Some("invitation"),
            Some("terminal"),
            same_account,
        )
        .await?;
    Ok((material, invitation.credential))
}

/// Opens a short-lived, grant-bound CTUN SSH stream for `ssh-proxy` (`ssh <device>.aixnn.com -p 12222`).
async fn open_ssh_proxy_tunnel(
    target: ssh_proxy::MagicDnsTarget,
    control_plane: Arc<tokio::sync::Mutex<ControlPlaneClient>>,
    on_status: ssh_proxy::StatusCallback,
) -> Result<ssh_proxy::SshCtunTunnel, String> {
    let mut nonce_bytes = [0u8; 24];
    getrandom::fill(&mut nonce_bytes).map_err(|_| "Unable to create connection nonce")?;
    let nonce: String = nonce_bytes.iter().map(|b| format!("{b:02x}")).collect();

    if let ssh_proxy::MagicDnsTarget::SshToken(token) = target {
        let material = {
            control_plane
                .lock()
                .await
                .connect_mdns_ssh_token(&token, &nonce)
                .await?
        };
        // 装箱直连 Future，防止 ssh-proxy 隧道握手增大栈帧。
        let (session, connection) =
            match Box::pin(rendezvous_ctun::connect_discovered_direct(material.clone())).await {
                Ok(conn) => conn,
                Err(error) => {
                    let _ = control_plane
                        .lock()
                        .await
                        .disconnect_mdns_ssh_token(&material, &token)
                        .await;
                    return Err(format!("direct and opaque relay paths failed: {error}"));
                }
            };
        let binding = session.binding.clone();
        let duplex = match ssh_tunnel::open_client_stream(
            connection.clone(),
            binding,
            ssh_tunnel::TARGET_SSH_PORT,
        )
        .await
        {
            Ok(duplex) => duplex,
            Err(error) => {
                session.revoke();
                connection.close();
                let _ = control_plane
                    .lock()
                    .await
                    .disconnect_mdns_ssh_token(&material, &token)
                    .await;
                return Err(error);
            }
        };
        return Ok(ssh_proxy::SshCtunTunnel::new(duplex, move || {
            Box::pin(async move {
                session.revoke();
                connection.close();
                let _ = control_plane
                    .lock()
                    .await
                    .disconnect_mdns_ssh_token(&material, &token)
                    .await;
            })
        }));
    }

    let ssh_proxy::MagicDnsTarget::DeviceId(device_id) = target else {
        unreachable!();
    };
    // Pin the account scope from the credential lookup through authorization.
    let client = control_plane.lock().await.primary_request_client();
    let config = client.config();
    let (base, account) = connection_vault_identity(&config)?;
    let saved_code = connection_credentials::load(base, account, &device_id)?;
    let (material, credential) = if let Some(code) = saved_code {
        match client
            .connect_temporary_access_of_kind(
                &device_id,
                &code,
                "device.connect",
                &nonce,
                Some("security_code"),
                Some("terminal"),
            )
            .await
        {
            Ok(material) => (material, code),
            Err(error)
                if is_device_credential_auth_error(&error)
                    || error == control_plane_client::CREDENTIAL_REISSUE_MESSAGE =>
            {
                Box::pin(request_device_ssh_invitation(
                    &client,
                    &device_id,
                    &nonce,
                    &on_status,
                ))
                .await
                .map_err(|failure| format!("{error}; {failure}"))?
            }
            Err(error) => return Err(error),
        }
    } else {
        Box::pin(request_device_ssh_invitation(
            &client,
            &device_id,
            &nonce,
            &on_status,
        ))
        .await?
    };
    if !client.account_epoch_live() {
        return Err("Account changed during connection".into());
    }
    drop(client);

    // 装箱临时传输建链 Future，避免 open_ssh_proxy_tunnel 栈帧过大。
    let (session, connection, _turn_credentials) =
        Box::pin(connect_temporary_ctun_transport(&material, &credential, &control_plane)).await?;
    let binding = session.binding.clone();
    let duplex = match ssh_tunnel::open_client_stream(
        connection.clone(),
        binding,
        ssh_tunnel::TARGET_SSH_PORT,
    )
    .await
    {
        Ok(duplex) => duplex,
        Err(error) => {
            session.revoke();
            connection.close();
            let _ = control_plane
                .lock()
                .await
                .disconnect_temporary_access(&material, &credential)
                .await;
            return Err(error);
        }
    };

    Ok(ssh_proxy::SshCtunTunnel::new(duplex, move || {
        Box::pin(async move {
            session.revoke();
            connection.close();
            let _ = control_plane
                .lock()
                .await
                .disconnect_temporary_access(&material, &credential)
                .await;
        })
    }))
}

async fn establish_temporary_ctun(
    material: control_plane_client::DirectEndpointMaterial,
    credential: String,
    progress: Option<Arc<ConnectProgressContext>>,
    control_plane: State<'_, ControlPlaneState>,
    remote_ctun: State<'_, RemoteCtunState>,
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<RemoteCtunSessionState, String> {
    let capability = material.capability.clone();
    let (session, connection, turn_credentials) =
        // 装箱传输建链 Future，使外层命令与窗口授权 Future 保持轻量栈占用。
        Box::pin(connect_temporary_ctun_transport_with_progress(
            &material,
            &credential,
            &control_plane.0,
            progress.clone(),
        ))
        .await?;
    let transport = session.transport;
    let expires_at = session.expires_at;
    let path_attempts = session.path_attempts.clone();
    let id = format!(
        "ctun-{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    );
    remote_ctun
        .0
        .lock()
        .map_err(|_| "remote CTUN state lock unavailable".to_owned())?
        .insert(
            id.clone(),
            RemoteCtunConnection {
                owner_window: window.label().to_owned(),
                binding: session.binding.clone(),
                capability,
                expires_at: session.expires_at,
                connection,
                request_lock: Arc::new(tokio::sync::Mutex::new(())),
                input_lock: Arc::new(tokio::sync::Mutex::new(0)),
                session,
                material,
                turn_credentials,
                temporary_credential: Some(credential),
                connection_generation: 0,
                forward_hub: Arc::new(tokio::sync::Mutex::new(None)),
            },
        );
    spawn_remote_ctun_expiry_cleanup(
        (*remote_ctun).clone(),
        control_plane.0.clone(),
        id.clone(),
        0,
        expires_at,
    );
    spawn_remote_ctun_watchdog(
        (*remote_ctun).clone(),
        control_plane.0.clone(),
        id.clone(),
        0,
        remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state unavailable after connect".to_owned())?
            .get(&id)
            .ok_or_else(|| "remote CTUN state was lost after connect".to_owned())?
            .connection
            .clone(),
    );
    outgoing_window::track_connection(&app, window.label(), &id).await?;
    if let Some(ctx) = &progress {
        ctx.emit("tunnel_ready", Some(transport));
    }
    Ok(RemoteCtunSessionState {
        id,
        state: transport,
        path_attempts,
    })
}

/// Connects an already-issued remote session through the native TURN adapter.
/// Both opaque handles are consumed in Rust; the WebView never receives the
/// endpoint candidate, TURN username, credential, or certificate material.
#[tauri::command]
async fn control_plane_connect_turn_ctun(
    session_grant_id: String,
    turn_credential_id: String,
    control_plane: State<'_, ControlPlaneState>,
    remote_ctun: State<'_, RemoteCtunState>,
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<RemoteCtunSessionState, String> {
    let (material, credentials) = {
        let mut client = control_plane.0.lock().await;
        let material = client.discover_direct_endpoint(&session_grant_id).await?;
        let credentials = client
            .take_turn_credentials(
                &turn_credential_id,
                &material.device_id,
                &material.capability,
                &material.access_grant_id,
                material.expires_at,
            )
            .await?;
        (material, credentials)
    };
    outgoing_window::authorize_target(&app, window.label(), &material.device_id)?;
    let capability = material.capability.clone();
    let (session, connection) =
        // 装箱 TURN 建链 Future，保持命令调用栈紧凑。
        match Box::pin(rendezvous_ctun::connect_turn_pinned(material.clone(), credentials.clone()))
            .await
        {
            Ok(result) => result,
            Err(error) => {
                let _ = control_plane
                    .0
                    .lock()
                    .await
                    .revoke_direct_session(&material.direct_session_id)
                    .await;
                return Err(error.to_string());
            }
        };
    let transport = session.transport;
    let expires_at = session.expires_at;
    let path_attempts = session.path_attempts.clone();
    let id = format!(
        "ctun-{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    );
    remote_ctun
        .0
        .lock()
        .map_err(|_| "remote CTUN state lock unavailable")?
        .insert(
            id.clone(),
            RemoteCtunConnection {
                owner_window: window.label().to_owned(),
                binding: session.binding.clone(),
                capability,
                expires_at: session.expires_at,
                connection,
                request_lock: Arc::new(tokio::sync::Mutex::new(())),
                input_lock: Arc::new(tokio::sync::Mutex::new(0)),
                session,
                material,
                turn_credentials: Some(credentials),
                temporary_credential: None,
                connection_generation: 0,
                forward_hub: Arc::new(tokio::sync::Mutex::new(None)),
            },
        );
    spawn_remote_ctun_expiry_cleanup(
        (*remote_ctun).clone(),
        control_plane.0.clone(),
        id.clone(),
        0,
        expires_at,
    );
    spawn_remote_ctun_watchdog(
        (*remote_ctun).clone(),
        control_plane.0.clone(),
        id.clone(),
        0,
        remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?
            .get(&id)
            .ok_or_else(|| "remote CTUN state was lost after connect".to_owned())?
            .connection
            .clone(),
    );
    outgoing_window::track_connection(&app, window.label(), &id).await?;
    Ok(RemoteCtunSessionState {
        id,
        state: transport,
        path_attempts,
    })
}

async fn establish_remote_ctun_replacement(
    material: control_plane_client::DirectEndpointMaterial,
    turn_credentials: Option<turn::TurnCredentials>,
) -> Result<
    (rendezvous_ctun::RendezvousCtunSession, ctun::CtunConnection),
    rendezvous_ctun::RendezvousCtunError,
> {
    match rendezvous_ctun::connect_discovered_direct(material.clone()).await {
        Ok(result) => Ok(result),
        Err(direct_error) => match turn_credentials {
            Some(credentials) => rendezvous_ctun::connect_turn_pinned(material, credentials)
                .await
                .map_err(|turn_error| {
                    rendezvous_ctun::RendezvousCtunError::Ctun(ctun::CtunError::Certificate(
                        format!(
                            "direct path failed: {direct_error}; TURN path failed: {turn_error}"
                        ),
                    ))
                }),
            None => Err(direct_error),
        },
    }
}

fn endpoint_material_changed(
    previous: &control_plane_client::DirectEndpointMaterial,
    current: &control_plane_client::DirectEndpointMaterial,
) -> bool {
    previous.addresses != current.addresses
        || previous.turn_candidate != current.turn_candidate
        || previous.certificate_der != current.certificate_der
        || previous
            .relay
            .as_ref()
            .map(|relay| (&relay.address, &relay.route))
            != current
                .relay
                .as_ref()
                .map(|relay| (&relay.address, &relay.route))
}

/// Endpoint refresh is allowed to change only transport candidates and their
/// proof material.  The refresh response must remain bound to the exact
/// consumed direct session; otherwise a stale or confused response could
/// replace an active connection with another session's endpoint.
fn refreshed_material_preserves_session(
    previous: &control_plane_client::DirectEndpointMaterial,
    current: &control_plane_client::DirectEndpointMaterial,
    expected_capability: &str,
    expected_expiry: chrono::DateTime<Utc>,
) -> bool {
    current.direct_session_id == previous.direct_session_id
        && current.access_grant_id == previous.access_grant_id
        && current.nonce == previous.nonce
        && current.capability == expected_capability
        && current.expires_at == expected_expiry
}

fn should_skip_preemptive_ctun_replacement(
    request_locked: bool,
    forward_hub_active: bool,
    relay_backed_and_healthy: bool,
) -> bool {
    request_locked || forward_hub_active || relay_backed_and_healthy
}

impl RemoteCtunConnection {
    // Preview, input and audio bypass the serial RPC lock. A new address,
    // certificate or relay route can be advertised while all three are live.
    fn keep_current_path(&self, previous_progress: u64) -> bool {
        self.connection.peer_progress() != previous_progress
            || should_skip_preemptive_ctun_replacement(
                self.request_lock.try_lock().is_err(),
                self.forward_hub
                    .try_lock()
                    .map_or(true, |hub| hub.as_ref().is_some_and(|h| !h.is_closed())),
                self.session.is_relay_backed() && self.session.is_relay_healthy(),
            )
    }
}

/// Polls the control plane while a QUIC connection remains open. A changed
/// endpoint advertisement can otherwise leave a healthy-looking connection
/// with no viable path after a network transition.
fn spawn_remote_ctun_network_monitor(
    remote_ctun: RemoteCtunState,
    control_plane: Arc<tokio::sync::Mutex<ControlPlaneClient>>,
    ctun_id: String,
    generation: u64,
    mut peer_progress: u64,
) {
    tokio::spawn(async move {
        // 每 15 秒检查一次中继心跳与令牌余量（与目标端维护节奏一致），普通端点候选轮询保持 30 秒周期。
        let mut interval = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(15),
            Duration::from_secs(15),
        );
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut tick_count = 0_u64;
        loop {
            interval.tick().await;
            tick_count = tick_count.wrapping_add(1);
            let snapshot = {
                let entries = match remote_ctun.0.lock() {
                    Ok(entries) => entries,
                    Err(_) => return,
                };
                let Some(entry) = entries.get(&ctun_id) else {
                    return;
                };
                if entry.connection_generation != generation
                    || entry.expires_at <= Utc::now()
                    || !entry.session.is_active()
                    || entry.connection.is_closed()
                {
                    return;
                }
                let renewal = entry.session.relay_needs_renewal();
                if !renewal && tick_count % 2 != 0 {
                    continue;
                }
                (
                    entry.material.clone(),
                    entry.turn_credentials.clone(),
                    entry.temporary_credential.clone(),
                    entry.binding.clone(),
                    entry.capability.clone(),
                    entry.expires_at,
                    entry.session.active_relay_route(),
                    renewal,
                    entry.session.relay_socket(),
                    std::mem::replace(&mut peer_progress, entry.connection.peer_progress()),
                )
            };
            let refreshed = {
                let client = control_plane.lock().await;
                match snapshot.2.as_deref() {
                    Some(credential) => {
                        client
                            .refresh_temporary_endpoint_with_route(
                                &snapshot.0,
                                credential,
                                snapshot.6.as_deref(),
                            )
                            .await
                    }
                    None => {
                        client
                            .refresh_direct_endpoint_with_route(
                                &snapshot.0,
                                snapshot.6.as_deref(),
                            )
                            .await
                    }
                }
            };
            let Ok(refreshed) = refreshed else {
                continue;
            };
            if !refreshed_material_preserves_session(
                &snapshot.0,
                &refreshed,
                &snapshot.4,
                snapshot.5,
            ) {
                continue;
            }
            // 若当前中继令牌临近过期或心跳超时，使用控制平面为既有/排空路由签发的新 Initiator 令牌
            // 在不中断现网 QUIC 流量的情况下原地续期。
            if snapshot.7 {
                if let Some(relay_socket) = snapshot.8.as_ref() {
                    let renewal_token = refreshed
                        .active_relay_registration
                        .as_deref()
                        .or_else(|| {
                            refreshed
                                .relay
                                .as_ref()
                                .filter(|relay| relay.route == relay_socket.route())
                                .map(|relay| relay.registration.as_str())
                        });
                    if let Some(token) = renewal_token {
                        match relay_socket.register_with_fallback(token).await {
                            Ok(()) => desktop_control::append_desktop_stream_diag(
                                "client relay_renew ok",
                            ),
                            Err(error) => desktop_control::append_desktop_stream_diag(&format!(
                                "client relay_renew err={error}"
                            )),
                        }
                    }
                }
            }
            {
                let Ok(mut entries) = remote_ctun.0.lock() else {
                    return;
                };
                let Some(entry) = entries.get_mut(&ctun_id) else {
                    return;
                };
                if entry.connection_generation != generation
                    || !entry.session.is_active()
                    || entry.connection.is_closed()
                {
                    return;
                }
                let changed = endpoint_material_changed(&snapshot.0, &refreshed);
                if !changed || entry.keep_current_path(snapshot.9) {
                    entry.material = refreshed;
                    drop(entries);
                    if changed {
                        desktop_control::append_desktop_stream_diag(&format!(
                            "client endpoint refresh kept generation={generation}"
                        ));
                    }
                    continue;
                }
            }
            let refreshed_for_registry = refreshed.clone();
            let Ok((new_session, new_connection)) =
                establish_remote_ctun_replacement(refreshed, snapshot.1.clone()).await
            else {
                continue;
            };
            if new_session.binding != snapshot.3 || new_session.expires_at != snapshot.5 {
                new_session.revoke();
                new_connection.close();
                continue;
            }
            let replacement = {
                let mut entries = match remote_ctun.0.lock() {
                    Ok(entries) => entries,
                    Err(_) => {
                        new_session.revoke();
                        new_connection.close();
                        return;
                    }
                };
                let Some(entry) = entries.get_mut(&ctun_id) else {
                    new_session.revoke();
                    new_connection.close();
                    return;
                };
                if entry.connection_generation != generation
                    || entry.expires_at <= Utc::now()
                    || !entry.session.is_active()
                    || entry.connection.is_closed()
                {
                    new_session.revoke();
                    new_connection.close();
                    return;
                }
                // A delayed reply or a new RPC can arrive during the dial.
                // Only the watchdog owns recovery after an actual close.
                if entry.keep_current_path(snapshot.9) {
                    entry.material = refreshed_for_registry;
                    new_session.revoke();
                    new_connection.close();
                    continue;
                }
                stop_local_voice_binding(&entry.binding);
                let old_connection = std::mem::replace(&mut entry.connection, new_connection);
                let old_session = std::mem::replace(&mut entry.session, new_session);
                entry.material = refreshed_for_registry;
                entry.connection_generation = entry.connection_generation.saturating_add(1);
                let next_generation = entry.connection_generation;
                let next_connection = entry.connection.clone();
                old_session.revoke();
                old_connection.close();
                (next_generation, next_connection)
            };
            desktop_control::append_desktop_stream_diag(&format!(
                "client endpoint refresh replaced silent generation={generation}"
            ));
            spawn_remote_ctun_expiry_cleanup(
                remote_ctun.clone(),
                control_plane.clone(),
                ctun_id.clone(),
                replacement.0,
                snapshot.5,
            );
            spawn_remote_ctun_watchdog(
                remote_ctun.clone(),
                control_plane.clone(),
                ctun_id.clone(),
                replacement.0,
                replacement.1,
            );
            return;
        }
    });
}

fn spawn_remote_ctun_watchdog(
    remote_ctun: RemoteCtunState,
    control_plane: Arc<tokio::sync::Mutex<ControlPlaneClient>>,
    ctun_id: String,
    generation: u64,
    observed: ctun::CtunConnection,
) {
    spawn_remote_ctun_network_monitor(
        remote_ctun.clone(),
        control_plane.clone(),
        ctun_id.clone(),
        generation,
        observed.peer_progress(),
    );
    tokio::spawn(async move {
        observed.closed().await;
        let mut retry_delay = Duration::from_millis(250);
        loop {
            let snapshot = {
                let entries = match remote_ctun.0.lock() {
                    Ok(entries) => entries,
                    Err(_) => return,
                };
                let Some(entry) = entries.get(&ctun_id) else {
                    return;
                };
                if entry.connection_generation != generation
                    || entry.expires_at <= Utc::now()
                    || !entry.session.is_active()
                {
                    return;
                }
                (
                    entry.material.clone(),
                    entry.turn_credentials.clone(),
                    entry.temporary_credential.clone(),
                    entry.binding.clone(),
                    entry.capability.clone(),
                    entry.expires_at,
                )
            };
            let refreshed = {
                let client = control_plane.lock().await;
                match snapshot.2.as_deref() {
                    Some(credential) => {
                        client
                            .refresh_temporary_endpoint(&snapshot.0, credential)
                            .await
                    }
                    None => client.refresh_direct_endpoint(&snapshot.0).await,
                }
            };
            let refreshed = match refreshed {
                Ok(material) => material,
                Err(_) => {
                    let remaining = snapshot.5.signed_duration_since(Utc::now());
                    let Ok(remaining) = remaining.to_std() else {
                        return;
                    };
                    if remaining.is_zero() {
                        return;
                    }
                    tokio::time::sleep(retry_delay.min(remaining)).await;
                    retry_delay = (retry_delay * 2).min(Duration::from_secs(10));
                    continue;
                }
            };
            if !refreshed_material_preserves_session(
                &snapshot.0,
                &refreshed,
                &snapshot.4,
                snapshot.5,
            ) {
                return;
            }
            let refreshed_for_registry = refreshed.clone();
            match establish_remote_ctun_replacement(refreshed, snapshot.1.clone()).await {
                Ok((new_session, new_connection)) => {
                    if new_session.binding != snapshot.3
                        || new_session.expires_at != snapshot.5
                        || snapshot.0.capability != snapshot.4
                    {
                        new_session.revoke();
                        new_connection.close();
                        return;
                    }
                    let (next_generation, next_connection) = {
                        let mut entries = match remote_ctun.0.lock() {
                            Ok(entries) => entries,
                            Err(_) => {
                                new_session.revoke();
                                new_connection.close();
                                return;
                            }
                        };
                        let Some(entry) = entries.get_mut(&ctun_id) else {
                            new_session.revoke();
                            new_connection.close();
                            return;
                        };
                        if entry.connection_generation != generation
                            || entry.expires_at <= Utc::now()
                            || !entry.session.is_active()
                        {
                            new_session.revoke();
                            new_connection.close();
                            return;
                        }
                        let old_connection =
                            std::mem::replace(&mut entry.connection, new_connection);
                        let old_session = std::mem::replace(&mut entry.session, new_session);
                        entry.material = refreshed_for_registry;
                        entry.connection_generation = entry.connection_generation.saturating_add(1);
                        let next_generation = entry.connection_generation;
                        let next_connection = entry.connection.clone();
                        old_session.revoke();
                        old_connection.close();
                        (next_generation, next_connection)
                    };
                    spawn_remote_ctun_expiry_cleanup(
                        remote_ctun.clone(),
                        control_plane.clone(),
                        ctun_id.clone(),
                        next_generation,
                        snapshot.5,
                    );
                    spawn_remote_ctun_watchdog(
                        remote_ctun,
                        control_plane,
                        ctun_id,
                        next_generation,
                        next_connection,
                    );
                    return;
                }
                Err(_) => {
                    let remaining = snapshot.5.signed_duration_since(Utc::now());
                    let Ok(remaining) = remaining.to_std() else {
                        return;
                    };
                    if remaining.is_zero() {
                        return;
                    }
                    tokio::time::sleep(retry_delay.min(remaining)).await;
                    retry_delay = (retry_delay * 2).min(Duration::from_secs(10));
                }
            }
        }
    });
}

/// Re-nominates an active CTUN session using only the material captured when
/// its one-use grant was consumed. A new QUIC connection is established first;
/// the old connection and registry are closed only after the replacement has
/// completed successfully. This preserves the exact grant binding and makes
/// network changes recoverable without minting a broader authorization.
#[tauri::command]
async fn control_plane_reconnect_ctun(
    ctun_id: String,
    control_plane: State<'_, ControlPlaneState>,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<RemoteCtunSessionState, String> {
    let (material, turn_credentials, temporary_credential, binding, capability, expires_at) = {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?;
        let entry = entries
            .get(&ctun_id)
            .ok_or_else(|| "Unknown or closed CTUN handle".to_owned())?;
        if entry.expires_at <= Utc::now() || !entry.session.is_active() {
            return Err("CTUN session is revoked or expired; issue a new session grant".into());
        }
        (
            entry.material.clone(),
            entry.turn_credentials.clone(),
            entry.temporary_credential.clone(),
            entry.binding.clone(),
            entry.capability.clone(),
            entry.expires_at,
        )
    };

    let refreshed_material = {
        let client = control_plane.0.lock().await;
        match temporary_credential.as_deref() {
            Some(credential) => {
                client
                    .refresh_temporary_endpoint(&material, credential)
                    .await
            }
            None => client.refresh_direct_endpoint(&material).await,
        }
    }
    .map_err(|error| error.to_string())?;
    if !refreshed_material_preserves_session(
        &material,
        &refreshed_material,
        &capability,
        expires_at,
    ) {
        return Err("refreshed path did not preserve the active session identity".into());
    }
    let material_for_registry = refreshed_material.clone();
    let material_capability = refreshed_material.capability.clone();
    let (new_session, new_connection) =
        // 装箱重连替换 Future，避免在非优化构建下累积大栈帧。
        Box::pin(establish_remote_ctun_replacement(refreshed_material, turn_credentials))
            .await
            .map_err(|error| error.to_string())?;
    if new_session.binding != binding
        || new_session.expires_at != expires_at
        || material_capability != capability
    {
        new_connection.close();
        new_session.revoke();
        return Err("reconnected path did not preserve the active grant binding".into());
    }

    let transport = new_session.transport;
    let path_attempts = new_session.path_attempts.clone();
    let mut entries = match remote_ctun.0.lock() {
        Ok(entries) => entries,
        Err(_) => {
            new_connection.close();
            new_session.revoke();
            return Err("remote CTUN state lock unavailable".into());
        }
    };
    let entry = match entries.get_mut(&ctun_id) {
        Some(entry) => entry,
        None => {
            new_connection.close();
            new_session.revoke();
            return Err("CTUN session closed while reconnecting".into());
        }
    };
    if entry.expires_at <= Utc::now() || !entry.session.is_active() {
        new_connection.close();
        new_session.revoke();
        return Err("CTUN session was revoked or expired during reconnect".into());
    }
    stop_local_voice_binding(&entry.binding);
    let old_connection = std::mem::replace(&mut entry.connection, new_connection);
    let old_session = std::mem::replace(&mut entry.session, new_session);
    entry.material = material_for_registry;
    entry.connection_generation = entry.connection_generation.saturating_add(1);
    let next_generation = entry.connection_generation;
    let next_connection = entry.connection.clone();
    entry.binding = binding;
    entry.capability = capability;
    entry.expires_at = expires_at;
    old_session.revoke();
    old_connection.close();
    drop(entries);
    spawn_remote_ctun_expiry_cleanup(
        (*remote_ctun).clone(),
        control_plane.0.clone(),
        ctun_id.clone(),
        next_generation,
        expires_at,
    );
    spawn_remote_ctun_watchdog(
        (*remote_ctun).clone(),
        control_plane.0.clone(),
        ctun_id.clone(),
        next_generation,
        next_connection,
    );
    Ok(RemoteCtunSessionState {
        id: ctun_id,
        state: transport,
        path_attempts,
    })
}
fn remote_capability_matches(actual: &str, expected: &str) -> bool {
    actual == expected
        || actual == "device.connect"
            && matches!(
                expected,
                "ssh.terminal"
                    | "port.forward"
                    | "usb.control"
                    | "sftp.read"
                    | "sftp.write"
                    | "screen.share"
                    | "desktop.control"
                    | "clipboard.read"
                    | "clipboard.write"
                    | "ai.share"
                    | "aix_control"
            )
}
#[tauri::command]
fn get_local_device_info() -> serde_json::Value {
    device_information::snapshot()
}
#[tauri::command]
fn set_local_device_alias(alias: String) -> Result<(), String> {
    device_information::set_alias(&alias)
}
/// 单次桌面画面帧、全尺寸截图与控制面元数据 RPC 超时：为跨公网中继重传预留充足窗口，同时防止对端卡死阻塞 `request_lock`。
const REMOTE_DESKTOP_FRAME_TIMEOUT: Duration = Duration::from_secs(15);
const REMOTE_DESKTOP_SCREENSHOT_TIMEOUT: Duration = Duration::from_secs(15);
// 与 headless-node `STREAM_READ_TIMEOUT = 15s` 对齐，避免高延迟/高丢包中继链路下控制面查询提前假超时。
const REMOTE_CONTROL_RPC_TIMEOUT: Duration = Duration::from_secs(15);
/// 一次超时后对端延迟到达的旧响应最多丢弃条数，避免一次超时后污染后续 Control/Media RPC 时序。
const MAX_STALE_FRAME_DRAINS: usize = 4;

/// 在统一截止时间内接收与请求流类型（`expected_kind`）匹配的绑权帧；
/// 若前置超时留下迟到的异类帧（如超时后才到的 `Media` 帧挡在下一个 `Control` 查询前），在此顺带排空以免误判协议错位。
async fn recv_bound_kind_with_timeout(
    connection: &ctun::CtunConnection,
    binding: &ctun::GrantBinding,
    expected_kind: ctun::CtunStreamKind,
    timeout: Duration,
    timeout_message: &'static str,
    mismatch_message: &'static str,
) -> Result<ctun::CtunFrame, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    for _ in 0..=MAX_STALE_FRAME_DRAINS {
        let frame = tokio::time::timeout_at(deadline, connection.recv_bound(binding))
            .await
            .map_err(|_| timeout_message.to_owned())?
            .map_err(|error| error.to_string())?;
        if frame.kind == expected_kind {
            return Ok(frame);
        }
    }
    Err(mismatch_message.into())
}

#[tauri::command]
async fn get_remote_device_info(
    ctun_id: String,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<serde_json::Value, String> {
    remote_device_info(&ctun_id, &remote_ctun).await
}

async fn remote_device_info(
    ctun_id: &str,
    remote_ctun: &RemoteCtunState,
) -> Result<serde_json::Value, String> {
    let (binding, request_lock) = {
        let entries = remote_ctun.0.lock().map_err(|_| "CTUN state unavailable")?;
        let entry = entries.get(ctun_id).ok_or("Connection is closed")?;
        (entry.binding.clone(), entry.request_lock.clone())
    };
    // Resolve the path after entering the RPC queue. The watchdog can change
    // generations while another caller holds the lock.
    let current_path = || {
        let entries = remote_ctun.0.lock().map_err(|_| "CTUN state unavailable")?;
        let entry = entries.get(ctun_id).ok_or("Connection is closed")?;
        if entry.expires_at <= Utc::now() {
            return Err("Device connection authorization expired");
        }
        if entry.binding != binding
            || entry.capability != "device.connect"
            || !entry.session.is_active()
        {
            return Err("Device connection authorization revoked");
        }
        Ok((entry.connection.clone(), entry.connection_generation))
    };
    let mut retried = false;
    loop {
        let guard = request_lock.lock().await;
        let (connection, generation) = current_path()?;
        let result = device_info_request(&connection, &binding).await;
        if let Err(err) = &result {
            desktop_control::append_desktop_stream_diag(&format!(
                "client info rtt_ms={} closed={} generation={generation} err={err}",
                connection.rtt().as_millis(),
                connection.is_closed()
            ));
        }
        let (current, current_generation) = current_path()?;
        if generation == current_generation && !current.is_closed() {
            let frame = result?;
            tool_response::check(&frame.payload)?;
            return serde_json::from_slice(&frame.payload)
                .map_err(|_| "Invalid device information response".into());
        }
        drop(guard);
        if retried {
            return Err("Connection is closed".into());
        }
        // Let the native watchdog repair the same grant before the UI requests
        // a fresh session. Replay only this read, never input or tool actions.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let (replacement, next) = current_path()?;
            if next != generation && !replacement.is_closed() {
                desktop_control::append_desktop_stream_diag(&format!(
                    "client info recovered generation={generation} next={next}"
                ));
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                desktop_control::append_desktop_stream_diag(&format!(
                    "client info recovery timeout generation={generation}"
                ));
                return Err("Connection is closed".into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        retried = true;
    }
}

async fn device_info_request(
    connection: &ctun::CtunConnection,
    binding: &ctun::GrantBinding,
) -> Result<ctun::CtunFrame, String> {
    if connection.is_closed() {
        return Err("Connection is closed".into());
    }
    connection
        .send(ctun::CtunFrame {
            kind: ctun::CtunStreamKind::Control,
            binding: binding.clone(),
            payload: b"device-info-v1".to_vec(),
        })
        .await
        .map_err(|err| err.to_string())?;
    recv_bound_kind_with_timeout(
        connection,
        binding,
        ctun::CtunStreamKind::Control,
        REMOTE_CONTROL_RPC_TIMEOUT,
        "Device information request timed out",
        "Invalid device information response",
    )
    .await
}

#[derive(Clone, Serialize)]
struct RemoteSessionMetrics {
    ctun_id: String,
    rtt_ms: u32,
    transport: &'static str,
    connected: bool,
}

/// 读取同一窗口所持有的远端 CTUN 会话实时 QUIC RTT 与在线状态，不获取协议串行锁以免阻塞画面帧或文件读写。
#[tauri::command]
fn get_remote_session_metrics(
    ctun_ids: Vec<String>,
    remote_ctun: State<'_, RemoteCtunState>,
    window: tauri::WebviewWindow,
) -> Result<Vec<RemoteSessionMetrics>, String> {
    let entries = remote_ctun
        .0
        .lock()
        .map_err(|_| "CTUN state unavailable")?;
    let now = Utc::now();
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for ctun_id in ctun_ids.into_iter().take(32) {
        if !seen.insert(ctun_id.clone()) {
            continue;
        }
        if let Some(entry) = entries.get(&ctun_id) {
            if entry.owner_window != window.label() {
                continue;
            }
            let connected = entry.session.is_active()
                && entry.expires_at > now
                && !entry.connection.is_closed();
            let rtt_ms = entry.connection.rtt().as_millis().min(u32::MAX as u128) as u32;
            out.push(RemoteSessionMetrics {
                ctun_id,
                rtt_ms,
                transport: entry.session.transport,
                connected,
            });
        } else {
            out.push(RemoteSessionMetrics {
                ctun_id,
                rtt_ms: 0,
                transport: "",
                connected: false,
            });
        }
    }
    Ok(out)
}
#[derive(Deserialize)]
struct InteractiveTerminalCommand {
    ctun_id: String,
    #[serde(flatten)]
    operation: interactive_terminal::RemoteTerminalRequest,
}
#[tauri::command]
async fn remote_ctun_interactive_terminal(
    request: InteractiveTerminalCommand,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<interactive_terminal::RemoteTerminalResponse, String> {
    request.operation.validate()?;
    let (connection, binding, request_lock) =
        remote_tool_connection(&request.ctun_id, &remote_ctun, "ssh.terminal")?;
    let _guard = request_lock.lock().await;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["ssh.terminal"],
    )?;
    let response =
        interactive_terminal::request(&connection, binding.clone(), request.operation).await?;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["ssh.terminal"],
    )?;
    Ok(response)
}
#[derive(Deserialize)]
struct RemoteAudioCommand {
    ctun_id: String,
    #[serde(flatten)]
    operation: remote_audio::AudioRequest,
}
#[tauri::command]
async fn remote_ctun_audio(
    request: RemoteAudioCommand,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_audio::AudioResponse, String> {
    request.operation.validate()?;
    let (connection, binding, request_lock) =
        remote_tool_connection(&request.ctun_id, &remote_ctun, "device.connect")?;
    let _guard = request_lock.lock().await;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["device.connect"],
    )?;
    let response = remote_audio::request(&connection, binding.clone(), request.operation).await?;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["device.connect"],
    )?;
    Ok(response)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteVoiceCommand {
    ctun_id: String,
    request_id: String,
    operation: String,
    voice_id: String,
    #[serde(default)]
    local_microphone: bool,
}
struct OutgoingVoice {
    ctun_id: String,
    binding: ctun::GrantBinding,
    id: String,
    sequence: u64,
    accepted: bool,
    token: Arc<std::sync::atomic::AtomicBool>,
    touched: std::time::Instant,
}
struct LocalVoiceCapture {
    touched: std::time::Instant,
    binding: ctun::GrantBinding,
    id: String,
    token: Arc<std::sync::atomic::AtomicBool>,
}
fn outgoing_voice() -> &'static Mutex<Option<OutgoingVoice>> {
    static STATE: std::sync::OnceLock<Mutex<Option<OutgoingVoice>>> = std::sync::OnceLock::new();
    STATE.get_or_init(Default::default)
}
fn local_voice_captures() -> &'static Mutex<HashMap<String, LocalVoiceCapture>> {
    static STATE: std::sync::OnceLock<Mutex<HashMap<String, LocalVoiceCapture>>> =
        std::sync::OnceLock::new();
    STATE.get_or_init(Default::default)
}
fn local_voice_audio() -> &'static remote_audio::AudioManager {
    static STATE: std::sync::OnceLock<remote_audio::AudioManager> = std::sync::OnceLock::new();
    STATE.get_or_init(Default::default)
}
fn stop_local_voice_capture(key: &str) {
    if let Ok(mut captures) = local_voice_captures().lock() {
        if let Some(capture) = captures.remove(key) {
            capture
                .token
                .store(false, std::sync::atomic::Ordering::Release);
            let _ = local_voice_audio().execute_authorized(
                &capture.binding,
                0,
                remote_audio::AudioRequest {
                    source: remote_audio::AudioSource::Microphone,
                    request_id: "voice-stop".into(),
                    operation: remote_audio::AudioOperation::Stop {
                        audio_id: capture.id,
                    },
                },
                capture.token,
            );
        }
    }
}
fn stop_local_voice_binding(binding: &ctun::GrantBinding) {
    audio_playback_manager().close_all();
    let keys = local_voice_captures()
        .lock()
        .map(|captures| {
            captures
                .iter()
                .filter(|(_, capture)| &capture.binding == binding)
                .map(|(key, _)| key.clone())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for key in keys {
        stop_local_voice_capture(&key);
    }
    if let Ok(mut outgoing) = outgoing_voice().lock() {
        if outgoing
            .as_ref()
            .is_some_and(|voice| &voice.binding == binding)
        {
            if let Some(voice) = outgoing.take() {
                voice
                    .token
                    .store(false, std::sync::atomic::Ordering::Release);
            }
        }
    }
}
fn cleanup_local_voice() {
    local_voice_audio().cleanup_expired();
    let stale = local_voice_captures()
        .lock()
        .map(|captures| {
            captures
                .iter()
                .filter(|(_, capture)| {
                    capture.touched.elapsed() >= std::time::Duration::from_secs(10)
                })
                .map(|(key, _)| key.clone())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for key in stale {
        stop_local_voice_capture(&key);
    }
    let expired = outgoing_voice().lock().ok().and_then(|state| {
        state
            .as_ref()
            .filter(|voice| voice.touched.elapsed() >= std::time::Duration::from_secs(10))
            .map(|voice| voice.binding.clone())
    });
    if let Some(binding) = expired {
        stop_local_voice_binding(&binding);
    }
}
fn stop_all_local_voice() {
    audio_playback_manager().close_all();
    local_voice_audio().cancel_all();
    if let Ok(mut captures) = local_voice_captures().lock() {
        for (_, capture) in captures.drain() {
            capture
                .token
                .store(false, std::sync::atomic::Ordering::Release);
        }
    }
    if let Ok(mut outgoing) = outgoing_voice().lock() {
        if let Some(voice) = outgoing.take() {
            voice
                .token
                .store(false, std::sync::atomic::Ordering::Release);
        }
    }
}
fn voice_microphone(
    key: &str,
    binding: &ctun::GrantBinding,
    expires: u64,
    authorization: Arc<std::sync::atomic::AtomicBool>,
    enabled: bool,
) -> Result<Vec<i16>, String> {
    if !enabled {
        stop_local_voice_capture(key);
        return Ok(vec![]);
    }
    if !authorization.load(std::sync::atomic::Ordering::Acquire) {
        stop_local_voice_capture(key);
        return Err("Voice permission disabled".into());
    }
    let mut captures = local_voice_captures()
        .lock()
        .map_err(|_| "Local voice state unavailable")?;
    if captures
        .get(key)
        .is_some_and(|capture| &capture.binding != binding)
    {
        return Err("Voice capture owner changed".into());
    }
    if !authorization.load(std::sync::atomic::Ordering::Acquire) {
        return Err("Voice permission disabled".into());
    }
    if !captures.contains_key(key) {
        if captures.len() >= 2 {
            return Err("Another voice microphone is active".into());
        }
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| "Random source unavailable")?;
        let id = format!(
            "voice-{}",
            random
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        let token = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let packet = local_voice_audio().execute_authorized(
            binding,
            expires,
            remote_audio::AudioRequest {
                source: remote_audio::AudioSource::Microphone,
                request_id: "voice-start".into(),
                operation: remote_audio::AudioOperation::Start {
                    audio_id: id.clone(),
                },
            },
            token.clone(),
        )?;
        if matches!(
            packet.state,
            remote_audio::AudioState::Error
                | remote_audio::AudioState::Unavailable
                | remote_audio::AudioState::Stopped
        ) {
            token.store(false, std::sync::atomic::Ordering::Release);
            return Err(packet
                .message
                .unwrap_or_else(|| "Microphone unavailable".into()));
        }
        if !authorization.load(std::sync::atomic::Ordering::Acquire) {
            token.store(false, std::sync::atomic::Ordering::Release);
            return Err("Voice permission disabled during microphone start".into());
        }
        captures.insert(
            key.into(),
            LocalVoiceCapture {
                touched: std::time::Instant::now(),
                binding: binding.clone(),
                id,
                token,
            },
        );
    }
    let capture = captures
        .get_mut(key)
        .ok_or("Voice microphone unavailable")?;
    capture.touched = std::time::Instant::now();
    let packet = local_voice_audio().execute_authorized(
        binding,
        expires,
        remote_audio::AudioRequest {
            source: remote_audio::AudioSource::Microphone,
            request_id: "voice-read".into(),
            operation: remote_audio::AudioOperation::Read {
                audio_id: capture.id.clone(),
            },
        },
        capture.token.clone(),
    )?;
    if matches!(
        packet.state,
        remote_audio::AudioState::Error
            | remote_audio::AudioState::Unavailable
            | remote_audio::AudioState::Stopped
    ) {
        return Err(packet
            .message
            .unwrap_or_else(|| "Microphone stopped".into()));
    }
    if !authorization.load(std::sync::atomic::Ordering::Acquire) {
        capture
            .token
            .store(false, std::sync::atomic::Ordering::Release);
        return Err("Voice permission disabled during microphone read".into());
    }
    Ok(packet.samples)
}
#[tauri::command]
async fn remote_ctun_voice(
    request: RemoteVoiceCommand,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_voice::VoiceResponse, String> {
    let (connection, binding, request_lock) =
        remote_tool_connection(&request.ctun_id, &remote_ctun, "device.connect")?;
    let _guard = request_lock.lock().await;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["device.connect"],
    )?;
    let expires = remote_ctun
        .0
        .lock()
        .map_err(|_| "Remote connection unavailable")?
        .get(&request.ctun_id)
        .ok_or("Connection closed")?
        .expires_at
        .timestamp()
        .max(0) as u64;
    remote_voice::VoiceRequest {
        request_id: request.request_id.clone(),
        operation: remote_voice::VoiceOperation::Start {
            voice_id: request.voice_id.clone(),
        },
    }
    .validate()?;
    let key = format!("source-{}", request.voice_id);
    let operation = match request.operation.as_str() {
        "start" => {
            let mut state = outgoing_voice()
                .lock()
                .map_err(|_| "Voice state unavailable")?;
            if state.is_some() {
                return Err("Another outgoing voice call is active".into());
            }
            *state = Some(OutgoingVoice {
                ctun_id: request.ctun_id.clone(),
                binding: binding.clone(),
                id: request.voice_id.clone(),
                sequence: 0,
                accepted: false,
                token: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                touched: std::time::Instant::now(),
            });
            remote_voice::VoiceOperation::Start {
                voice_id: request.voice_id.clone(),
            }
        }
        "exchange" => {
            let (sequence, accepted, token) = {
                let mut state = outgoing_voice()
                    .lock()
                    .map_err(|_| "Voice state unavailable")?;
                let voice = state
                    .as_mut()
                    .filter(|voice| {
                        voice.ctun_id == request.ctun_id
                            && voice.binding == binding
                            && voice.id == request.voice_id
                    })
                    .ok_or("Start voice before exchanging audio")?;
                if voice.touched.elapsed() >= std::time::Duration::from_secs(10) {
                    return Err("Voice call expired".into());
                }
                voice.touched = std::time::Instant::now();
                voice.sequence = voice
                    .sequence
                    .checked_add(1)
                    .ok_or("Voice sequence exhausted")?;
                (voice.sequence, voice.accepted, voice.token.clone())
            };
            let binding = binding.clone();
            let key = key.clone();
            let enabled = accepted && request.local_microphone;
            let samples = tauri::async_runtime::spawn_blocking(move || {
                voice_microphone(&key, &binding, expires, token, enabled)
            })
            .await
            .map_err(|error| error.to_string())??;
            remote_voice::VoiceOperation::Exchange {
                voice_id: request.voice_id.clone(),
                sequence,
                samples,
            }
        }
        "stop" => {
            stop_local_voice_capture(&key);
            let mut state = outgoing_voice()
                .lock()
                .map_err(|_| "Voice state unavailable")?;
            if state.as_ref().is_some_and(|voice| {
                voice.ctun_id == request.ctun_id
                    && voice.binding == binding
                    && voice.id == request.voice_id
            }) {
                *state = None;
            }
            remote_voice::VoiceOperation::Stop {
                voice_id: request.voice_id.clone(),
            }
        }
        _ => return Err("Invalid local voice operation".into()),
    };
    let wire_request = remote_voice::VoiceRequest {
        request_id: request.request_id,
        operation,
    };
    wire_request.validate()?;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["device.connect"],
    )?;
    if request.operation != "stop"
        && !outgoing_voice()
            .lock()
            .map_err(|_| "Voice state unavailable")?
            .as_ref()
            .is_some_and(|voice| {
                voice.binding == binding
                    && voice.ctun_id == request.ctun_id
                    && voice.id == request.voice_id
                    && voice.token.load(std::sync::atomic::Ordering::Acquire)
            })
    {
        stop_local_voice_capture(&key);
        return Err("Voice was stopped during capture".into());
    }
    let response = remote_voice::request(&connection, binding.clone(), wire_request).await;
    let active = ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["device.connect"],
    );
    if response.is_err() || active.is_err() {
        stop_local_voice_binding(&binding);
    }
    active?;
    let response = response?;
    let mut state = outgoing_voice()
        .lock()
        .map_err(|_| "Voice state unavailable")?;
    if let Some(voice) = state.as_mut().filter(|voice| {
        voice.ctun_id == request.ctun_id && voice.binding == binding && voice.id == request.voice_id
    }) {
        voice.accepted = response.state == remote_voice::VoiceState::Running;
        if response.state == remote_voice::VoiceState::Stopped {
            voice
                .token
                .store(false, std::sync::atomic::Ordering::Release);
            *state = None;
            stop_local_voice_capture(&key);
        }
    }

    Ok(response)
}
#[tauri::command]
fn incoming_voice_sessions(
    direct_offer: State<'_, DirectOfferState>,
) -> Vec<remote_voice::IncomingVoice> {
    direct_offer.0.voice_manager().incoming()
}
#[tauri::command]
fn accept_incoming_voice(
    voice_id: String,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<(), String> {
    direct_offer.0.voice_manager().accept(&voice_id)
}
#[tauri::command]
fn stop_incoming_voice(voice_id: String, direct_offer: State<'_, DirectOfferState>) {
    direct_offer.0.voice_manager().stop(&voice_id);
    stop_local_voice_capture(&format!("target-{voice_id}"));
}
#[tauri::command]
async fn poll_incoming_voice(
    voice_id: String,
    local_microphone: bool,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<remote_voice::VoiceResponse, String> {
    let manager = direct_offer.0.voice_manager();
    tauri::async_runtime::spawn_blocking(move || {
        let packet = manager.poll(&voice_id)?;
        let (binding, expires, token) = manager
            .binding_for(&voice_id)
            .ok_or("Voice authorization expired")?;
        let samples = voice_microphone(
            &format!("target-{voice_id}"),
            &binding,
            expires,
            token.clone(),
            local_microphone,
        )?;
        let still_valid =
            manager
                .binding_for(&voice_id)
                .is_some_and(|(current, _, current_token)| {
                    current == binding
                        && Arc::ptr_eq(&current_token, &token)
                        && token.load(std::sync::atomic::Ordering::Acquire)
                });
        if !still_valid {
            stop_local_voice_capture(&format!("target-{voice_id}"));
            return Err("Voice was stopped during capture".into());
        }
        if !samples.is_empty() {
            manager.push_return(&voice_id, packet.sequence, &samples)?;
        }
        Ok(packet)
    })
    .await
    .map_err(|error| error.to_string())?
}

fn usb_import_manager() -> &'static remote_usb_import::UsbImportManager {
    static MANAGER: std::sync::OnceLock<remote_usb_import::UsbImportManager> =
        std::sync::OnceLock::new();
    MANAGER.get_or_init(Default::default)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UsbPolicyRequest {
    enabled: bool,
    allowed_busids: Vec<String>,
    local_confirmation: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UsbImportRequest {
    ctun_id: String,
    busid: String,
}
#[derive(Serialize)]
struct UsbSharingStatus {
    #[serde(flatten)]
    policy: remote_usb::UsbPolicy,
    available_devices: Vec<remote_usb::LocalUsbDevice>,
    export_detail: Option<String>,
}
#[tauri::command]
async fn remote_usb_policy(
    state: State<'_, AppState>,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<UsbSharingStatus, String> {
    let mut policy = direct_offer.0.usb_policy()?;
    // Hydrate runtime USB policy from persisted AppState on first read after restart.
    if !policy.enabled && policy.allowed_busids.is_empty() {
        let mut persisted = lock(&state)?.usb_policy();
        if persisted.enabled || !persisted.allowed_busids.is_empty() {
            if persisted.enabled && !remote_usb::sharing_supported() {
                persisted.enabled = false;
            }
            if direct_offer.0.configure_usb(persisted.clone()).is_ok() {
                policy = direct_offer.0.usb_policy().unwrap_or(persisted);
            }
        }
    }
    // Windows 端合并 `usbipd state` 与 3240 导出列表，确保尚未绑定的鼠标/HID 设备也能在本机列表显示。
    let (available_devices, export_detail) = remote_usb::local_devices_detailed().await;
    Ok(UsbSharingStatus {
        policy,
        available_devices,
        export_detail,
    })
}
#[tauri::command]
async fn set_remote_usb_policy(
    request: UsbPolicyRequest,
    state: State<'_, AppState>,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<remote_usb::UsbPolicy, String> {
    if !request.local_confirmation {
        return Err("USB sharing changes require explicit local confirmation".into());
    }
    let next = remote_usb::UsbPolicy {
        enabled: request.enabled,
        allowed_busids: request.allowed_busids,
    };
    next.validate()?;
    // 启用共享前自动在 Windows 上为选中的未绑定设备执行 `usbipd bind`（不加 `--force`），
    // 让被控端用户无需手动开管理员命令行即可共享鼠标等 HID 设备。
    if next.enabled {
        remote_usb::ensure_windows_usbipd_bound(&next.allowed_busids).await?;
    }
    direct_offer.0.configure_usb(next.clone())?;
    {
        let mut local = lock(&state)?;
        local.set_usb_policy(next).map_err(|e| e.to_string())?;
        persist(&state, &local)?;
    }
    direct_offer.0.usb_policy()
}
#[tauri::command]
async fn remote_usb_import_readiness() -> Result<remote_usb_helper::UsbImportReadiness, String> {
    tauri::async_runtime::spawn_blocking(|| usb_import_manager().readiness())
        .await
        .map_err(|error| error.to_string())
}
#[tauri::command]
async fn list_remote_usb_devices(
    ctun_id: String,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<Vec<remote_usb::UsbDevice>, String> {
    let (connection, binding, request_lock) = {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "Remote CTUN state unavailable")?;
        let entry = entries.get(&ctun_id).ok_or("Unknown CTUN session")?;
        if !matches!(entry.capability.as_str(), "usb.control" | "device.connect")
            || entry.expires_at <= Utc::now()
            || !entry.session.is_active()
        {
            return Err("USB control grant is unavailable or expired".into());
        }
        (
            entry.connection.clone(),
            entry.binding.clone(),
            entry.request_lock.clone(),
        )
    };
    let _lease = request_lock
        .try_lock_owned()
        .map_err(|_| "USB session already has an active operation")?;
    let devices = remote_usb::list(&connection, &binding).await?;
    let valid = remote_ctun
        .0
        .lock()
        .map_err(|_| "Remote CTUN state unavailable")?
        .get(&ctun_id)
        .is_some_and(|entry| {
            entry.binding == binding
                && matches!(entry.capability.as_str(), "usb.control" | "device.connect")
                && entry.expires_at > Utc::now()
                && entry.session.is_active()
        });
    if !valid {
        return Err("USB authorization changed while loading inventory".into());
    }
    Ok(devices)
}
#[tauri::command]
async fn start_remote_usb_import(
    request: UsbImportRequest,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_usb_import::UsbImportHandle, String> {
    let (connection, binding, expiry, request_lock) = {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "Remote CTUN state unavailable")?;
        let entry = entries
            .get(&request.ctun_id)
            .ok_or("Unknown CTUN session")?;
        if !matches!(entry.capability.as_str(), "usb.control" | "device.connect")
            || entry.expires_at <= Utc::now()
            || !entry.session.is_active()
        {
            return Err("USB control grant is unavailable or expired".into());
        }
        (
            entry.connection.clone(),
            entry.binding.clone(),
            entry.expires_at.timestamp().max(0) as u64,
            entry.request_lock.clone(),
        )
    };
    let ctun_id = request.ctun_id;
    let result = usb_import_manager()
        .start(
            connection,
            binding.clone(),
            ctun_id.clone(),
            request.busid,
            expiry,
            request_lock,
        )
        .await?;
    let valid = remote_ctun
        .0
        .lock()
        .map_err(|_| "Remote CTUN state unavailable")?
        .get(&ctun_id)
        .is_some_and(|entry| {
            entry.binding == binding
                && matches!(entry.capability.as_str(), "usb.control" | "device.connect")
                && entry.expires_at > Utc::now()
                && entry.session.is_active()
        });
    if !valid {
        usb_import_manager().stop(&result.id)?;
        return Err("USB authorization changed during attachment".into());
    }
    Ok(result)
}
#[tauri::command]
fn stop_remote_usb_import(import_id: String) -> Result<(), String> {
    usb_import_manager().stop(&import_id)
}
#[tauri::command]
fn remote_usb_import_active(import_id: String) -> bool {
    usb_import_manager().active(&import_id)
}

fn audio_playback_manager() -> &'static audio_playback::AudioPlaybackManager {
    static STATE: std::sync::OnceLock<audio_playback::AudioPlaybackManager> =
        std::sync::OnceLock::new();
    STATE.get_or_init(Default::default)
}
pub(crate) fn system_devices_manager() -> &'static system_devices::SystemDevicesManager {
    static STATE: std::sync::OnceLock<system_devices::SystemDevicesManager> =
        std::sync::OnceLock::new();
    STATE.get_or_init(Default::default)
}
#[tauri::command]
async fn list_native_audio_outputs() -> Result<Vec<audio_playback::AudioOutput>, String> {
    tauri::async_runtime::spawn_blocking(audio_playback::list_outputs)
        .await
        .map_err(|error| error.to_string())?
}
#[tauri::command]
async fn open_native_audio_output(
    device_id: String,
) -> Result<audio_playback::PlaybackHandle, String> {
    tauri::async_runtime::spawn_blocking(move || audio_playback_manager().open(&device_id))
        .await
        .map_err(|error| error.to_string())?
}
#[tauri::command]
fn push_native_audio_output(request: audio_playback::PlaybackPacket) -> Result<(), String> {
    audio_playback_manager().push(request)
}
#[tauri::command]
fn close_native_audio_output(playback_id: String) -> Result<(), String> {
    audio_playback_manager().close(&playback_id)
}
#[tauri::command]
async fn system_devices_inventory() -> Result<system_devices::SystemDeviceInventory, String> {
    tauri::async_runtime::spawn_blocking(move || system_devices_manager().inventory())
        .await
        .map_err(|error| error.to_string())?
}
#[tauri::command]
async fn system_devices_action(
    request: system_devices::SystemDeviceAction,
) -> Result<system_devices::SystemDeviceInventory, String> {
    tauri::async_runtime::spawn_blocking(move || system_devices_manager().act(request))
        .await
        .map_err(|error| error.to_string())?
}

#[derive(Deserialize)]
struct RemoteCollaborationCommand {
    ctun_id: String,
    #[serde(flatten)]
    request: remote_collaboration::Request,
}
#[tauri::command]
async fn remote_ctun_collaboration(
    request: RemoteCollaborationCommand,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_collaboration::Snapshot, String> {
    request.request.validate()?;
    let (connection, binding, request_lock) =
        remote_tool_connection(&request.ctun_id, &remote_ctun, "device.connect")?;
    let _guard = request_lock.lock().await;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["device.connect"],
    )?;
    let response =
        remote_collaboration::request(&connection, binding.clone(), request.request).await?;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["device.connect"],
    )?;
    Ok(response)
}
#[derive(Deserialize)]
struct RemoteCameraCommand {
    ctun_id: String,
    #[serde(flatten)]
    operation: remote_camera::CameraRequest,
}
#[tauri::command]
async fn remote_ctun_camera(
    request: RemoteCameraCommand,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_camera::CameraResponse, String> {
    request.operation.validate()?;
    let (connection, binding, request_lock) =
        remote_tool_connection(&request.ctun_id, &remote_ctun, "device.connect")?;
    let _guard = request_lock.lock().await;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["device.connect"],
    )?;
    let response = remote_camera::request(&connection, binding.clone(), request.operation).await?;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["device.connect"],
    )?;
    Ok(response)
}
#[tauri::command]
fn request_local_camera_permission() {
    remote_camera::request_camera_permission();
}
#[tauri::command]
fn request_local_microphone_permission() -> Result<bool, String> {
    remote_audio::request_microphone_permission()
}
#[derive(Deserialize)]
struct RemoteMirrorCommand {
    ctun_id: String,
    request_id: String,
    #[serde(flatten)]
    operation: remote_mirror::MirrorOperation,
}
#[tauri::command]
fn get_incoming_mirror(
    direct_offer: State<'_, DirectOfferState>,
) -> Option<remote_mirror::IncomingMirror> {
    direct_offer.0.incoming_mirror()
}
#[tauri::command]
fn stop_incoming_mirror(mirror_id: String, direct_offer: State<'_, DirectOfferState>) {
    direct_offer.0.stop_incoming_mirror(&mirror_id);
}
/// 打开 Windows 系统「无线显示器 / 投影到此电脑」(Miracast) 或可选功能安装页，解决 Android 系统自带投屏发现。
#[tauri::command]
fn open_windows_wireless_display(mode: Option<String>) -> Result<(), String> {
    #[cfg(windows)]
    {
        let uri = if mode.as_deref() == Some("install") {
            "ms-settings:optionalfeatures"
        } else {
            "ms-projection:"
        };
        let mut cmd = std::process::Command::new("cmd");
        configure_background_command(&mut cmd);
        cmd.args(["/C", "start", "", uri])
            .spawn()
            .map_err(|e| format!("Unable to open Windows wireless display ({uri}): {e}"))?;
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        let _ = mode;
        Err("Windows Wireless Display / Miracast settings are available on Windows hosts only".into())
    }
}
#[tauri::command]
async fn remote_ctun_mirror(
    request: RemoteMirrorCommand,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_mirror::MirrorResponse, String> {
    let (connection, binding, request_lock) =
        remote_tool_connection(&request.ctun_id, &remote_ctun, "device.connect")?;
    let _guard = request_lock.lock().await;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["device.connect"],
    )?;
    // 控制端不再推送本机画面，仅通过受控信道向被控端启停局域网无线投屏宿主并轮询发现与投影帧。
    let operation = remote_mirror::MirrorRequest {
        request_id: request.request_id,
        operation: request.operation,
    };
    operation.validate()?;
    let response = remote_mirror::request(&connection, binding.clone(), operation).await?;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["device.connect"],
    )?;
    Ok(response)
}

fn download_sinks() -> &'static device_files::DownloadSinks {
    static SINKS: std::sync::OnceLock<device_files::DownloadSinks> = std::sync::OnceLock::new();
    SINKS.get_or_init(Default::default)
}
fn local_file_workspaces() -> &'static local_files::LocalWorkspaces {
    static WORKSPACES: std::sync::OnceLock<local_files::LocalWorkspaces> =
        std::sync::OnceLock::new();
    WORKSPACES.get_or_init(Default::default)
}
#[tauri::command]
async fn open_local_file_workspace(
    app: tauri::AppHandle,
    choose_directory: Option<bool>,
) -> Result<Option<local_files::LocalWorkspace>, String> {
    let chosen = choose_directory.unwrap_or(false);
    #[cfg(desktop)]
    let root = if chosen {
        use tauri_plugin_dialog::DialogExt;
        let (sender, receiver) = tokio::sync::oneshot::channel();
        app.dialog().file().pick_folder(move |path| {
            let _ = sender.send(path);
        });
        let Some(path) = receiver
            .await
            .map_err(|_| "Folder selection was interrupted")?
        else {
            return Ok(None);
        };
        path.into_path()
            .map_err(|_| "Selected folder is unavailable")?
    } else {
        app.path()
            .home_dir()
            .map_err(|_| "User directory is unavailable")?
    };
    #[cfg(not(desktop))]
    let root = {
        let _ = app;
        if chosen {
            return Err("Folder picker is desktop-only; using shared mobile folder".into());
        }
        shared_files::user_directory()?
    };
    tokio::task::spawn_blocking(move || local_file_workspaces().open(root).map(Some))
        .await
        .map_err(|_| "Unable to open local folder")?
}
#[tauri::command]
async fn run_local_device_files(
    workspace_id: String,
    request: device_files::FileRequest,
) -> Result<device_files::FileResponse, String> {
    tokio::task::spawn_blocking(move || local_file_workspaces().execute(&workspace_id, &request))
        .await
        .map_err(|_| "Unable to access local file workspace".to_owned())?
}
#[tauri::command]
async fn open_local_workspace_file(
    app: tauri::AppHandle,
    workspace_id: String,
    path: String,
) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    tokio::task::spawn_blocking(move || {
        local_file_workspaces().open_file(&workspace_id, &path, |native| {
            let native = native
                .to_str()
                .ok_or("Local file path is not valid Unicode")?;
            app.opener()
                .open_path(native, None::<&str>)
                .map_err(|error| error.to_string())
        })
    })
    .await
    .map_err(|_| "Unable to open local file".to_owned())?
}
#[tauri::command]
fn close_local_file_workspace(workspace_id: String) -> Result<(), String> {
    local_file_workspaces().close(&workspace_id)?;
    download_sinks().clear_workspace(&workspace_id);
    Ok(())
}
#[tauri::command]
async fn run_remote_device_files(
    ctun_id: String,
    request: device_files::FileRequest,
    local_workspace_id: Option<String>,
    destination_path: Option<String>,
    unique_download_name: Option<bool>,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<device_files::FileResponse, String> {
    // Cancellation is still effective if the remote peer has already expired.
    if let device_files::FileAction::Cancel { ref task_id } = request.action {
        download_sinks().cancel_task(&ctun_id, task_id);
    }
    if local_workspace_id.is_some() != destination_path.is_some()
        || local_workspace_id.is_some()
            && !matches!(
                &request.action,
                device_files::FileAction::BeginDownload { .. }
            )
    {
        return Err("A local folder destination is only valid when starting a download".into());
    }
    if unique_download_name.unwrap_or(false) && local_workspace_id.is_none() {
        return Err("Unique download names require a local workspace destination".into());
    }
    let destination = if let (Some(id), Some(path)) = (local_workspace_id, destination_path) {
        Some(
            tokio::task::spawn_blocking(move || {
                let destination = local_file_workspaces().download_destination(&id, &path)?;
                Ok::<_, String>(if unique_download_name.unwrap_or(false) {
                    destination.with_unique_name()
                } else {
                    destination
                })
            })
            .await
            .map_err(|_| "Unable to open download destination")??,
        )
    } else {
        None
    };
    let (connection, binding, request_lock) =
        remote_tool_connection(&ctun_id, &remote_ctun, "device.connect")?;
    let _guard = request_lock.lock().await;
    ensure_remote_ctun_capability_active(&ctun_id, &remote_ctun, &binding, &["device.connect"])?;
    let mut response =
        match device_files::request(&connection, binding.clone(), request.clone()).await {
            Ok(response) => response,
            Err(error) => {
                connection_activity::observe(
                    &ctun_id,
                    &request,
                    &device_files::FileResponse {
                        error: Some(error.clone()),
                        ..Default::default()
                    },
                    false,
                );
                if ensure_remote_ctun_capability_active(
                    &ctun_id,
                    &remote_ctun,
                    &binding,
                    &["device.connect"],
                )
                .is_err()
                {
                    download_sinks().clear_session(&ctun_id);
                }
                return Err(error);
            }
        };
    if let Err(error) =
        ensure_remote_ctun_capability_active(&ctun_id, &remote_ctun, &binding, &["device.connect"])
    {
        download_sinks().clear_session(&ctun_id);
        return Err(error);
    }
    let session = ctun_id.clone();
    let original_request = request.clone();
    let remote_task = response.task.as_ref().map(|task| task.task_id.clone());
    let processed = tokio::task::spawn_blocking(move || {
        match destination {
            Some(destination) => download_sinks().process_into(
                &session,
                &request,
                &mut response,
                Some(destination),
            )?,
            None => download_sinks().process(&session, &request, &mut response)?,
        }
        Ok::<_, String>(response)
    })
    .await
    .map_err(|_| "Unable to save file transfer progress".to_owned())
    .and_then(|value| value);
    let response = match processed {
        Ok(response) => response,
        Err(error) => {
            // A rejected local destination must not leave a remote download task alive.
            if matches!(
                original_request.action,
                device_files::FileAction::BeginDownload { .. }
            ) {
                if let Some(task_id) = remote_task {
                    download_sinks().cancel_task(&ctun_id, &task_id);
                    let cancel = device_files::FileRequest {
                        request_id: original_request.request_id,
                        action: device_files::FileAction::Cancel { task_id },
                    };
                    let _ = device_files::request(&connection, binding.clone(), cancel).await;
                }
            }
            return Err(error);
        }
    };
    if let Err(error) =
        ensure_remote_ctun_capability_active(&ctun_id, &remote_ctun, &binding, &["device.connect"])
    {
        download_sinks().clear_session(&ctun_id);
        return Err(error);
    }
    connection_activity::observe(&ctun_id, &original_request, &response, false);
    Ok(response)
}

/// Runs one bounded terminal action through an opaque direct CTUN handle. The
/// webview cannot supply peer address, SSH target/user/port, certificate,
/// grant binding, or any other transport material; command actions are
/// validated again by the endpoint executor.
#[tauri::command]
async fn run_remote_ctun_terminal(
    request: RemoteCtunTerminalRequest,
    remote_ctun: State<'_, RemoteCtunState>,
    state: State<'_, AppState>,
) -> Result<ssh_session::SshCommandResult, String> {
    let (connection, binding, request_lock) = {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?;
        let entry = entries
            .get(&request.ctun_id)
            .ok_or_else(|| "Unknown or closed CTUN handle".to_owned())?;
        if !remote_capability_matches(&entry.capability, "ssh.terminal")
            || entry.expires_at <= Utc::now()
            || !entry.session.is_active()
        {
            return Err("CTUN terminal capability is expired or not granted".into());
        }
        (
            entry.connection.clone(),
            entry.binding.clone(),
            entry.request_lock.clone(),
        )
    };
    let _request_guard = request_lock.lock().await;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["ssh.terminal"],
    )?;
    let response = ssh_ctun::request(
        &connection,
        binding,
        ssh_ctun::RemoteSshRequest::Terminal {
            request_id: format!(
                "remote-terminal-{}",
                Utc::now().timestamp_nanos_opt().unwrap_or_default()
            ),
            // Ignored by the remote endpoint's FixedLocalSshExecutor; retained
            // only as a protocol shape and is never caller-provided.
            target: ssh_session::SshTarget {
                host: "127.0.0.1".into(),
                user: "aixnn".into(),
                port: 22,
            },
            action: request.action,
            timeout_ms: 15_000,
        },
    )
    .await
    .map_err(|error| error.to_string())?;
    let result = match response {
        ssh_ctun::RemoteSshResponse::Terminal { value, .. } => value,
        _ => return Err("Remote CTUN returned an invalid terminal response".into()),
    };
    {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?;
        let entry = entries
            .get(&request.ctun_id)
            .ok_or_else(|| "CTUN handle was closed during operation".to_owned())?;
        if entry.expires_at <= Utc::now() || !entry.session.is_active() {
            return Err("CTUN terminal capability was revoked or expired during operation".into());
        }
    }
    let mut control = lock(&state)?;
    control.audit.append(
        "Remote CTUN terminal operation",
        "capability=ssh.terminal; content=omitted",
    );
    persist(&state, &control)?;
    Ok(result)
}

/// Requests one real, endpoint-captured desktop frame. Pixels are returned
/// only to the already-authorized desktop session for rendering; they are not
/// audited or persisted and never enter the control plane.
#[tauri::command]
async fn run_remote_ctun_desktop_frame(
    request: RemoteCtunDesktopFrameRequest,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<RemoteDesktopFrame, String> {
    let (connection, binding, request_lock, transport) = {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?;
        let entry = entries
            .get(&request.ctun_id)
            .ok_or_else(|| "Unknown or closed CTUN handle".to_owned())?;
        if !matches!(
            entry.capability.as_str(),
            "screen.share" | "desktop.control" | "device.connect"
        ) || entry.expires_at <= Utc::now()
            || !entry.session.is_active()
        {
            return Err("CTUN desktop capability is expired or not granted".into());
        }
        (
            entry.connection.clone(),
            entry.binding.clone(),
            entry.request_lock.clone(),
            entry.session.transport,
        )
    };
    let _request_guard = request_lock.lock().await;
    let rpc_started = std::time::Instant::now();
    let req_quality = request.quality.unwrap_or(70);
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["screen.share", "desktop.control"],
    )?;
    if let Err(error) = connection
        .send(ctun::CtunFrame {
            kind: ctun::CtunStreamKind::Media,
            binding: binding.clone(),
            payload: if request.screenshot {
                ctun::DisplayCaptureRequest {
                    display_index: request.display_index,
                }
                .encode_operation(true)
            } else if let (Some(max_width), Some(max_height)) =
                (request.max_width, request.max_height)
            {
                ctun::DisplayCaptureRequest {
                    display_index: request.display_index,
                }
                .encode_preview_with_resolution(req_quality, max_width, max_height)
            } else {
                ctun::DisplayCaptureRequest {
                    display_index: request.display_index,
                }
                .encode_preview(req_quality)
            }
            .map_err(|error| error.to_string())?,
        })
        .await
    {
        let msg = error.to_string();
        desktop_control::append_desktop_stream_diag(&format!(
            "client media transport={transport} rtt_ms={} disp={} q={} elapsed_ms={} bytes=0 err=send:{msg}",
            connection.rtt().as_millis(),
            request.display_index,
            req_quality,
            rpc_started.elapsed().as_millis(),
        ));
        return Err(msg);
    }
    let frame_timeout = if request.screenshot {
        REMOTE_DESKTOP_SCREENSHOT_TIMEOUT
    } else {
        REMOTE_DESKTOP_FRAME_TIMEOUT
    };
    let frame = match recv_bound_kind_with_timeout(
        &connection,
        &binding,
        ctun::CtunStreamKind::Media,
        frame_timeout,
        "Remote desktop frame timed out",
        "Remote desktop returned a mismatched media frame",
    )
    .await
    {
        Ok(frame) => frame,
        Err(msg) => {
            desktop_control::append_desktop_stream_diag(&format!(
                "client media transport={transport} rtt_ms={} disp={} q={} elapsed_ms={} bytes=0 err=recv:{msg}",
                connection.rtt().as_millis(),
                request.display_index,
                req_quality,
                rpc_started.elapsed().as_millis(),
            ));
            return Err(msg);
        }
    };
    if let Err(msg) = tool_response::check(&frame.payload) {
        desktop_control::append_desktop_stream_diag(&format!(
            "client media transport={transport} rtt_ms={} disp={} q={} elapsed_ms={} bytes={} err=tool:{msg}",
            connection.rtt().as_millis(),
            request.display_index,
            req_quality,
            rpc_started.elapsed().as_millis(),
            frame.payload.len(),
        ));
        return Err(msg);
    }
    let media = ctun::MediaFrame::decode(&frame.payload).map_err(|error| error.to_string())?;
    let elapsed_ms = rpc_started.elapsed().as_millis();
    if media.sequence == 0 || elapsed_ms > 500 {
        desktop_control::append_desktop_stream_diag(&format!(
            "client media transport={transport} rtt_ms={} disp={} q={} elapsed_ms={} bytes={} seq={} err=none",
            connection.rtt().as_millis(),
            request.display_index,
            req_quality,
            elapsed_ms,
            frame.payload.len(),
            media.sequence,
        ));
    }
    {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?;
        let entry = entries
            .get(&request.ctun_id)
            .ok_or_else(|| "CTUN handle was closed during capture".to_owned())?;
        if !matches!(
            entry.capability.as_str(),
            "screen.share" | "desktop.control" | "device.connect"
        ) || entry.binding != binding
            || entry.expires_at <= Utc::now()
            || !entry.session.is_active()
        {
            return Err("CTUN desktop capability was revoked or expired during capture".into());
        }
    }
    use base64::Engine;
    let jpeg_base64 = (media.pixel_format == 2)
        .then(|| base64::engine::general_purpose::STANDARD.encode(&media.pixels));
    Ok(RemoteDesktopFrame {
        jpeg_base64,
        sequence: media.sequence,
        captured_at_micros: media.captured_at_micros,
        width: media.width,
        height: media.height,
        stride: media.stride,
        pixel_format: media.pixel_format,
        pixels: if media.pixel_format == 2 {
            Vec::new()
        } else {
            media.pixels
        },
    })
}

#[tauri::command]
async fn list_remote_ctun_displays(
    ctun_id: String,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<Vec<RemoteDisplayDescriptor>, String> {
    let (connection, binding, request_lock) = {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?;
        let entry = entries
            .get(&ctun_id)
            .ok_or_else(|| "Unknown or closed CTUN handle".to_owned())?;
        if !matches!(
            entry.capability.as_str(),
            "screen.share" | "desktop.control" | "device.connect"
        ) || entry.expires_at <= Utc::now()
            || !entry.session.is_active()
        {
            return Err("CTUN desktop capability is expired or not granted".into());
        }
        (
            entry.connection.clone(),
            entry.binding.clone(),
            entry.request_lock.clone(),
        )
    };
    let _request_guard = request_lock.lock().await;
    ensure_remote_ctun_capability_active(
        &ctun_id,
        &remote_ctun,
        &binding,
        &["screen.share", "desktop.control"],
    )?;
    connection
        .send(ctun::CtunFrame {
            kind: ctun::CtunStreamKind::Control,
            binding: binding.clone(),
            payload: ctun::DisplayInventoryRequest.encode(),
        })
        .await
        .map_err(|error| error.to_string())?;
    let response = recv_bound_kind_with_timeout(
        &connection,
        &binding,
        ctun::CtunStreamKind::Control,
        REMOTE_CONTROL_RPC_TIMEOUT,
        "Remote display list timed out",
        "Remote CTUN returned a mismatched display inventory frame",
    )
    .await?;
    tool_response::check(&response.payload)?;
    ctun::decode_display_inventory(&response.payload)
        .map(|displays| {
            displays
                .into_iter()
                .map(|display| RemoteDisplayDescriptor {
                    index: display.index,
                    width: display.width,
                    height: display.height,
                    origin_x: display.origin_x,
                    origin_y: display.origin_y,
                    input_width: display.input_width,
                    input_height: display.input_height,
                    primary: display.primary,
                })
                .collect()
        })
        .map_err(|error| error.to_string())
}

/// 通过 `CtunStreamKind::Control` 发送强类型 `AXHC1\n` 主机控制请求并解码带错误语义的结构化响应。
async fn send_remote_ctun_host_control(
    ctun_id: &str,
    remote_ctun: &RemoteCtunState,
    request: remote_host_control::HostControlRequest,
    capabilities: &[&str],
) -> Result<remote_host_control::HostControlResponse, String> {
    let (connection, binding, request_lock) = {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?;
        let entry = entries
            .get(ctun_id)
            .ok_or_else(|| "Unknown or closed CTUN handle".to_owned())?;
        if !capabilities
            .iter()
            .any(|cap| remote_capability_matches(&entry.capability, cap))
            || entry.expires_at <= Utc::now()
            || !entry.session.is_active()
        {
            return Err("CTUN capability is expired or not granted".into());
        }
        (
            entry.connection.clone(),
            entry.binding.clone(),
            entry.request_lock.clone(),
        )
    };
    let _request_guard = request_lock.lock().await;
    ensure_remote_ctun_capability_active(ctun_id, remote_ctun, &binding, capabilities)?;
    let payload = remote_host_control::encode_request(&request)?;
    connection
        .send(ctun::CtunFrame {
            kind: ctun::CtunStreamKind::Control,
            binding: binding.clone(),
            payload,
        })
        .await
        .map_err(|error| error.to_string())?;
    let response = recv_bound_kind_with_timeout(
        &connection,
        &binding,
        ctun::CtunStreamKind::Control,
        REMOTE_CONTROL_RPC_TIMEOUT,
        "Remote host control request timed out",
        "Remote CTUN returned a mismatched host control frame",
    )
    .await?;
    tool_response::check(&response.payload)?;
    remote_host_control::decode_response(&response.payload)
}

#[tauri::command]
async fn remote_ctun_host_control_state(
    ctun_id: String,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_host_control::HostControlState, String> {
    let resp = send_remote_ctun_host_control(
        &ctun_id,
        &remote_ctun,
        remote_host_control::HostControlRequest::GetState,
        &["screen.share", "desktop.control"],
    )
    .await?;
    if !resp.ok {
        return Err(resp
            .message
            .unwrap_or_else(|| "Failed to query remote host control state".into()));
    }
    resp.state
        .ok_or_else(|| "Remote host control state missing in response".into())
}

#[tauri::command]
async fn list_remote_ctun_display_modes(
    ctun_id: String,
    display_index: u32,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_host_control::DisplayModesPayload, String> {
    let resp = send_remote_ctun_host_control(
        &ctun_id,
        &remote_ctun,
        remote_host_control::HostControlRequest::ListDisplayModes { display_index },
        &["screen.share", "desktop.control"],
    )
    .await?;
    if !resp.ok {
        return Err(resp
            .message
            .unwrap_or_else(|| "Failed to query remote display modes".into()));
    }
    resp.display_modes
        .ok_or_else(|| "Remote display modes missing in response".into())
}

#[tauri::command]
async fn set_remote_ctun_display_resolution(
    ctun_id: String,
    display_index: u32,
    width: u32,
    height: u32,
    refresh_hz: Option<u32>,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_host_control::DisplayModeOption, String> {
    let resp = send_remote_ctun_host_control(
        &ctun_id,
        &remote_ctun,
        remote_host_control::HostControlRequest::SetDisplayResolution {
            display_index,
            width,
            height,
            refresh_hz,
        },
        &["desktop.control"],
    )
    .await?;
    if !resp.ok {
        return Err(resp
            .message
            .unwrap_or_else(|| "Failed to change remote display resolution".into()));
    }
    resp.applied_mode
        .ok_or_else(|| "Applied display mode missing in response".into())
}

#[tauri::command]
async fn set_remote_ctun_host_speaker_mute(
    ctun_id: String,
    muted: bool,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_host_control::HostControlState, String> {
    let resp = send_remote_ctun_host_control(
        &ctun_id,
        &remote_ctun,
        remote_host_control::HostControlRequest::SetHostSpeakerMute { muted },
        &["screen.share", "desktop.control"],
    )
    .await?;
    if !resp.ok {
        return Err(resp
            .message
            .unwrap_or_else(|| "Failed to change remote speaker mute state".into()));
    }
    resp.state
        .ok_or_else(|| "Remote host control state missing in response".into())
}

#[tauri::command]
async fn set_remote_ctun_host_input_blocked(
    ctun_id: String,
    blocked: bool,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_host_control::HostControlState, String> {
    let resp = send_remote_ctun_host_control(
        &ctun_id,
        &remote_ctun,
        remote_host_control::HostControlRequest::SetHostInputBlocked { blocked },
        &["desktop.control"],
    )
    .await?;
    if !resp.ok {
        return Err(resp
            .message
            .unwrap_or_else(|| "Failed to toggle remote host input lock".into()));
    }
    resp.state
        .ok_or_else(|| "Remote host control state missing in response".into())
}

#[tauri::command]
async fn set_remote_ctun_privacy_screen(
    ctun_id: String,
    enabled: bool,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_host_control::HostControlState, String> {
    let resp = send_remote_ctun_host_control(
        &ctun_id,
        &remote_ctun,
        remote_host_control::HostControlRequest::SetPrivacyScreen { enabled },
        &["desktop.control"],
    )
    .await?;
    if !resp.ok {
        return Err(resp
            .message
            .unwrap_or_else(|| "Failed to toggle remote privacy screen".into()));
    }
    resp.state
        .ok_or_else(|| "Remote host control state missing in response".into())
}

#[tauri::command]
async fn set_remote_ctun_monitor_off(
    ctun_id: String,
    off: bool,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_host_control::HostControlState, String> {
    let resp = send_remote_ctun_host_control(
        &ctun_id,
        &remote_ctun,
        remote_host_control::HostControlRequest::SetMonitorOff { off },
        &["desktop.control"],
    )
    .await?;
    if !resp.ok {
        return Err(resp
            .message
            .unwrap_or_else(|| "Failed to change remote monitor power state".into()));
    }
    resp.state
        .ok_or_else(|| "Remote host control state missing in response".into())
}

#[tauri::command]
async fn set_remote_ctun_virtual_displays(
    ctun_id: String,
    enabled: bool,
    count: u8,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_host_control::HostControlState, String> {
    let resp = send_remote_ctun_host_control(
        &ctun_id,
        &remote_ctun,
        remote_host_control::HostControlRequest::SetVirtualDisplays { enabled, count },
        &["desktop.control"],
    )
    .await?;
    if !resp.ok {
        return Err(resp
            .message
            .unwrap_or_else(|| "Failed to configure remote virtual displays".into()));
    }
    resp.state
        .ok_or_else(|| "Remote host control state missing in response".into())
}

#[tauri::command]
async fn set_remote_ctun_auto_lock_on_disconnect(
    ctun_id: String,
    enabled: bool,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_host_control::HostControlState, String> {
    let resp = send_remote_ctun_host_control(
        &ctun_id,
        &remote_ctun,
        remote_host_control::HostControlRequest::SetAutoLockOnDisconnect { enabled },
        &["desktop.control"],
    )
    .await?;
    if !resp.ok {
        return Err(resp
            .message
            .unwrap_or_else(|| "Failed to configure auto-lock on disconnect".into()));
    }
    resp.state
        .ok_or_else(|| "Remote host control state missing in response".into())
}

#[tauri::command]
async fn enhance_remote_ctun_privacy(
    ctun_id: String,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_host_control::HostControlResponse, String> {
    let resp = send_remote_ctun_host_control(
        &ctun_id,
        &remote_ctun,
        remote_host_control::HostControlRequest::EnhancePrivacy,
        &["desktop.control"],
    )
    .await?;
    if !resp.ok {
        return Err(resp
            .message
            .unwrap_or_else(|| "Failed to enhance remote privacy protection".into()));
    }
    if resp.state.is_none() {
        return Err("Remote host control state missing in response".into());
    }
    Ok(resp)
}

#[tauri::command]
async fn remote_ctun_host_peripherals(
    ctun_id: String,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<remote_host_control::HostPeripheralDetails, String> {
    let resp = send_remote_ctun_host_control(
        &ctun_id,
        &remote_ctun,
        remote_host_control::HostControlRequest::GetPeripherals,
        &["screen.share", "desktop.control"],
    )
    .await?;
    if !resp.ok {
        return Err(resp
            .message
            .unwrap_or_else(|| "Failed to query remote peripheral devices".into()));
    }
    resp.peripherals
        .ok_or_else(|| "Remote peripheral list missing in response".into())
}

#[tauri::command]
async fn run_remote_ctun_system_action(
    ctun_id: String,
    action: remote_host_control::HostSystemAction,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<String, String> {
    let resp = send_remote_ctun_host_control(
        &ctun_id,
        &remote_ctun,
        remote_host_control::HostControlRequest::SystemAction { action },
        &["desktop.control"],
    )
    .await?;
    if !resp.ok {
        return Err(resp
            .message
            .unwrap_or_else(|| "Remote system action failed".into()));
    }
    Ok(resp.message.unwrap_or_else(|| "Done".into()))
}

#[tauri::command]
async fn send_remote_ctun_desktop_input(
    request: RemoteCtunDesktopInputRequest,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<(), String> {
    if !request.locally_confirmed {
        return Err("Desktop input requires local confirmation".into());
    }
    let (connection, binding, input_lock) = {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?;
        let entry = entries
            .get(&request.ctun_id)
            .ok_or_else(|| "Unknown or closed CTUN handle".to_owned())?;
        if !remote_capability_matches(&entry.capability, "desktop.control")
            || entry.expires_at <= Utc::now()
            || !entry.session.is_active()
        {
            return Err("CTUN desktop-control capability is expired or not granted".into());
        }
        (
            entry.connection.clone(),
            entry.binding.clone(),
            entry.input_lock.clone(),
        )
    };
    let mut last_sequence = input_lock.lock().await;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["desktop.control"],
    )?;
    // Two hover IPC requests can arrive in reverse order. Never send an
    // obsolete position after a newer move or a button boundary.
    let sequence = request.event.sequence();
    if matches!(request.event, ctun::DesktopInputEvent::PointerMove { .. })
        && sequence <= *last_sequence && sequence != 0
    {
        return Ok(());
    }
    connection
        .send_desktop_input(binding, request.event)
        .await
        .map_err(|error| error.to_string())?;
    *last_sequence = (*last_sequence).max(sequence);
    Ok(())
}

#[tauri::command]
async fn read_remote_ctun_clipboard(
    ctun_id: String,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<String, String> {
    let (connection, binding, request_lock) =
        remote_tool_connection(&ctun_id, &remote_ctun, "clipboard.read")?;
    let _request_guard = request_lock.lock().await;
    ensure_remote_ctun_capability_active(&ctun_id, &remote_ctun, &binding, &["clipboard.read"])?;
    connection
        .send_clipboard(binding.clone(), ctun::ClipboardMessage::Read)
        .await
        .map_err(|error| error.to_string())?;
    let frame = connection.recv().await.map_err(|error| error.to_string())?;
    if frame.kind != ctun::CtunStreamKind::Clipboard || frame.binding != binding {
        return Err("Remote clipboard returned a mismatched response".into());
    }
    ensure_remote_clipboard_active(&ctun_id, &remote_ctun, &binding, "clipboard.read")?;
    tool_response::check(&frame.payload)?;
    match ctun::ClipboardMessage::decode(&frame.payload).map_err(|error| error.to_string())? {
        ctun::ClipboardMessage::Text(text) => Ok(text),
        _ => Err("Remote clipboard returned an invalid read response".into()),
    }
}

#[tauri::command]
async fn write_remote_ctun_clipboard(
    request: RemoteCtunClipboardWriteRequest,
    remote_ctun: State<'_, RemoteCtunState>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if !request.locally_confirmed {
        return Err("Clipboard write requires local confirmation".into());
    }
    let (connection, binding, request_lock) =
        remote_tool_connection(&request.ctun_id, &remote_ctun, "clipboard.write")?;
    let _request_guard = request_lock.lock().await;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["clipboard.write"],
    )?;
    connection
        .send_clipboard(binding.clone(), ctun::ClipboardMessage::Write(request.text))
        .await
        .map_err(|error| error.to_string())?;
    let frame = connection.recv().await.map_err(|error| error.to_string())?;
    if frame.kind != ctun::CtunStreamKind::Clipboard || frame.binding != binding {
        return Err("Remote clipboard returned a mismatched response".into());
    }
    ensure_remote_clipboard_active(&request.ctun_id, &remote_ctun, &binding, "clipboard.write")?;
    tool_response::check(&frame.payload)?;
    if !matches!(
        ctun::ClipboardMessage::decode(&frame.payload).map_err(|error| error.to_string())?,
        ctun::ClipboardMessage::Acknowledged
    ) {
        return Err("Remote clipboard returned an invalid write response".into());
    }
    let mut control = lock(&state)?;
    control.audit.append(
        "Remote CTUN clipboard write",
        "capability=clipboard.write; content=omitted",
    );
    persist(&state, &control)
}

/// One explicitly enabled, text-only synchronization tick using the existing
/// authorized clipboard RPCs. No background task survives the caller/session.
#[tauri::command]
async fn sync_remote_ctun_clipboard(
    ctun_id: String,
    previous: Option<clipboard::SyncCursor>,
    remote_ctun: State<'_, RemoteCtunState>,
    state: State<'_, AppState>,
) -> Result<clipboard::SyncCursor, String> {
    // Only the device connection (with live target-side permission) supports
    // bidirectional sync, never a one-direction legacy clipboard grant.
    {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "Remote state unavailable")?;
        if entries
            .get(&ctun_id)
            .is_none_or(|entry| entry.capability != "device.connect")
        {
            return Err("Clipboard sync requires a device connection".into());
        }
    }
    let local = clipboard::read_text()?;
    let remote = read_remote_ctun_clipboard(ctun_id.clone(), remote_ctun.clone()).await?;
    let next = clipboard::SyncCursor::new(&local, &remote);
    match previous
        .as_ref()
        .map(|value| value.direction(&next))
        .unwrap_or(0)
    {
        1 => {
            write_remote_ctun_clipboard(
                RemoteCtunClipboardWriteRequest {
                    ctun_id,
                    text: local.clone(),
                    locally_confirmed: true,
                },
                remote_ctun,
                state,
            )
            .await?;
            Ok(clipboard::SyncCursor::new(&local, &local))
        }
        -1 => {
            // Do not overwrite a newer local copy made during the RPC.
            if clipboard::read_text()? != local {
                return Ok(next);
            }
            let (_, binding, _) = remote_tool_connection(&ctun_id, &remote_ctun, "clipboard.read")?;
            ensure_remote_clipboard_active(&ctun_id, &remote_ctun, &binding, "clipboard.read")?;
            clipboard::write_text(&remote)?;
            Ok(clipboard::SyncCursor::new(&remote, &remote))
        }
        _ => Ok(next),
    }
}

fn remote_tool_connection(
    ctun_id: &str,
    remote_ctun: &RemoteCtunState,
    capability: &str,
) -> Result<
    (
        ctun::CtunConnection,
        ctun::GrantBinding,
        Arc<tokio::sync::Mutex<()>>,
    ),
    String,
> {
    let entries = remote_ctun
        .0
        .lock()
        .map_err(|_| "remote CTUN state lock unavailable")?;
    let entry = entries
        .get(ctun_id)
        .ok_or_else(|| "Unknown or closed CTUN handle".to_owned())?;
    if !remote_capability_matches(&entry.capability, capability)
        || entry.expires_at <= Utc::now()
        || !entry.session.is_active()
    {
        return Err("CTUN tool capability is expired or not granted".into());
    }
    Ok((
        entry.connection.clone(),
        entry.binding.clone(),
        entry.request_lock.clone(),
    ))
}

fn ensure_remote_clipboard_active(
    ctun_id: &str,
    remote_ctun: &RemoteCtunState,
    binding: &ctun::GrantBinding,
    capability: &str,
) -> Result<(), String> {
    let entries = remote_ctun
        .0
        .lock()
        .map_err(|_| "remote CTUN state lock unavailable")?;
    let entry = entries
        .get(ctun_id)
        .ok_or_else(|| "CTUN handle was closed during clipboard operation".to_owned())?;
    if !remote_capability_matches(&entry.capability, capability)
        || entry.binding != *binding
        || entry.expires_at <= Utc::now()
        || !entry.session.is_active()
    {
        return Err("CTUN clipboard capability was revoked or expired during operation".into());
    }
    Ok(())
}

fn ensure_remote_ctun_capability_active(
    ctun_id: &str,
    remote_ctun: &RemoteCtunState,
    binding: &ctun::GrantBinding,
    capabilities: &[&str],
) -> Result<(), String> {
    let entries = remote_ctun
        .0
        .lock()
        .map_err(|_| "remote CTUN state lock unavailable")?;
    let entry = entries
        .get(ctun_id)
        .ok_or_else(|| "CTUN handle was closed before operation".to_owned())?;
    if !capabilities
        .iter()
        .any(|capability| remote_capability_matches(&entry.capability, capability))
        || entry.binding != *binding
        || entry.expires_at <= Utc::now()
        || !entry.session.is_active()
    {
        return Err("CTUN capability was revoked or expired before operation".into());
    }
    Ok(())
}
const MAX_REMOTE_CTUN_SFTP_PATH_BYTES: usize = 1024;
// SFTP payloads are JSON Vec<u8> arrays on the CTUN wire. Keep the raw cap
// below 256 KiB so worst-case high-byte JSON plus framing stays under 1 MiB.
const MAX_REMOTE_CTUN_SFTP_WRITE_BYTES: usize = 192 * 1024;
// Keep the webview boundary aligned with ssh_session's endpoint allowlist.
const REMOTE_CTUN_SFTP_ROOTS: &[&str] = &["/srv/aixnn", "/tmp/aixnn"];

fn remote_ctun_sftp_capability(action: ssh_session::SftpOperation) -> &'static str {
    match action {
        ssh_session::SftpOperation::List | ssh_session::SftpOperation::Read => "sftp.read",
        ssh_session::SftpOperation::Write => "sftp.write",
    }
}

fn validate_remote_ctun_sftp_request(request: &RemoteCtunSftpRequest) -> Result<(), String> {
    if !request.locally_confirmed {
        return Err("Remote CTUN SFTP operation requires local confirmation".into());
    }
    if request.action == ssh_session::SftpOperation::Write
        && request.write_bytes.as_ref().is_none_or(Vec::is_empty)
    {
        return Err("Remote CTUN SFTP write payload cannot be empty".into());
    }
    if request.task_id.as_ref().is_some_and(|value| {
        value.is_empty()
            || value.len() > 96
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }) {
        return Err("Remote CTUN SFTP task id is invalid".into());
    }
    let path = request.remote_path.as_str();
    if path.len() > MAX_REMOTE_CTUN_SFTP_PATH_BYTES
        || !path.starts_with('/')
        || path.contains('\0')
        || path.split('/').any(|part| part == "..")
        || path.chars().any(char::is_control)
        || path.contains(['\\', ':'])
    {
        return Err("Remote CTUN SFTP path is outside the bounded allowlist".into());
    }
    let normalized = path.trim_end_matches('/');
    if !REMOTE_CTUN_SFTP_ROOTS
        .iter()
        .any(|root| normalized == *root || normalized.starts_with(&format!("{root}/")))
    {
        return Err("Remote CTUN SFTP path is outside the bounded allowlist".into());
    }
    if request
        .write_bytes
        .as_ref()
        .is_some_and(|bytes| bytes.len() > MAX_REMOTE_CTUN_SFTP_WRITE_BYTES)
    {
        return Err("Remote CTUN SFTP write exceeds the bounded file limit".into());
    }
    if request.action != ssh_session::SftpOperation::Write && request.write_bytes.is_some() {
        return Err("Remote CTUN SFTP read operations cannot include write bytes".into());
    }
    Ok(())
}

fn remote_ctun_sftp_entry_is_valid(
    entry: &RemoteCtunConnection,
    expected_capability: &str,
    expected_binding: Option<&ctun::GrantBinding>,
) -> bool {
    remote_capability_matches(&entry.capability, expected_capability)
        && entry.expires_at > Utc::now()
        && entry.session.expires_at == entry.expires_at
        && entry.session.binding == entry.binding
        && expected_binding.is_none_or(|binding| binding == &entry.binding)
        && entry.session.is_active()
}

/// Saves an explicitly selected remote file to an endpoint-owned download
/// folder. The browser cannot choose an arbitrary local destination.
#[tauri::command]
async fn download_device_file(
    ctun_id: String,
    remote_path: String,
    remote_ctun: State<'_, RemoteCtunState>,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let name = remote_path
        .rsplit('/')
        .next()
        .filter(|name| {
            !name.is_empty()
                && *name != "."
                && *name != ".."
                && !name.contains(['\\', ':'])
                && !name.chars().any(char::is_control)
        })
        .ok_or("Invalid received file name")?
        .to_owned();
    let result = run_remote_ctun_sftp(
        RemoteCtunSftpRequest {
            ctun_id,
            remote_path,
            action: ssh_session::SftpOperation::Read,
            write_bytes: None,
            task_id: None,
            resume: false,
            locally_confirmed: true,
        },
        remote_ctun,
        state,
    )
    .await?;
    let bytes = result.bytes.ok_or("No file was received")?;
    let directory = shared_files::directory()?
        .parent()
        .ok_or("Download directory unavailable")?
        .join("aixnn-received");
    std::fs::create_dir_all(&directory).map_err(|_| "Unable to create received-file folder")?;
    for index in 0..1000 {
        let filename = if index == 0 {
            name.clone()
        } else {
            format!("{index}-{name}")
        };
        let path = directory.join(filename);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                use std::io::Write;
                file.write_all(&bytes)
                    .map_err(|_| "Unable to save received file")?;
                return Ok(path.to_string_lossy().into_owned());
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("Unable to save received file".into()),
        }
    }
    Err("Unable to choose a received-file name".into())
}
/// Runs one bounded typed SFTP operation through an opaque direct CTUN handle.
/// The webview cannot supply a peer address, SSH target, grant binding, or
/// arbitrary file path; both the local capability state and CTUN binding are
/// checked before and after the remote operation.
#[tauri::command]
async fn run_remote_ctun_sftp(
    request: RemoteCtunSftpRequest,
    remote_ctun: State<'_, RemoteCtunState>,
    state: State<'_, AppState>,
) -> Result<ssh_session::SftpResult, String> {
    validate_remote_ctun_sftp_request(&request)?;
    let capability = remote_ctun_sftp_capability(request.action);
    let (connection, binding, request_lock) = {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?;
        let entry = entries
            .get(&request.ctun_id)
            .ok_or_else(|| "Unknown or closed CTUN handle".to_owned())?;
        if !remote_ctun_sftp_entry_is_valid(entry, capability, None) {
            return Err("CTUN SFTP capability is expired, revoked, or not granted".into());
        }
        (
            entry.connection.clone(),
            entry.binding.clone(),
            entry.request_lock.clone(),
        )
    };
    let _request_guard = request_lock.lock().await;
    ensure_remote_ctun_capability_active(&request.ctun_id, &remote_ctun, &binding, &[capability])?;
    let response = ssh_ctun::request(
        &connection,
        binding.clone(),
        ssh_ctun::RemoteSshRequest::Sftp {
            request_id: format!(
                "remote-sftp-{}",
                Utc::now().timestamp_nanos_opt().unwrap_or_default()
            ),
            // The endpoint's FixedLocalSshExecutor ignores this target. It is
            // retained only for the typed protocol and is never caller-provided.
            target: ssh_session::SshTarget {
                host: "127.0.0.1".into(),
                user: "aixnn".into(),
                port: 22,
            },
            action: request.action,
            remote_path: request.remote_path,
            write_bytes: request.write_bytes,
            task_id: request.task_id,
            resume: request.resume,
            timeout_ms: 15_000,
        },
    )
    .await
    .map_err(|error| error.to_string())?;
    let result = match response {
        ssh_ctun::RemoteSshResponse::Sftp { value, .. } => value,
        _ => return Err("Remote CTUN returned an invalid SFTP response".into()),
    };
    {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?;
        let entry = entries
            .get(&request.ctun_id)
            .ok_or_else(|| "CTUN handle was closed during operation".to_owned())?;
        if !remote_ctun_sftp_entry_is_valid(entry, capability, Some(&binding)) {
            return Err(
                "CTUN SFTP capability was revoked, rebound, or expired during operation".into(),
            );
        }
    }
    let mut control = lock(&state)?;
    control.audit.append(
        "Remote CTUN SFTP operation",
        format!(
            "capability={capability}; operation={:?}; content=omitted",
            request.action
        ),
    );
    persist(&state, &control)?;
    Ok(result)
}

static NEXT_FORWARD_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[tauri::command]
async fn start_remote_ctun_port_forward(
    request: RemoteCtunForwardRequest,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
    state: State<'_, AppState>,
) -> Result<RemoteCtunForwardState, String> {
    if request.destination_label.is_empty()
        || request.destination_label.len() > 64
        || !request
            .destination_label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Invalid configured destination label".into());
    }
    if request.local_port == Some(0) {
        return Err("Local port must be between 1 and 65535".into());
    }
    let (connection, binding, expires_at, request_lock, durable, forward_hub_slot) = {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?;
        let entry = entries
            .get(&request.ctun_id)
            .ok_or_else(|| "Unknown CTUN handle".to_owned())?;
        if !matches!(entry.capability.as_str(), "port.forward" | "device.connect")
            || entry.expires_at <= Utc::now()
            || !entry.session.is_active()
        {
            return Err("CTUN port-forward capability is expired or not granted".into());
        }
        (
            entry.connection.clone(),
            entry.binding.clone(),
            entry.expires_at,
            entry.request_lock.clone(),
            entry.capability == "device.connect",
            entry.forward_hub.clone(),
        )
    };
    let requested_port = request.local_port.unwrap_or(0);
    // Retry briefly on AddrInUse for explicit ports so rapid OFF->ON toggling
    // succeeds even while a previous listener drop is still completing.
    let mut listener_opt = None;
    let attempts = if requested_port != 0 { 5 } else { 1 };
    for attempt in 0..attempts {
        match tokio::net::TcpListener::bind(("127.0.0.1", requested_port)).await {
            Ok(l) => {
                listener_opt = Some(l);
                break;
            }
            Err(err)
                if requested_port != 0
                    && err.kind() == std::io::ErrorKind::AddrInUse
                    && attempt + 1 < attempts =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            Err(_) => {
                return Err(if requested_port != 0 {
                    format!("Local port {requested_port} is already in use on 127.0.0.1")
                } else {
                    "Unable to bind local loopback forward port".into()
                });
            }
        }
    }
    let listener = listener_opt.ok_or("Unable to bind local loopback forward port")?;
    let port = listener
        .local_addr()
        .map_err(|_| "Unable to read local forward port")?
        .port();
    let seq = NEXT_FORWARD_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let id = format!(
        "forward-{}-{seq}",
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    );
    let (cancel, receiver) = tokio::sync::watch::channel(false);
    let expiry_cancel = cancel.clone();
    let listener_active = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let active = ActiveRemoteForward {
        ctun_id: request.ctun_id.clone(),
        cancel: cancel.clone(),
        network_proxy: None,
        listener_active: listener_active.clone(),
    };
    {
        // No transport/state locks while persisting local audit state.
        let mut control = lock(&state)?;
        control.audit.append(
            "Remote CTUN port-forward requested",
            format!("local_loopback_port={port}; content=omitted"),
        );
        persist(&state, &control)?;
    }

    if durable {
        // Durable sessions multiplex multiple independent port listeners over one ForwardHub.
        let hub = {
            let mut hub_guard = forward_hub_slot.lock().await;
            if let Some(existing) = hub_guard.as_ref().filter(|h| !h.is_closed()) {
                existing.clone()
            } else {
                let request_guard = request_lock
                    .try_lock_owned()
                    .map_err(|_| "CTUN forward is already in use")?;
                let created = network_proxy::spawn_forward_hub(
                    connection.clone(),
                    binding.clone(),
                    move || {
                        drop(request_guard);
                    },
                );
                *hub_guard = Some(created.clone());
                created
            }
        };
        {
            let entries = remote_ctun
                .0
                .lock()
                .map_err(|_| "remote CTUN state lock unavailable")?;
            let entry = entries
                .get(&request.ctun_id)
                .ok_or("CTUN connection closed before forward started")?;
            if entry.binding != binding
                || entry.expires_at <= Utc::now()
                || !entry.session.is_active()
                || !matches!(entry.capability.as_str(), "port.forward" | "device.connect")
            {
                return Err("CTUN forward capability expired before listener started".into());
            }
            let mut forward_entries = forwards
                .0
                .lock()
                .map_err(|_| "remote forward state lock unavailable")?;
            forward_entries.insert(id.clone(), active);
        }
        let task_forwards = (*forwards).clone();
        let task_id = id.clone();
        if let Err(err) = hub
            .add_listener(
                id.clone(),
                listener,
                request.destination_label,
                receiver,
                listener_active.clone(),
                Box::new(move || {
                    if let Ok(mut entries) = task_forwards.0.lock() {
                        entries.remove(&task_id);
                    }
                }),
            )
            .await
        {
            if let Ok(mut entries) = forwards.0.lock() {
                entries.remove(&id);
            }
            return Err(err.to_string());
        }
    } else {
        let request_guard = request_lock
            .try_lock_owned()
            .map_err(|_| "CTUN forward is already in use")?;
        {
            let entries = remote_ctun
                .0
                .lock()
                .map_err(|_| "remote CTUN state lock unavailable")?;
            let entry = entries
                .get(&request.ctun_id)
                .ok_or("CTUN connection closed before forward started")?;
            if entry.binding != binding
                || entry.expires_at <= Utc::now()
                || !entry.session.is_active()
                || !matches!(entry.capability.as_str(), "port.forward" | "device.connect")
            {
                return Err("CTUN forward capability expired before listener started".into());
            }
            let mut forward_entries = forwards
                .0
                .lock()
                .map_err(|_| "remote forward state lock unavailable")?;
            if forward_entries
                .values()
                .any(|entry| entry.ctun_id == request.ctun_id)
            {
                return Err("CTUN forward already started".into());
            }
            forward_entries.insert(id.clone(), active);
        }
        let task_forwards = (*forwards).clone();
        let task_id = id.clone();
        tokio::spawn(async move {
            let _request_guard = request_guard;
            let _ = port_forward::forward_one_local_client(
                connection.clone(),
                binding,
                listener,
                request.destination_label,
                receiver,
            )
            .await;
            listener_active.store(false, std::sync::atomic::Ordering::Release);
            if let Ok(mut entries) = task_forwards.0.lock() {
                entries.remove(&task_id);
            }
            connection.close();
        });
    }
    tokio::spawn(async move {
        if expires_at.timestamp() == 253402300799 {
            return;
        }
        tokio::select! {
            _ = expiry_cancel.closed() => {},
            _ = tokio::time::sleep((expires_at - Utc::now()).to_std().unwrap_or_default()) => { let _ = expiry_cancel.send(true); }
        }
    });
    Ok(RemoteCtunForwardState {
        id,
        local_port: port,
        state: if durable {
            "listening_loopback"
        } else {
            "listening_loopback_once"
        },
    })
}

#[tauri::command]
async fn list_remote_forward_destinations(
    ctun_id: String,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<Vec<String>, String> {
    let (connection, binding, request_lock) =
        remote_tool_connection(&ctun_id, &remote_ctun, "port.forward")?;
    let _guard = request_lock
        .try_lock()
        .map_err(|_| "CTUN forward is already in use")?;
    ensure_remote_ctun_capability_active(&ctun_id, &remote_ctun, &binding, &["port.forward"])?;
    connection
        .send(ctun::CtunFrame {
            kind: ctun::CtunStreamKind::Control,
            binding: binding.clone(),
            payload: b"forward-destinations-v1".to_vec(),
        })
        .await
        .map_err(|e| e.to_string())?;
    let response = connection
        .recv_bound(&binding)
        .await
        .map_err(|e| e.to_string())?;
    ensure_remote_ctun_capability_active(&ctun_id, &remote_ctun, &binding, &["port.forward"])?;
    if response.kind != ctun::CtunStreamKind::Control {
        return Err("Invalid forward destination response".into());
    }
    tool_response::check(&response.payload)?;
    let labels: Vec<String> = serde_json::from_slice(&response.payload)
        .map_err(|_| "Invalid forward destination response")?;
    if labels.len() > 128
        || labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 64
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
    {
        return Err("Invalid forward destinations".into());
    }
    Ok(labels)
}

#[tauri::command]
fn remote_ctun_forward_status(
    forward_id: String,
    forwards: State<'_, RemoteForwardState>,
) -> Result<bool, String> {
    Ok(forwards
        .0
        .lock()
        .map_err(|_| "remote forward state lock unavailable")?
        .get(&forward_id)
        .is_some_and(|entry| {
            entry
                .listener_active
                .load(std::sync::atomic::Ordering::Acquire)
        }))
}

// ── AI Share Commands (Local Discovery, Account Import, Quotas, Gateway & CLIProxyAPI) ──

#[tauri::command]
async fn ai_share_get_state(
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<ai_share::types::AiShareStateSnapshot, String> {
    let _ = ai_share.ensure_gateway_running().await;
    ai_share.build_snapshot()
}

#[tauri::command]
async fn ai_share_scan_tools(
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<ai_share::types::AiShareStateSnapshot, String> {
    let _ = ai_share.ensure_gateway_running().await;
    ai_share.build_snapshot()
}

#[tauri::command]
fn ai_share_set_global_enabled(
    enabled: bool,
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<ai_share::types::AiShareStateSnapshot, String> {
    {
        let mut guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
        guard.policy.set_global_enabled(enabled)?;
    }
    ai_share.build_snapshot()
}

#[tauri::command]
fn ai_share_set_tool_enabled(
    request: ai_share::types::AiShareToolToggleRequest,
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<ai_share::types::AiShareStateSnapshot, String> {
    let tool = ai_share::types::AiToolId::parse(&request.tool_id)
        .ok_or_else(|| format!("Unknown AI tool `{}`", request.tool_id))?;
    {
        let mut guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
        guard.policy.set_tool_enabled(tool, request.enabled)?;
    }
    ai_share.build_snapshot()
}

#[tauri::command]
fn ai_share_import_local_account(
    tool_id: String,
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<ai_share::types::ImportedAccountSummary, String> {
    let tool = ai_share::types::AiToolId::parse(&tool_id)
        .ok_or_else(|| format!("Unknown AI tool `{tool_id}`"))?;
    let mut guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
    let summary = ai_share::accounts::import_local_account(tool, &guard.vault)?;
    ai_share::resync_cpa_if_running(&mut guard);
    Ok(summary)
}

#[tauri::command]
async fn ai_share_test_account(
    tool_id: String,
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<ai_share::types::AccountTestResult, String> {
    let tool = ai_share::types::AiToolId::parse(&tool_id)
        .ok_or_else(|| format!("Unknown AI tool `{tool_id}`"))?;
    let vault = {
        let guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
        guard.vault.clone()
    };
    ai_share::accounts::test_imported_account(tool, &vault).await
}

#[tauri::command]
fn ai_share_remove_account(
    tool_id: String,
    record_id: Option<String>,
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<bool, String> {
    let tool = ai_share::types::AiToolId::parse(&tool_id)
        .ok_or_else(|| format!("Unknown AI tool `{tool_id}`"))?;
    let mut guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
    let removed = guard
        .vault
        .remove_account(tool.as_str(), record_id.as_deref())?;
    if removed {
        ai_share::resync_cpa_if_running(&mut guard);
    }
    Ok(removed)
}

#[tauri::command]
fn ai_share_upsert_device_policy(
    request: ai_share::types::AiShareDevicePolicyRequest,
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<ai_share::types::DeviceToolQuotaPolicy, String> {
    let tool = ai_share::types::AiToolId::parse(&request.tool_id)
        .ok_or_else(|| format!("Unknown AI tool `{}`", request.tool_id))?;
    let mut guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
    let updated = guard.policy.upsert_device_policy(
        tool,
        &request.device_id,
        &request.device_name,
        request.whitelisted,
        request.token_limit,
        request.reset_period,
    )?;
    if !request.whitelisted {
        ai_share::gateway::cancel_device_streams(&mut guard, &request.device_id, Some(tool.as_str()));
    }
    Ok(updated)
}

#[tauri::command]
fn ai_share_reset_device_usage(
    tool_id: String,
    device_id: String,
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<(), String> {
    let tool = ai_share::types::AiToolId::parse(&tool_id)
        .ok_or_else(|| format!("Unknown AI tool `{tool_id}`"))?;
    let mut guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
    guard.policy.reset_device_usage(tool, &device_id)
}

#[tauri::command]
fn ai_share_disconnect_device(
    request: ai_share::types::AiShareDeviceTargetRequest,
    ai_share: State<'_, ai_share::AiShareState>,
    direct_offer: State<'_, DirectOfferState>,
) -> Result<(), String> {
    let tool = ai_share::types::AiToolId::parse(&request.tool_id)
        .ok_or_else(|| format!("Unknown AI tool `{}`", request.tool_id))?;
    {
        let mut guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
        guard
            .policy
            .disconnect_device_tool(tool, &request.device_id)?;
        ai_share::gateway::cancel_device_streams(
            &mut guard,
            &request.device_id,
            if request.close_device_session {
                None
            } else {
                Some(tool.as_str())
            },
        );
    }
    if request.close_device_session {
        direct_offer.0.revoke_sessions_for_peer(&request.device_id);
    }
    Ok(())
}

#[tauri::command]
fn ai_share_create_scoped_token(
    request: ai_share::types::AiShareScopedTokenRequest,
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<ai_share::types::ScopedProxyTokenCreated, String> {
    let tool = ai_share::types::AiToolId::parse(&request.tool_id)
        .ok_or_else(|| format!("Unknown AI tool `{}`", request.tool_id))?;
    let mut guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
    guard.policy.create_scoped_token(
        tool,
        &request.device_id,
        &request.device_name,
        &request.label,
    )
}

#[tauri::command]
fn ai_share_revoke_scoped_token(
    token_id: String,
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<bool, String> {
    let mut guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
    guard.policy.revoke_scoped_token(&token_id)
}

#[tauri::command]
fn ai_share_cpa_status(
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<ai_share::types::CliProxyCoreStatus, String> {
    let mut guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
    Ok(guard.cpa.status())
}

#[tauri::command]
async fn ai_share_cpa_check_update(
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<ai_share::types::CliProxyCoreStatus, String> {
    let (ver, _) = ai_share::cpa_core::check_upstream_latest().await?;
    let mut guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
    let mut st = guard.cpa.status();
    st.update_available = st.version.as_deref().is_none_or(|cur| {
        cur.trim_start_matches('v') != ver.trim_start_matches('v')
    });
    st.latest_version = Some(ver);
    Ok(st)
}

#[tauri::command]
async fn ai_share_cpa_install_or_update(
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<ai_share::types::CliProxyCoreStatus, String> {
    // Perform download/unpack in an isolated temporary CpaCoreManager step without holding Mutex across awaits.
    let (vault, ai_dir) = {
        let guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
        (guard.vault.clone(), guard.policy.dir().to_path_buf())
    };
    {
        let mut guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
        guard.cpa.stop();
    }
    let mut temp_mgr = ai_share::cpa_core::CpaCoreManager::new(&ai_dir)?;
    let status = ai_share::cpa_core::download_and_install_upstream(&mut temp_mgr, &vault).await?;
    let mut guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
    guard.cpa = temp_mgr;
    Ok(status)
}

#[tauri::command]
fn ai_share_cpa_restart(
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<ai_share::types::CliProxyCoreStatus, String> {
    let mut guard = ai_share.0.lock().map_err(|_| "AI Share lock unavailable")?;
    let vault = guard.vault.clone();
    let _ = guard.cpa.start_if_installed(&vault)?;
    Ok(guard.cpa.status())
}

#[tauri::command]
async fn ai_share_rotate_magic_token(
    tool_id: String,
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<ai_share::types::AiShareStateSnapshot, String> {
    let _ = ai_share.ensure_gateway_running().await;
    let parsed = ai_share::types::AiToolId::parse(&tool_id)
        .ok_or_else(|| format!("Unsupported AI tool `{tool_id}`"))?;
    let _ = ai_share.ensure_magic_token(parsed, true)?;
    ai_share.build_snapshot()
}

/// 新建带备注的全局直连 Token（免装 AIxNN 设备凭此连接；同时同步为各工具设备列表里的可管理项）。
#[tauri::command]
async fn ai_share_create_global_token(
    label: String,
    initial_tools: Option<Vec<String>>,
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<ai_share::types::AiShareStateSnapshot, String> {
    let _ = ai_share.ensure_gateway_running().await;
    let parsed_tools: Vec<ai_share::types::AiToolId> = initial_tools
        .unwrap_or_default()
        .into_iter()
        .filter_map(|raw| ai_share::types::AiToolId::parse(&raw))
        .collect();
    let _ = ai_share.create_global_token(&label, parsed_tools)?;
    ai_share.build_snapshot()
}

/// 吊销指定的全局 Token，并从所有工具的设备列表中彻底清除。
#[tauri::command]
fn ai_share_revoke_global_token(
    token_id: String,
    ai_share: State<'_, ai_share::AiShareState>,
) -> Result<ai_share::types::AiShareStateSnapshot, String> {
    let _ = ai_share.revoke_global_token(&token_id)?;
    ai_share.build_snapshot()
}

#[tauri::command]
async fn ai_share_fetch_remote_catalog(
    ctun_id: String,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<ai_share::types::RemoteAiCatalog, String> {
    let (connection, binding, request_lock) =
        remote_tool_connection(&ctun_id, &remote_ctun, "ai.share")?;
    let _guard = request_lock
        .try_lock()
        .map_err(|_| "CTUN AI channel is busy")?;
    ensure_remote_ctun_capability_active(&ctun_id, &remote_ctun, &binding, &["device.connect"])?;
    connection
        .send(ctun::CtunFrame {
            kind: ctun::CtunStreamKind::Control,
            binding: binding.clone(),
            payload: b"ai-share-catalog-v1".to_vec(),
        })
        .await
        .map_err(|e| e.to_string())?;
    let response = connection
        .recv_bound(&binding)
        .await
        .map_err(|e| e.to_string())?;
    if response.kind != ctun::CtunStreamKind::Control {
        return Err("Invalid remote AI catalog response".into());
    }
    tool_response::check(&response.payload)?;
    serde_json::from_slice::<ai_share::types::RemoteAiCatalog>(&response.payload)
        .map_err(|_| "Invalid remote AI catalog payload".into())
}

#[tauri::command]
async fn ai_share_start_remote_proxy(
    request: ai_share::types::AiShareRemoteProxyStartRequest,
    remote_ctun: State<'_, RemoteCtunState>,
    proxies: State<'_, ai_share::remote_proxy::RemoteAiProxyState>,
) -> Result<ai_share::types::RemoteAiProxyHandle, String> {
    let (connection, binding, expires_at, request_lock, durable, forward_hub_slot) = {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?;
        let entry = entries
            .get(&request.ctun_id)
            .ok_or_else(|| "Unknown CTUN handle".to_owned())?;
        if entry.capability != "device.connect"
            || entry.expires_at <= Utc::now()
            || !entry.session.is_active()
        {
            return Err("AI tool sharing requires an active device.connect CTUN session".into());
        }
        (
            entry.connection.clone(),
            entry.binding.clone(),
            entry.expires_at,
            entry.request_lock.clone(),
            entry.capability == "device.connect",
            entry.forward_hub.clone(),
        )
    };
    if !durable {
        return Err("AI proxy requires durable device.connect transport".into());
    }

    // Fetch catalog first so we obtain the session's `gateway_token` and allowed tools.
    let catalog: ai_share::types::RemoteAiCatalog = {
        let _guard = request_lock
            .try_lock()
            .map_err(|_| "CTUN AI channel is busy")?;
        connection
            .send(ctun::CtunFrame {
                kind: ctun::CtunStreamKind::Control,
                binding: binding.clone(),
                payload: b"ai-share-catalog-v1".to_vec(),
            })
            .await
            .map_err(|e| e.to_string())?;
        let response = connection
            .recv_bound(&binding)
            .await
            .map_err(|e| e.to_string())?;
        tool_response::check(&response.payload)?;
        serde_json::from_slice(&response.payload)
            .map_err(|_| "Invalid remote AI catalog payload".to_string())?
    };

    let hub = {
        let mut hub_guard = forward_hub_slot.lock().await;
        if let Some(existing) = hub_guard.as_ref().filter(|h| !h.is_closed()) {
            existing.clone()
        } else {
            let request_guard = request_lock
                .try_lock_owned()
                .map_err(|_| "CTUN forward is already in use")?;
            let created = network_proxy::spawn_forward_hub(
                connection.clone(),
                binding.clone(),
                move || drop(request_guard),
            );
            *hub_guard = Some(created.clone());
            created
        }
    };

    let tunnel_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|_| "Unable to bind internal AI tunnel bridge port")?;
    let tunnel_port = tunnel_listener
        .local_addr()
        .map_err(|_| "Unable to read internal AI tunnel bridge port")?
        .port();
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let active_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let cleanup_proxies = proxies.inner().clone();
    let ctun_cleanup_id = request.ctun_id.clone();
    let forward_id = format!("ai-tun-{}-{}", request.ctun_id, tunnel_port);
    hub.add_listener(
        forward_id,
        tunnel_listener,
        catalog.gateway_label.clone(),
        cancel_rx.clone(),
        active_flag,
        Box::new(move || {
            if let Ok(mut guard) = cleanup_proxies.0.lock() {
                guard.retain(|_, p| {
                    if p.handle.ctun_id == ctun_cleanup_id {
                        let _ = p.cancel_tx.send(true);
                        false
                    } else {
                        true
                    }
                });
            }
        }),
    )
    .await
    .map_err(|e| e.to_string())?;

    let active_proxy = ai_share::remote_proxy::start_remote_ai_proxy(
        &request.ctun_id,
        &request.device_id,
        catalog,
        tunnel_port,
        request.local_port,
        cancel_tx.clone(),
        cancel_rx,
    )
    .await?;
    let handle = active_proxy.handle.clone();
    let expiry_cancel = cancel_tx;
    tokio::spawn(async move {
        if expires_at.timestamp() == 253402300799 {
            return;
        }
        tokio::select! {
            _ = expiry_cancel.closed() => {},
            _ = tokio::time::sleep((expires_at - Utc::now()).to_std().unwrap_or_default()) => {
                let _ = expiry_cancel.send(true);
            }
        }
    });
    proxies
        .0
        .lock()
        .map_err(|_| "Remote AI proxy lock unavailable")?
        .insert(handle.id.clone(), active_proxy);
    Ok(handle)
}

#[tauri::command]
fn ai_share_stop_remote_proxy(
    proxy_id: String,
    proxies: State<'_, ai_share::remote_proxy::RemoteAiProxyState>,
) -> Result<(), String> {
    if let Some(entry) = proxies
        .0
        .lock()
        .map_err(|_| "Remote AI proxy lock unavailable")?
        .remove(&proxy_id)
    {
        let _ = entry.cancel_tx.send(true);
    }
    Ok(())
}

#[tauri::command]
async fn start_remote_network_proxy(
    request: RemoteNetworkProxyRequest,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
    system_proxy: State<'_, SystemProxyState>,
    state: State<'_, AppState>,
) -> Result<RemoteNetworkProxyState, String> {
    let (connection, binding, expires_at, request_lock) = {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?;
        let entry = entries
            .get(&request.ctun_id)
            .ok_or_else(|| "Unknown CTUN handle".to_owned())?;
        if !matches!(
            entry.capability.as_str(),
            "network.proxy" | "device.connect"
        ) || entry.expires_at <= Utc::now()
            || !entry.session.is_active()
        {
            return Err("CTUN network-proxy capability is expired or not granted".into());
        }
        (
            entry.connection.clone(),
            entry.binding.clone(),
            entry.expires_at,
            entry.request_lock.clone(),
        )
    };
    let bind_ip = if request.share_on_lan {
        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    } else {
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    };
    let listener = tokio::net::TcpListener::bind(std::net::SocketAddr::new(
        bind_ip,
        request.port.unwrap_or(0),
    ))
    .await
    .map_err(|_| "Unable to bind SOCKS proxy listener")?;
    let local = listener
        .local_addr()
        .map_err(|_| "Unable to read proxy listener address")?;
    let advertised_address = if request.share_on_lan {
        get_if_addrs::get_if_addrs()
            .map_err(|_| "Unable to inspect local network interfaces")?
            .into_iter()
            .find_map(|interface| match interface.addr {
                get_if_addrs::IfAddr::V4(address)
                    if !interface.is_loopback() && !address.ip.is_link_local() =>
                {
                    Some(address.ip.to_string())
                }
                _ => None,
            })
            .ok_or("No usable IPv4 LAN address is available")?
    } else {
        "127.0.0.1".to_owned()
    };
    let mut secret = [0u8; 24];
    getrandom::fill(&mut secret).map_err(|_| "Unable to create temporary proxy credential")?;
    let password = secret
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let id = format!(
        "proxy-{}",
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    );
    let (cancel, receiver) = tokio::sync::watch::channel(false);
    let expiry_cancel = cancel.clone();
    let connection_guard = request_lock
        .try_lock_owned()
        .map_err(|_| "This CTUN connection already has an active request or proxy".to_owned())?;
    let proxy_connection = connection.clone();
    let proxy_binding = binding.clone();
    let proxy_password = password.clone();
    let system_proxy_manager = system_proxy.0.clone();
    let cleanup_proxy_id = id.clone();
    let listener_active = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mut control = lock(&state)?;
    control.audit.append(
        "Remote CTUN SOCKS proxy started",
        format!(
            "bind={}; port={}; mode={}; credentials=omitted",
            local.ip(),
            local.port(),
            if request.share_on_lan {
                "lan"
            } else {
                "loopback"
            }
        ),
    );
    persist(&state, &control)?;
    drop(control);
    tokio::spawn(async move {
        if expires_at.timestamp() == 253402300799 {
            return;
        }
        if let Ok(delay) = (expires_at - Utc::now()).to_std() {
            tokio::time::sleep(delay).await;
            let _ = expiry_cancel.send(true);
        }
    });
    forwards
        .0
        .lock()
        .map_err(|_| "remote forward state lock unavailable")?
        .insert(
            id.clone(),
            ActiveRemoteForward {
                ctun_id: request.ctun_id.clone(),
                cancel,
                network_proxy: Some((
                    // The wildcard LAN listener also accepts the OS-local
                    // loopback connection used by macOS system SOCKS.
                    "127.0.0.1".to_owned(),
                    local.port(),
                    system_proxy.0.clone(),
                )),
                listener_active: listener_active.clone(),
            },
        );
    let cleanup_forwards = forwards.0.clone();
    tokio::spawn(async move {
        let _guard = connection_guard;
        let _ = network_proxy::run_listener(
            proxy_connection,
            proxy_binding,
            listener,
            proxy_password,
            receiver,
        )
        .await;
        listener_active.store(false, std::sync::atomic::Ordering::SeqCst);
        if system_proxy_manager
            .disable(Some(&cleanup_proxy_id))
            .is_ok()
        {
            if let Ok(mut active) = cleanup_forwards.lock() {
                active.remove(&cleanup_proxy_id);
            }
        }
    });
    Ok(RemoteNetworkProxyState {
        id,
        local_port: local.port(),
        username: "aixnn",
        password,
        address: advertised_address,
        mode: if request.share_on_lan {
            "lan"
        } else {
            "loopback"
        },
    })
}

#[tauri::command]
fn set_remote_system_proxy(
    request: SystemProxyToggleRequest,
    forwards: State<'_, RemoteForwardState>,
) -> Result<system_proxy::SystemProxyStatus, String> {
    let active = forwards
        .0
        .lock()
        .map_err(|_| "remote forward state lock unavailable")?;
    let proxy = active
        .get(&request.proxy_id)
        .ok_or_else(|| "Unknown or closed network proxy".to_owned())?;
    let Some((address, port, manager)) = &proxy.network_proxy else {
        return Err("System proxy requires an active SOCKS listener".into());
    };
    if request.enabled {
        manager.enable(&request.proxy_id, address, *port)
    } else {
        manager.disable(Some(&request.proxy_id))
    }
}

#[tauri::command]
fn system_proxy_status(
    state: State<'_, SystemProxyState>,
) -> Result<system_proxy::SystemProxyStatus, String> {
    state.0.status()
}

#[tauri::command]
fn restore_system_proxy(
    state: State<'_, SystemProxyState>,
) -> Result<system_proxy::SystemProxyStatus, String> {
    state.0.disable(None)
}

#[tauri::command]
fn cancel_remote_network_proxy(
    request: RemoteNetworkProxyCancelRequest,
    forwards: State<'_, RemoteForwardState>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let mut active = forwards
        .0
        .lock()
        .map_err(|_| "remote forward state lock unavailable")?;
    let Some(current) = active.get(&request.proxy_id) else {
        return Ok(());
    };
    if let Some((_, _, manager)) = &current.network_proxy {
        // Preserve the live handle for a retry if macOS refuses restoration.
        manager.disable(Some(&request.proxy_id))?;
    }
    let current = active
        .remove(&request.proxy_id)
        .ok_or_else(|| "Unknown or closed proxy".to_owned())?;
    let _ = current.cancel.send(true);
    drop(active);
    let mut control = lock(&state)?;
    control
        .audit
        .append("Remote CTUN SOCKS proxy stopped", "content=omitted");
    persist(&state, &control)?;
    Ok(())
}

#[tauri::command]
fn remote_network_proxy_active(
    request: RemoteNetworkProxyCancelRequest,
    forwards: State<'_, RemoteForwardState>,
) -> Result<bool, String> {
    let active = forwards
        .0
        .lock()
        .map_err(|_| "remote forward state lock unavailable")?
        .get(&request.proxy_id)
        .is_some_and(|proxy| {
            proxy
                .listener_active
                .load(std::sync::atomic::Ordering::SeqCst)
        });
    Ok(active)
}

#[tauri::command]
fn cancel_remote_ctun_port_forward(
    request: RemoteCtunForwardCancelRequest,
    forwards: State<'_, RemoteForwardState>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let active = forwards
        .0
        .lock()
        .map_err(|_| "remote forward state lock unavailable")?
        .remove(&request.forward_id)
        .ok_or_else(|| "Unknown or closed forward".to_owned())?;
    let _ = active.cancel.send(true);
    let mut control = lock(&state)?;
    control
        .audit
        .append("Remote CTUN port-forward cancelled", "content=omitted");
    persist(&state, &control)
}
/// 查询远端设备 `aix-control` 组件启用、安装与版本状态（通过 `AXMC1\n` 透传）。
#[tauri::command]
async fn aix_control_remote_status(
    ctun_id: String,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<aix_control_mcp::RemoteAixControlStatus, String> {
    let (connection, binding, request_lock) =
        remote_tool_connection(&ctun_id, &remote_ctun, "aix_control")?;
    ensure_remote_ctun_capability_active(&ctun_id, &remote_ctun, &binding, &["device.connect"])?;
    let resp = aix_control_mcp::send_remote_mcp_request(
        &connection,
        &binding,
        &request_lock,
        &aix_control_mcp::AixControlMcpRequest::Status,
    )
    .await?;
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "Remote aix-control status check failed".to_owned()));
    }
    resp.status
        .ok_or_else(|| "Remote aix-control status payload missing".to_owned())
}

/// 经 CTUN `Control`（`AXMC1\n`）直接向被控端 `aix-control` 透传单条 MCP JSON-RPC 2.0 请求。
#[tauri::command]
async fn aix_control_remote_mcp_rpc(
    ctun_id: String,
    payload: serde_json::Value,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<serde_json::Value, String> {
    let (connection, binding, request_lock) =
        remote_tool_connection(&ctun_id, &remote_ctun, "aix_control")?;
    ensure_remote_ctun_capability_active(&ctun_id, &remote_ctun, &binding, &["device.connect"])?;
    let resp = aix_control_mcp::send_remote_mcp_request(
        &connection,
        &binding,
        &request_lock,
        &aix_control_mcp::AixControlMcpRequest::JsonRpc { payload },
    )
    .await?;
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "Remote aix-control MCP call failed".to_owned()));
    }
    Ok(resp.payload.unwrap_or(serde_json::Value::Null))
}

/// 在主控端启动仅绑定 `127.0.0.1` 的远程 `aix-control` Streamable HTTP MCP 透传桥。
#[tauri::command]
async fn aix_control_start_remote_mcp_bridge(
    request: aix_control_mcp::AixControlRemoteMcpStartRequest,
    remote_ctun: State<'_, RemoteCtunState>,
    bridges: State<'_, aix_control_mcp::RemoteAixControlMcpState>,
) -> Result<aix_control_mcp::AixControlRemoteMcpBridgeHandle, String> {
    let (connection, binding, request_lock) =
        remote_tool_connection(&request.ctun_id, &remote_ctun, "aix_control")?;
    ensure_remote_ctun_capability_active(
        &request.ctun_id,
        &remote_ctun,
        &binding,
        &["device.connect"],
    )?;
    aix_control_mcp::start_remote_mcp_bridge(
        &request.ctun_id,
        &request.device_id,
        connection,
        binding,
        request_lock,
        request.local_port,
        bridges.inner().clone(),
    )
    .await
}

/// 停止指定的远程 `aix-control` MCP HTTP 桥接。
#[tauri::command]
fn aix_control_stop_remote_mcp_bridge(
    bridge_id: String,
    bridges: State<'_, aix_control_mcp::RemoteAixControlMcpState>,
) -> Result<bool, String> {
    Ok(bridges.stop_bridge(&bridge_id))
}

/// 列出当前活跃的远程 `aix-control` MCP HTTP 桥接。
#[tauri::command]
fn aix_control_list_remote_mcp_bridges(
    bridges: State<'_, aix_control_mcp::RemoteAixControlMcpState>,
) -> Result<Vec<aix_control_mcp::AixControlRemoteMcpBridgeHandle>, String> {
    Ok(bridges.list_handles())
}

/// 列出当前所有已授权 `aix_control` 且仍活跃的 CTUN 会话节点（供 Fleet 并发编排选择器使用）。
#[tauri::command]
fn aix_control_list_active_fleet_targets(
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<Vec<aix_control_mcp::AixControlFleetTarget>, String> {
    let entries = remote_ctun
        .0
        .lock()
        .map_err(|_| "remote CTUN state lock unavailable")?;
    let now = Utc::now();
    let mut targets = Vec::new();
    for (ctun_id, entry) in entries.iter() {
        if remote_capability_matches(&entry.capability, "aix_control")
            && entry.expires_at > now
            && entry.session.is_active()
        {
            targets.push(aix_control_mcp::AixControlFleetTarget {
                ctun_id: ctun_id.clone(),
                device_id: entry.material.device_id.clone(),
                device_name: None,
            });
        }
    }
    targets.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    Ok(targets)
}

/// 向选中的多台活跃 CTUN 设备并发广播执行同一 `aix-control` MCP 工具（每台独立鉴权、单节点故障隔离）。
#[tauri::command]
async fn aix_control_fleet_mcp_broadcast(
    request: aix_control_mcp::AixControlFleetBroadcastRequest,
    remote_ctun: State<'_, RemoteCtunState>,
) -> Result<aix_control_mcp::AixControlFleetBroadcastReport, String> {
    let timeout_ms = aix_control_mcp::validate_fleet_broadcast(&request)?;
    let authorized: Vec<_> = request
        .targets
        .into_iter()
        .map(|target| {
            let auth = remote_tool_connection(&target.ctun_id, &remote_ctun, "aix_control")
                .and_then(|triple| {
                    ensure_remote_ctun_capability_active(
                        &target.ctun_id,
                        &remote_ctun,
                        &triple.1,
                        &["device.connect"],
                    )?;
                    Ok(triple)
                });
            (target, auth)
        })
        .collect();
    Ok(aix_control_mcp::run_fleet_broadcast(
        authorized,
        &request.tool_name,
        request.arguments,
        timeout_ms,
    )
    .await)
}

#[tauri::command]
async fn close_remote_ctun_session(
    ctun_id: String,
    remote_ctun: State<'_, RemoteCtunState>,
    forwards: State<'_, RemoteForwardState>,
    mcp_bridges: State<'_, aix_control_mcp::RemoteAixControlMcpState>,
    control_plane: State<'_, ControlPlaneState>,
    state: State<'_, AppState>,
    window: tauri::WebviewWindow,
) -> Result<EndpointCleanupStatus, String> {
    let (material, temporary_credential) = {
        let entries = remote_ctun
            .0
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?;
        let entry = entries
            .get(&ctun_id)
            .ok_or_else(|| "Unknown or closed CTUN handle".to_owned())?;
        if entry.owner_window != window.label() {
            return Err("Remote connection belongs to another window".into());
        }
        (entry.material.clone(), entry.temporary_credential.clone())
    };
    mcp_bridges.stop_for_ctun(&ctun_id);
    close_remote_ctun_cleanup_owned(&ctun_id, &remote_ctun.0, &forwards.0, Some(window.label()))?;
    let remote_cleanup_pending = revoke_closed_remote_sessions(
        &control_plane,
        &remote_ctun,
        vec![ClosedRemoteCtun {
            material,
            temporary_credential,
        }],
    )
    .await;
    let mut control = lock(&state)?;
    control.audit.append(
        "Remote CTUN session closed",
        if remote_cleanup_pending {
            "forwards_cancelled; remote_revoke_pending; content=omitted"
        } else {
            "forwards_cancelled; content=omitted"
        },
    );
    persist(&state, &control)?;
    Ok(EndpointCleanupStatus {
        remote_cleanup_pending,
    })
}
fn close_all_remote_ctun_sessions(
    remote_ctun: &RemoteCtunState,
    forwards: &RemoteForwardState,
) -> Result<Vec<ClosedRemoteCtun>, String> {
    usb_import_manager().stop_all();
    let entries: Vec<RemoteCtunConnection> = remote_ctun
        .0
        .lock()
        .map_err(|_| "remote CTUN state lock unavailable")?
        .drain()
        .map(|(_, entry)| entry)
        .collect();
    let mut closed = Vec::with_capacity(entries.len());
    for entry in entries {
        closed.push(ClosedRemoteCtun {
            material: entry.material.clone(),
            temporary_credential: entry.temporary_credential.clone(),
        });
        stop_local_voice_binding(&entry.binding);
        entry.session.revoke();
        entry.connection.close();
    }
    download_sinks().cancel_all();
    local_file_workspaces().clear_all();
    let active: Vec<ActiveRemoteForward> = forwards
        .0
        .lock()
        .map_err(|_| "remote forward state lock unavailable")?
        .drain()
        .map(|(_, forward)| forward)
        .collect();
    for forward in active {
        let _ = forward.cancel.send(true);
        if let Some((_, _, manager)) = &forward.network_proxy {
            let _ = manager.disable(None);
        }
    }
    Ok(closed)
}

fn close_remote_ctun_cleanup(
    ctun_id: &str,
    remote_ctun: &Mutex<HashMap<String, RemoteCtunConnection>>,
    forwards: &Mutex<HashMap<String, ActiveRemoteForward>>,
) -> Result<(), String> {
    close_remote_ctun_cleanup_owned(ctun_id, remote_ctun, forwards, None)
}

fn close_remote_ctun_cleanup_owned(
    ctun_id: &str,
    remote_ctun: &Mutex<HashMap<String, RemoteCtunConnection>>,
    forwards: &Mutex<HashMap<String, ActiveRemoteForward>>,
    owner: Option<&str>,
) -> Result<(), String> {
    let entry = {
        let mut entries = remote_ctun
            .lock()
            .map_err(|_| "remote CTUN state lock unavailable")?;
        if let Some(owner) = owner {
            let entry = entries
                .get(ctun_id)
                .ok_or("Unknown or closed CTUN handle")?;
            if entry.owner_window != owner {
                return Err("Remote connection belongs to another window".into());
            }
        }
        entries
            .remove(ctun_id)
            .ok_or_else(|| "Unknown or closed CTUN handle".to_owned())?
    };
    usb_import_manager().stop_ctun(ctun_id);
    stop_local_voice_binding(&entry.binding);
    entry.session.revoke();
    entry.connection.close();
    download_sinks().clear_session(ctun_id);
    let mut active = forwards
        .lock()
        .map_err(|_| "remote forward state lock unavailable")?;
    let ids: Vec<String> = active
        .iter()
        .filter_map(|(id, f)| (f.ctun_id == ctun_id).then_some(id.clone()))
        .collect();
    let mut recovery_error = None;
    for id in ids {
        if let Some(f) = active.remove(&id) {
            let _ = f.cancel.send(true);
            if let Some((_, _, manager)) = &f.network_proxy {
                if let Err(error) = manager.disable(None) {
                    recovery_error = Some(format!("Connection closed; system proxy recovery failed: {error}. Use Restore system proxy in network proxy settings."));
                }
            }
        }
    }
    drop(active);
    recovery_error.map_or(Ok(()), Err)
}

fn close_remote_ctun_grant(
    grant_id: &str,
    remote_ctun: &Mutex<HashMap<String, RemoteCtunConnection>>,
    forwards: &Mutex<HashMap<String, ActiveRemoteForward>>,
) -> Result<(), String> {
    let ids: Vec<String> = remote_ctun
        .lock()
        .map_err(|_| "remote CTUN state lock unavailable")?
        .iter()
        .filter_map(|(id, entry)| (entry.binding.access_grant_id == grant_id).then_some(id.clone()))
        .collect();
    for id in ids {
        close_remote_ctun_cleanup(&id, remote_ctun, forwards)?;
    }
    Ok(())
}
/// Detects only coarse platform facts. No shell command, package-manager
/// probe, config read, service change, privilege elevation, or network request
/// is made at this boundary.
#[tauri::command]
fn detect_ssh_bootstrap_platform() -> ssh_bootstrap::PlatformDetection {
    ssh_bootstrap::detect_local_platform()
}
/// Produces a review-only bootstrap plan. A caller must hold the exact active
/// `ssh.bootstrap` grant or have recorded target-side local confirmation.
#[tauri::command]
fn plan_ssh_bootstrap(
    request: SshBootstrapPlanRequest,
    state: State<'_, AppState>,
) -> Result<ssh_bootstrap::SshBootstrapPlan, String> {
    let subject = AccountId(request.account_id);
    let device = DeviceId(request.device_id);
    let mut control = lock(&state)?;
    if request.locally_confirmed {
        // This command runs on the target endpoint: an explicit local
        // confirmation is an alternative to a remote durable grant, but it
        // cannot be replayed for a different device or a retired endpoint.
        if control.device.id != device {
            return Err(domain::Denial::UnknownDevice.to_string());
        }
        if control.device.status != DeviceStatus::Active {
            return Err(domain::Denial::DeviceNotActive.to_string());
        }
        control.audit.append(
            "SSH bootstrap plan locally confirmed",
            "Review-only plan requested; no package or configuration action executed",
        );
        persist(&state, &control)?;
    } else {
        control
            .authorize_exact_grant(
                &request.access_grant_id,
                &subject,
                &device,
                Capability::SshBootstrap,
                false,
            )
            .map_err(|error| error.to_string())?;
    }
    ssh_bootstrap::plan_bootstrap(ssh_bootstrap::detect_local_platform(), true)
        .map_err(|error| error.to_string())
}
fn authorize_ssh_bootstrap_request(
    access_grant_id: &str,
    account_id: &str,
    device_id: &str,
    locally_confirmed: bool,
    state: &State<'_, AppState>,
) -> Result<(), String> {
    let subject = AccountId(account_id.into());
    let device = DeviceId(device_id.into());
    let mut control = lock(state)?;
    if locally_confirmed {
        if control.device.id != device {
            return Err(domain::Denial::UnknownDevice.to_string());
        }
        if control.device.status != DeviceStatus::Active {
            return Err(domain::Denial::DeviceNotActive.to_string());
        }
        control.audit.append(
            "SSH bootstrap locally confirmed",
            "Target endpoint confirmation recorded for macOS SSH adapter operation",
        );
        persist(state, &control)?;
        Ok(())
    } else {
        control
            .authorize_exact_grant(
                access_grant_id,
                &subject,
                &device,
                Capability::SshBootstrap,
                false,
            )
            .map_err(|error| error.to_string())
    }
}
/// Reads the Apple-provided OpenSSH service state and produces the exact
/// checksum-bound config/impact/rollback plan. No system state is changed.
#[tauri::command]
fn plan_macos_ssh_bootstrap(
    request: SshBootstrapPlanRequest,
    state: State<'_, AppState>,
) -> Result<ssh_bootstrap::MacosBootstrapPlan, String> {
    authorize_ssh_bootstrap_request(
        &request.access_grant_id,
        &request.account_id,
        &request.device_id,
        request.locally_confirmed,
        &state,
    )?;
    ssh_bootstrap::plan_macos_bootstrap().map_err(|error| error.to_string())
}
/// Executes only the fixed reviewed macOS adapter. The request must carry a
/// target-side confirmation; this process never invokes sudo or an elevation
/// utility. Non-administrators receive a privilege-prompt-required error.
#[tauri::command]
fn execute_macos_ssh_bootstrap(
    request: MacosSshBootstrapExecuteRequest,
    state: State<'_, AppState>,
) -> Result<ssh_bootstrap::MacosBootstrapResult, String> {
    authorize_ssh_bootstrap_request(
        &request.access_grant_id,
        &request.account_id,
        &request.device_id,
        request.locally_confirmed,
        &state,
    )?;
    let result = ssh_bootstrap::execute_macos_bootstrap(
        request.locally_confirmed,
        &request.configuration_sha256,
    )
    .map_err(|error| error.to_string())?;
    let mut control = lock(&state)?;
    control
        .audit
        .append("macOS SSH bootstrap executed", &result.audit_summary);
    persist(&state, &control)?;
    Ok(result)
}
#[tauri::command]
fn rollback_macos_ssh_bootstrap(
    request: MacosSshBootstrapRollbackRequest,
    state: State<'_, AppState>,
) -> Result<String, String> {
    authorize_ssh_bootstrap_request(
        &request.access_grant_id,
        &request.account_id,
        &request.device_id,
        request.locally_confirmed,
        &state,
    )?;
    let summary = ssh_bootstrap::rollback_macos_bootstrap(
        request.locally_confirmed,
        &request.backup_path,
        request.remove_configuration,
    )
    .map_err(|error| error.to_string())?;
    let mut control = lock(&state)?;
    control
        .audit
        .append("macOS SSH bootstrap rolled back", &summary);
    persist(&state, &control)?;
    Ok(summary)
}
/// Produces an exact fixed Linux adapter plan. It does not execute a package
/// manager, modify configuration, or start a service.
#[tauri::command]
fn plan_linux_ssh_bootstrap(
    request: SshBootstrapPlanRequest,
    state: State<'_, AppState>,
) -> Result<ssh_bootstrap::NativeBootstrapPlan, String> {
    authorize_ssh_bootstrap_request(
        &request.access_grant_id,
        &request.account_id,
        &request.device_id,
        request.locally_confirmed,
        &state,
    )?;
    ssh_bootstrap::plan_linux_bootstrap().map_err(|error| error.to_string())
}

/// Executes the fixed Linux adapter after a fresh endpoint confirmation and an
/// exact plan checksum match. No command, package URL, artifact, path, or
/// service name is caller-controlled.
#[tauri::command]
fn execute_linux_ssh_bootstrap(
    request: NativeSshBootstrapExecuteRequest,
    state: State<'_, AppState>,
) -> Result<ssh_bootstrap::NativeBootstrapResult, String> {
    authorize_ssh_bootstrap_request(
        &request.access_grant_id,
        &request.account_id,
        &request.device_id,
        request.locally_confirmed,
        &state,
    )?;
    let result = ssh_bootstrap::execute_linux_bootstrap(
        request.locally_confirmed,
        &request.configuration_sha256,
    )
    .map_err(|error| error.to_string())?;
    let mut control = lock(&state)?;
    control
        .audit
        .append("Linux SSH bootstrap executed", &result.audit_summary);
    persist(&state, &control)?;
    Ok(result)
}

#[tauri::command]
fn rollback_linux_ssh_bootstrap(
    request: NativeSshBootstrapRollbackRequest,
    state: State<'_, AppState>,
) -> Result<String, String> {
    authorize_ssh_bootstrap_request(
        &request.access_grant_id,
        &request.account_id,
        &request.device_id,
        request.locally_confirmed,
        &state,
    )?;
    let summary = ssh_bootstrap::rollback_linux_bootstrap(
        request.locally_confirmed,
        &request.backup_path,
        request.remove_configuration,
        &request.prior_service_state,
    )
    .map_err(|error| error.to_string())?;
    let mut control = lock(&state)?;
    control
        .audit
        .append("Linux SSH bootstrap rolled back", &summary);
    persist(&state, &control)?;
    Ok(summary)
}

#[tauri::command]
fn plan_windows_ssh_bootstrap(
    request: SshBootstrapPlanRequest,
    state: State<'_, AppState>,
) -> Result<ssh_bootstrap::NativeBootstrapPlan, String> {
    authorize_ssh_bootstrap_request(
        &request.access_grant_id,
        &request.account_id,
        &request.device_id,
        request.locally_confirmed,
        &state,
    )?;
    ssh_bootstrap::plan_windows_bootstrap().map_err(|error| error.to_string())
}

#[tauri::command]
fn execute_windows_ssh_bootstrap(
    request: NativeSshBootstrapExecuteRequest,
    state: State<'_, AppState>,
) -> Result<ssh_bootstrap::NativeBootstrapResult, String> {
    authorize_ssh_bootstrap_request(
        &request.access_grant_id,
        &request.account_id,
        &request.device_id,
        request.locally_confirmed,
        &state,
    )?;
    let result = ssh_bootstrap::execute_windows_bootstrap(
        request.locally_confirmed,
        &request.configuration_sha256,
    )
    .map_err(|error| error.to_string())?;
    let mut control = lock(&state)?;
    control
        .audit
        .append("Windows SSH bootstrap executed", &result.audit_summary);
    persist(&state, &control)?;
    Ok(result)
}

#[tauri::command]
fn rollback_windows_ssh_bootstrap(
    request: NativeSshBootstrapRollbackRequest,
    state: State<'_, AppState>,
) -> Result<String, String> {
    authorize_ssh_bootstrap_request(
        &request.access_grant_id,
        &request.account_id,
        &request.device_id,
        request.locally_confirmed,
        &state,
    )?;
    let summary = ssh_bootstrap::rollback_windows_bootstrap(
        request.locally_confirmed,
        &request.backup_path,
        request.remove_configuration,
        &request.prior_service_state,
    )
    .map_err(|error| error.to_string())?;
    let mut control = lock(&state)?;
    control
        .audit
        .append("Windows SSH bootstrap rolled back", &summary);
    persist(&state, &control)?;
    Ok(summary)
}

/// Checks supplied package bytes against authenticated metadata. It validates
/// SHA-256 and detached-signature *metadata* only; it neither downloads nor
/// executes a package, and makes no cryptographic trust-chain claim.
#[tauri::command]
fn verify_ssh_bootstrap_package(
    request: PackageVerificationRequest,
) -> Result<ssh_bootstrap::PackageVerification, String> {
    ssh_bootstrap::verify_package_metadata(
        &request.package_bytes,
        &request.metadata,
        request.detached_signature.as_deref(),
    )
    .map_err(|error| error.to_string())
}

/// Read-only inventory for diagnosing LAN membership from the desktop account.
/// Print only device suffixes, never bearer tokens, installation proofs or email.
pub fn print_lan_status() -> Result<(), String> {
    crate::tls::initialize();
    tauri::async_runtime::block_on(async {
        let client = ControlPlaneClient::with_saved_session();
        if !client.config().authenticated {
            return Err("Sign in to the desktop app first".to_owned());
        }
        let suffix = |id: &str| id.chars().skip(id.chars().count().saturating_sub(4)).collect::<String>();
        let devices = client.fetch_owned_devices().await?;
        let mut networks = Vec::new();
        for net in client.virtual_lans().await? {
            let mut members = Vec::new();
            if net.membership_status == "accepted" {
                for peer in client.virtual_lan_peers(&net.id).await? {
                    members.push(serde_json::json!({
                        "suffix": suffix(&peer.device_id), "ip": peer.virtual_ip,
                        "tunnel_connected": peer.tunnel_connected,
                        "owned": devices.iter().any(|device| device.id == peer.device_id)
                    }));
                }
            }
            networks.push(serde_json::json!({
                "name":net.name, "cidr":net.cidr, "status":net.membership_status,
                "permanent":net.permanent, "members":members
            }));
        }
        let inventory: Vec<_> = devices.iter().map(|d| serde_json::json!({
            "suffix":suffix(&d.id), "platform":d.platform, "online":d.online, "status":d.status
        })).collect();
        println!("{}", serde_json::json!({"devices":inventory,"networks":networks}));
        Ok(())
    })
}

/// Check the fresh-install client without opening a webview or loading a saved account.
pub fn default_login_origin() -> String {
    ControlPlaneClient::default().config().base_url
}

/// Restricted privileged virtual-interface helper entrypoint.
pub fn restricted_usb_helper_invocation(args: &[String]) -> Option<bool> {
    match std::env::current_exe() {
        Ok(path) => remote_usb_helper::restricted_invocation(&path, args),
        Err(_) => Some(false),
    }
}

pub fn run_remote_usb_helper(args: &[String]) -> i32 {
    remote_usb_helper::run_helper(args)
}

pub fn run_virtual_lan_helper(args: &[String]) -> i32 {
    virtual_lan::run_helper(args)
}

fn bootstrap_local_state(
    app_data: std::path::PathBuf,
) -> Result<(AppState, installation_identity::InstallationIdentity), String> {
    let persistence = local_state::LocalStateStore::at_app_data_dir(app_data.clone())
        .map_err(|error| error.to_string())?;
    let identity =
        installation_identity::load_or_create(&persistence).map_err(|error| error.to_string())?;
    load_device_policy(app_data, persistence, identity)
}

fn load_device_policy(
    app_data: std::path::PathBuf,
    persistence: local_state::LocalStateStore,
    identity: installation_identity::InstallationIdentity,
) -> Result<(AppState, installation_identity::InstallationIdentity), String> {
    let local = persistence
        .load_or_initialize(&identity.device_id, &identity.proof)
        .map_err(|error| error.to_string())?;
    if identity.is_new_install {
        persistence
            .save(&local)
            .map_err(|error| error.to_string())?;
    }
    persistence
        .reconcile_ssh_key_lifecycle(&local)
        .map_err(|error| error.to_string())?;
    let node_directory = node_directory::NodeDirectoryStore::at_app_data_dir(app_data)
        .map_err(|error| error.to_string())?;
    Ok((
        AppState {
            control: Mutex::new(local),
            persistence,
            node_directory,
        },
        identity,
    ))
}

/// 统一、幂等的应用退出清理函数：
/// - 始终置位 `APP_SHUTTING_DOWN` 并停止全部 sidecar / 代理桥接（`cli-proxy-api`、`aix-control`、MCP/AI 代理）；
/// - 其余重型资源（会话、虚拟局域网、系统代理、嵌入式 SSH、音频、USB 导入）通过 `SHUTDOWN_STARTED` 仅执行一次。
fn shutdown_all_app_resources(app: &tauri::AppHandle) {
    child_process_guard::mark_app_shutting_down();
    if let Some(ai_share) = app.try_state::<ai_share::AiShareState>() {
        ai_share.shutdown();
    }
    if let Some(aix_control) = app.try_state::<aix_control_sidecar::AixControlSidecarState>() {
        aix_control.stop_all_blocking();
    }
    if let Some(mcp_bridges) = app.try_state::<aix_control_mcp::RemoteAixControlMcpState>() {
        mcp_bridges.stop_all();
    }
    if let Some(ai_proxies) = app.try_state::<ai_share::remote_proxy::RemoteAiProxyState>() {
        ai_proxies.stop_all();
    }

    static SHUTDOWN_STARTED: AtomicBool = AtomicBool::new(false);
    if SHUTDOWN_STARTED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }

    #[cfg(desktop)]
    window_geometry::flush(app);
    system_devices_manager().cleanup();
    stop_all_local_voice();
    usb_import_manager().stop_all();
    if let (Some(sessions), Some(remote_ctun), Some(forwards)) = (
        app.try_state::<SessionState>(),
        app.try_state::<RemoteCtunState>(),
        app.try_state::<RemoteForwardState>(),
    ) {
        let _ = teardown_native_sessions(&sessions, &remote_ctun, &forwards);
    }
    if let Some(lan) = app.try_state::<VirtualLanState>() {
        let _ = tauri::async_runtime::block_on(async {
            if let Ok(mut guard) = tokio::time::timeout(Duration::from_secs(2), lan.0.lock()).await
            {
                let _ = tokio::time::timeout(Duration::from_secs(2), guard.stop()).await;
            }
        });
    }
    if let Some(proxy) = app.try_state::<SystemProxyState>() {
        let _ = proxy.0.disable(None);
    }
    if let Some(endpoint) = app.try_state::<LocalEndpointState>() {
        let _ = stop_local_endpoint_transport(&endpoint);
    }
    if let Some(direct_offer) = app.try_state::<DirectOfferState>() {
        let _ = direct_offer.0.stop();
    }
    if let Some(ssh_runtime) = app.try_state::<EmbeddedSshRuntimeState>() {
        let _ = tauri::async_runtime::block_on(async {
            let _ = tokio::time::timeout(Duration::from_secs(2), ssh_runtime.stop()).await;
        });
    }
}

/// 供前端自动更新 `relaunch()` 前显式触发统一退出清理，确保各平台均无 sidecar 残留。
#[tauri::command]
fn prepare_app_exit(app: tauri::AppHandle) {
    shutdown_all_app_resources(&app);
}

// Register services only after both the local policy and its real installation
// identity are available. A locked Keychain never creates a placeholder device.
fn start_device_services(
    app: &tauri::AppHandle,
    app_data_dir: std::path::PathBuf,
    local_state: AppState,
    control_plane: ControlPlaneState,
) -> Result<(), String> {
    let gateway_device_id = lock(&local_state)?.device.id.0.clone();
    let gateway_server = tauri::async_runtime::block_on(async {
        let mut client = control_plane.0.lock().await;
        client.set_local_device_id(gateway_device_id.clone());
        client.config().base_url
    });
    let ai_share_state = ai_share::AiShareState::at_app_data_dir(&app_data_dir)
        .or_else(|_| ai_share::AiShareState::fallback_default())?;
    app.manage(control_plane);
    app.manage(OrcaBridgeRegistry::default());
    app.manage(local_state);
    {
        let keys_app = app.clone();
        let keys_provider: embedded_sshd::AuthorizedKeysProvider = Arc::new(move || {
            let Some(app_state) = keys_app.try_state::<AppState>() else {
                return Vec::new();
            };
            let Ok(guard) = app_state.control.lock() else {
                return Vec::new();
            };
            let now = Utc::now();
            guard
                .ssh_keys()
                .into_iter()
                .filter(|key| {
                    key.revoked_at.is_none()
                        && key.expires_at.is_none_or(|exp| exp > now)
                })
                .map(|key| key.public_key)
                .collect()
        });
        let embedded_sshd = match embedded_sshd::EmbeddedSshServer::new(
            &app_data_dir,
            keys_provider.clone(),
        ) {
            Ok(server) => Arc::new(server),
            Err(error) => {
                eprintln!("aixnn embedded sshd host key setup failed: {error}");
                Arc::new(embedded_sshd::EmbeddedSshServer::new_ephemeral(keys_provider))
            }
        };
        app.state::<DirectOfferState>()
            .0
            .set_embedded_sshd(embedded_sshd.clone());
        match ai_share::transport::identity(&app_data_dir, &gateway_device_id, &gateway_server) {
            Ok(tls) => ai_share_state.0.lock().unwrap().gateway_tls = Some(tls),
            Err(err) => eprintln!("AI gateway TLS unavailable, allowing local HTTP only: {err}"),
        }
        app.state::<DirectOfferState>()
            .0
            .set_ai_share(ai_share_state.clone());
        // 从持久化 app_data_dir 初始化 aix-control 组件状态（默认关闭且启动时不联网下载），
        // 并同时挂载到 DirectOfferAgent（CTUN AXMC1 透传）与本地网关（/mcp 接口直连）。
        let aix_control_state =
            aix_control_sidecar::AixControlSidecarState::at_app_data_dir(&app_data_dir);
        ai_share_state.set_aix_control(aix_control_state.clone());
        app.state::<DirectOfferState>()
            .0
            .set_aix_control(aix_control_state.clone());
        app.manage(aix_control_state);
        app.manage(aix_control_mcp::RemoteAixControlMcpState::default());
        app.manage(ai_share_state.clone());
        app.manage(ai_share::remote_proxy::RemoteAiProxyState::default());
        let ai_share_for_gw = ai_share_state.clone();
        tauri::async_runtime::spawn(async move {
            let _ = ai_share_for_gw.ensure_gateway_running().await;
        });
        ai_share_state.spawn_auto_core_updater();
        let (lan_stop_tx, lan_stop_rx) = tokio::sync::watch::channel(false);
        // Runs on the native setup thread or a dedicated blocking worker.
        tauri::async_runtime::spawn(embedded_sshd.run_lan_listener(lan_stop_rx));

        let control_plane_arc = app.state::<ControlPlaneState>().0.clone();
        let initial_base_url = tauri::async_runtime::block_on(async {
            control_plane_arc.lock().await.config().base_url
        });
        #[cfg(desktop)]
        if let Err(error) = ssh_proxy::sync_managed_ssh_config(Some(&initial_base_url)) {
            eprintln!("aixnn managed ~/.ssh/config sync failed: {error}");
        }
        let initial_suffix =
            ssh_proxy::control_plane_host_suffix(Some(&initial_base_url));
        let suffix_cache = Arc::new(Mutex::new(initial_suffix));
        #[cfg(desktop)]
        let proxy_ipc = {
            let suffix_reader = suffix_cache.clone();
            let suffix_provider: ssh_proxy::SuffixProvider = Arc::new(move || {
                suffix_reader
                    .lock()
                    .map(|guard| guard.clone())
                    .unwrap_or_else(|_| "aixnn.com".into())
            });
            let connector_cp = control_plane_arc.clone();
            let connector: ssh_proxy::TunnelConnector =
                Arc::new(move |target, on_status| {
                    let cp = connector_cp.clone();
                    Box::pin(open_ssh_proxy_tunnel(target, cp, on_status))
                });
            match tauri::async_runtime::block_on(
                ssh_proxy::SshProxyIpcServer::start(suffix_provider, connector),
            ) {
                Ok(server) => Some(server),
                Err(error) => {
                    eprintln!("aixnn SSH proxy IPC startup failed: {error}");
                    None
                }
            }
        };
        #[cfg(not(desktop))]
        let proxy_ipc = None;
        let ssh_runtime_state = app.state::<EmbeddedSshRuntimeState>();
        tauri::async_runtime::block_on(async {
            let mut guard = ssh_runtime_state.0.lock().await;
            guard.lan_stop = Some(lan_stop_tx);
            guard.proxy_ipc = proxy_ipc;
            guard.control_plane_suffix = suffix_cache;
        });
    }
    let legacy_cancellations = app.state::<ConnectionCancellationState>().0.clone();
    app.listen("aixnn-cancel-approval", move |event| {
        if let Ok(attempt) = serde_json::from_str::<String>(event.payload()) {
            legacy_cancellations.cancel(&attempt);
        }
    });
    connection_window::start(app.clone());
    spawn_signal_maintenance(app.clone());
    spawn_local_endpoint_maintenance(app.clone());
    let file_cleanup_agent = app.state::<DirectOfferState>().0.clone();
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            interval.tick().await;
            let agent = file_cleanup_agent.clone();
            let _ = tokio::task::spawn_blocking(move || {
                agent.cleanup_file_tasks();
                download_sinks().cleanup_expired();
                local_file_workspaces().cleanup_expired();
                cleanup_local_voice();
            })
            .await;
        }
    });
    Ok(())
}

#[tauri::command]
async fn start_local_device(
    window: tauri::WebviewWindow,
    interactive: bool,
) -> Result<&'static str, String> {
    if window.label() != "main" {
        return Err("Open the main window to enable this device".into());
    }
    #[cfg(target_os = "macos")]
    {
        let app = window.app_handle().clone();
        tauri::async_runtime::spawn_blocking(move || mac_startup::start(&app, interactive))
            .await
            .map_err(|_| "Could not start local services".to_string())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = interactive;
        Ok("ready")
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    crate::tls::initialize();
    let quitting = Arc::new(AtomicBool::new(false));
    #[cfg(desktop)]
    let quitting_for_window = quitting.clone();
    #[cfg(not(desktop))]
    let _ = &quitting;
    let mut builder = tauri::Builder::default();
    #[cfg(desktop)]
    {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _, _| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.unminimize();
                let _ = window.set_focus();
            }
        }));
    }
    builder = builder
        .plugin(tauri_plugin_deep_link::init())
        .setup(move |app| {
            let app_data_dir = app.path().app_data_dir()?;
            // 优先注册 Android/iOS 沙箱凭据库与共享文件目录，确保后续会话恢复与设备注册可持久化写入
            credential_vault::set_root_dir(app_data_dir.join("vault"));
            shared_files::set_mobile_shared_dirs(
                app_data_dir.clone(),
                app.path().document_dir().ok(),
            );
            #[cfg(not(target_os = "macos"))]
            {
                let (state, _) = bootstrap_local_state(app_data_dir.clone())?;
                let client = ControlPlaneClient::with_saved_session();
                let control_plane = ControlPlaneState(Arc::new(tokio::sync::Mutex::new(client)));
                start_device_services(app.handle(), app_data_dir, state, control_plane)?;
            }
            #[cfg(desktop)]
            {
                use tauri_plugin_deep_link::DeepLinkExt;
                // 注册全局 AppHandle，供被控端远程指令按需拉起或关闭防录屏隐私遮罩窗口。
                remote_host_control::set_app_handle(app.handle().clone());
                let deep_link_app = app.handle().clone();
                app.deep_link().on_open_url(move |_| {
                    if let Some(window) = deep_link_app.get_webview_window("main") {
                        let _ = window.show();
                        let _ = window.unminimize();
                        let _ = window.set_focus();
                    }
                });
                // Restore user geometry before showing the window, with a compact first-run default.
                window_geometry::restore(app);
                if let Some(window) = app.get_webview_window("main") {
                    window.show()?;
                }
                app.handle()
                    .plugin(tauri_plugin_updater::Builder::new().build())?;
            }
            #[cfg(desktop)]
            {
                let open =
                    tauri::menu::MenuItem::with_id(app, "open", "Open aixnn", true, None::<&str>)?;
                let hide =
                    tauri::menu::MenuItem::with_id(app, "hide", "Hide aixnn", true, None::<&str>)?;
                // 隐私屏采用鼠标穿透设计，在系统托盘保留一键退出入口作为被控端始终可达的兜底通道。
                let exit_privacy = tauri::menu::MenuItem::with_id(
                    app,
                    "exit-privacy",
                    "Exit privacy screen",
                    true,
                    None::<&str>,
                )?;
                let separator = tauri::menu::PredefinedMenuItem::separator(app)?;
                let quit =
                    tauri::menu::MenuItem::with_id(app, "quit", "Quit aixnn", true, None::<&str>)?;
                let menu = tauri::menu::Menu::with_items(
                    app,
                    &[&open, &hide, &exit_privacy, &separator, &quit],
                )?;
                let locale_handle = app.handle().clone();
                app.listen("aixnn-ui-language", move |event| {
                    let zh = match event.payload() {
                        "\"zh\"" => true,
                        "\"en\"" => false,
                        _ => return,
                    };
                    let _ = open.set_text(if zh { "打开 aixnn" } else { "Open aixnn" });
                    let _ = hide.set_text(if zh { "隐藏 aixnn" } else { "Hide aixnn" });
                    let _ = exit_privacy.set_text(if zh {
                        "退出隐私屏"
                    } else {
                        "Exit privacy screen"
                    });
                    let _ = quit.set_text(if zh { "退出 aixnn" } else { "Quit aixnn" });
                    if let Some(tray) = locale_handle.tray_by_id("main-tray") {
                        let _ = tray.set_tooltip(Some(if zh {
                            "aixnn 安全连接"
                        } else {
                            "aixnn Secure connection"
                        }));
                    }
                });
                let quitting = quitting.clone();
                tauri::tray::TrayIconBuilder::with_id("main-tray")
                    .icon(tauri::image::Image::from_bytes(include_bytes!(
                        "../icons/icon.png"
                    ))?)
                    // 保留彩色 3D 黑洞发光吸积盘托盘图标，避免 macOS 按模板单色遮罩将其抹平为纯黑方块
                    .icon_as_template(false)
                    .tooltip("aixnn")
                    .menu(&menu)
                    .show_menu_on_left_click(false)
                    .on_menu_event(move |app, event| match event.id().as_ref() {
                        "open" => {
                            if let Some(window) = app.get_webview_window("main") {
                                let _ = window.show();
                                let _ = window.unminimize();
                                let _ = window.set_focus();
                            }
                        }
                        "hide" => {
                            if let Some(window) = app.get_webview_window("main") {
                                let _ = window.hide();
                            }
                        }
                        "exit-privacy" => {
                            if let Some(direct_offer) = app.try_state::<DirectOfferState>() {
                                let _ = direct_offer.0.host_control().exit_local_privacy_screen();
                            }
                        }
                        "quit" => {
                            quitting.store(true, Ordering::Release);
                            shutdown_all_app_resources(app);
                            app.exit(0);
                        }
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if matches!(
                            event,
                            tauri::tray::TrayIconEvent::Click {
                                button: tauri::tray::MouseButton::Left,
                                button_state: tauri::tray::MouseButtonState::Up,
                                ..
                            } | tauri::tray::TrayIconEvent::DoubleClick {
                                button: tauri::tray::MouseButton::Left,
                                ..
                            }
                        ) {
                            if let Some(window) = tray.app_handle().get_webview_window("main") {
                                let _ = window.show();
                                let _ = window.unminimize();
                                let _ = window.set_focus();
                            }
                        }
                    })
                    .build(app)?;
            }
            Ok(())
        })
        .manage(SessionState::default())
        .manage(UsbState::default())
        .manage(DebugState::default())
        .manage(SshState::default())
        .manage(VirtualLanState::default())
        .manage(DirectOfferState::default())
        .manage(outgoing_window::WindowState::default())
        .manage(connection_window::PanelState::default())
        .manage(LocalEndpointState::default())
        .manage(RemoteCtunState::default())
        .manage(desktop_stream::Viewers::default())
        .manage(RemoteForwardState::default())
        .manage(SystemProxyState::default())
        .manage(EmbeddedSshRuntimeState::default())
        .manage(ConnectionCancellationState::default())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_process::init());
    #[cfg(desktop)]
    {
        builder = builder
            .plugin(tauri_plugin_autostart::init(
                tauri_plugin_autostart::MacosLauncher::LaunchAgent,
                None,
            ))
            .on_window_event(move |window, event| {
                match event {
                    WindowEvent::CloseRequested { api, .. } => {
                        if window.label().starts_with(outgoing_window::PREFIX) {
                            outgoing_window::close(window.app_handle(), window.label());
                            return;
                        }
                        if !quitting_for_window.load(Ordering::Acquire) {
                            api.prevent_close();
                            if window.label() == connection_window::LABEL {
                                connection_window::close(window.app_handle());
                            } else if window.label() == connection_window::FAB_LABEL {
                                connection_window::close_fab(window.app_handle());
                            } else {
                                let _ = window.hide();
                            }
                        }
                    }
                    // 兜底监听 Destroyed：防止部分路径直接销毁独立远程窗口时绕过 CloseRequested 导致 WindowState 与 CTUN 泄漏。
                    WindowEvent::Destroyed => {
                        if window.label().starts_with(outgoing_window::PREFIX) {
                            outgoing_window::close(window.app_handle(), window.label());
                        }
                    }
                    _ => {}
                }
            });
    }
    builder
        .invoke_handler(tauri::generate_handler![
            outgoing_window::open_remote_session_window,
            outgoing_window::attach_remote_control_tab,
            outgoing_window::activate_remote_session_tab,
            outgoing_window::close_remote_session_tab,
            outgoing_window::list_active_remote_device_ids,
            outgoing_window::list_active_remote_sessions,
            outgoing_window::cancel_remote_session_handoff,
            outgoing_window::remote_session_window_context,
            outgoing_window::ack_remote_session_window_ready,
            outgoing_window::show_main_from_remote_window,
            outgoing_window::focus_remote_session_window,
            outgoing_window::request_remote_tool_window,
            outgoing_window::toggle_remote_session_fullscreen,
            outgoing_window::fit_remote_cast_window,
            aix_control_sidecar::get_aix_control_status,
            aix_control_sidecar::set_aix_control_enabled,
            aix_control_sidecar::check_aix_control_update,
            aix_control_sidecar::update_aix_control,
            aix_control_sidecar::run_aix_control_cli,
            aix_control_sidecar::set_aix_control_mode,
            aix_control_remote_status,
            aix_control_remote_mcp_rpc,
            aix_control_start_remote_mcp_bridge,
            aix_control_stop_remote_mcp_bridge,
            aix_control_list_remote_mcp_bridges,
            aix_control_list_active_fleet_targets,
            aix_control_fleet_mcp_broadcast,
            device_remarks::list_device_remarks,
            device_remarks::set_device_remark,
            get_remote_session_metrics,
            start_local_device,
            local_snapshot,
            reset_local_device_id,
            recent_audit,
            local_accounts,
            local_access_grants,
            local_device_owner,
            verify_audit_integrity,
            export_local_audit,
            set_receive_enabled,
            set_device_connection_methods,
            get_ssh_resident_settings,
            set_ssh_resident_enabled,
            get_forward_resident_settings,
            set_forward_resident_enabled,
            get_usb_resident_settings,
            set_usb_resident_enabled,
            set_unattended_access_enabled,
            request_manual_connection,
            ctun_transport_status,
            create_local_account,
            set_device_lifecycle,
            transfer_local_device,
            unbind_local_device,
            issue_access_grant,
            revoke_access_grant,
            desktop_privacy_status,
            native_video::set_ios_app_sharing,
            native_video::linux_video_health,
            set_viewer_fullscreen,
            request_android_screen_capture,
            stop_android_screen_capture,
            open_android_accessibility_settings,
            prepare_local_session_grant,
            prepare_ssh_session_grant,
            run_controlled_ssh_command,
            #[cfg(debug_assertions)]
            run_dev_ctun_loopback_ssh,
            run_allowlisted_sftp,
            cancel_ssh_operation,
            ssh_operation_status,
            evaluate_local_access,
            preview_managed_ssh_block,
            apply_managed_ssh_block,
            migrate_legacy_managed_ssh_block,
            export_quick_network_config,
            export_quick_network_config_toml,
            preview_quick_network_config_import,
            preview_quick_network_config_toml_import,
            apply_quick_network_config,
            apply_quick_network_config_toml,
            list_control_plane_nodes,
            add_control_plane_node,
            remove_control_plane_node,
            probe_control_plane_node,
            create_managed_ssh_key,
            list_managed_ssh_keys,
            rotate_managed_ssh_key,
            revoke_managed_ssh_key,
            delete_managed_ssh_key,
            preview_restricted_authorized_key,
            create_local_mcp_profile,
            revoke_local_mcp_profile,
            effective_local_mcp_tools,
            inspect_adb_devices,
            inspect_serial_cdc_devices,
            cancel_usb_diagnostic,
            usb_diagnostic_status,
            list_debug_adb_targets,
            execute_declared_debug_action,
            cancel_debug_operation,
            debug_operation_status,
            configure_control_plane,
            control_plane_config,
            control_plane_health,
            control_plane_register,
            control_plane_verify,
            control_plane_login,
            control_plane_account_profile,
            control_plane_set_initial_password,
            control_plane_request_email_signin,
            control_plane_confirm_email_signin,
            control_plane_verify_mfa,
            control_plane_request_password_reset,
            control_plane_confirm_password_reset,
            control_plane_mfa_status,
            control_plane_start_totp_enrollment,
            control_plane_verify_totp_enrollment,
            control_plane_disable_totp,
            control_plane_rotate_recovery_codes,
            control_plane_logout,
            control_plane_register_device,
            control_plane_ensure_local_device,
            control_plane_device_presence,
            control_plane_claim_device,
            primary_device_status,
            present_main_prompt,
            request_primary_recovery_code,
            set_primary_device,
            decide_primary_device_request,
            start_direct_offer_agent,
            stop_direct_offer_agent,
            direct_offer_agent_status,
            decide_pending_direct_offer,
            accept_device_connection,
            present_device_connection_invitation,
            synchronize_device_control_window,
            device_control_window_state,
            configure_device_control_dock,
            session_fab_state,
            move_floating_surface,
            configure_session_fab,
            connection_activity_snapshot,
            clear_connection_activity,
            dismiss_sensitive_alert,
            open_local_media_settings,
            local_display_inventory,
            list_local_display_modes,
            set_local_display_resolution,
            get_local_host_control_state,
            set_local_host_speaker_mute,
            run_local_system_action,
            exit_local_privacy_screen,
            set_device_connection_permissions,
            end_device_connection,
            configure_desktop_consent,
            revoke_desktop_consent,
            configure_clipboard_consent,
            revoke_clipboard_consent,
            start_local_direct_endpoint,
            stop_local_direct_endpoint,
            local_direct_endpoint_status,
            discover_lan_devices,
            retry_local_direct_endpoint_cleanup,
            configure_port_forward_destination,
            set_port_forward_destination_enabled,
            remove_port_forward_destination,
            local_port_forward_destinations,
            configure_direct_network_policy,
            local_direct_network_policy,
            control_plane_list_grants,
            control_plane_create_grant,
            control_plane_revoke_grant,
            control_plane_create_temporary_access,
            control_plane_list_temporary_access,
            control_plane_revoke_temporary_access,
            control_plane_verify_temporary_access,
            control_plane_create_ssh_token,
            control_plane_list_ssh_tokens,
            control_plane_list_all_ssh_tokens,
            control_plane_update_ssh_token_label,
            control_plane_revoke_ssh_token,
            control_plane_grants_shared_with_me,
            control_plane_grants_shared_by_me,
            control_plane_delete_device,
            control_plane_owned_devices,
            virtual_lan_start,
            virtual_lan_stop,
            virtual_lan_status,
            personal_relay,
            orca_relay_link,
            orca_relay_links,
            orca_relay_revoke,
            virtual_lan_list,
            virtual_lan_create,
            virtual_lan_invite,
            virtual_lan_accept,
            virtual_lan_join,
            virtual_lan_peers,
            virtual_lan_leave,
            virtual_lan_revoke_member,
            virtual_lan_delete,
            control_plane_contacts,
            control_plane_contact_invitations,
            control_plane_invite_contact,
            control_plane_accept_contact_invitation,
            control_plane_block_contact,
            control_plane_unblock_contact,
            control_plane_update_contact,
            control_plane_audit,
            control_plane_issue_session_grant,
            control_plane_consume_session_grant,
            control_plane_issue_turn_credentials,
            control_plane_direct_endpoint_readiness,
            control_plane_connect_direct_ctun,
            control_plane_connect_temporary_ctun,
            connect_device,
            cancel_connection_attempt,
            device_security_code_saved,
            device_is_owned,
            recently_connected_devices,
            forget_device_security_code,
            get_remote_device_info,
            get_local_device_info,
            set_local_device_alias,
            control_plane_connect_turn_ctun,
            control_plane_reconnect_ctun,
            run_remote_ctun_terminal,
            remote_ctun_interactive_terminal,
            remote_ctun_audio,
            remote_audio::stream::stream_system_audio,
            remote_audio::stream::set_system_audio_gain,
            remote_ctun_voice,
            remote_ctun_collaboration,
            list_native_audio_outputs,
            open_native_audio_output,
            push_native_audio_output,
            close_native_audio_output,
            system_devices_inventory,
            system_devices_action,
            remote_usb_policy,
            set_remote_usb_policy,
            remote_usb_import_readiness,
            list_remote_usb_devices,
            start_remote_usb_import,
            stop_remote_usb_import,
            remote_usb_import_active,
            resolve_usb_lock_alert,
            dismiss_usb_lock_alert,
            incoming_voice_sessions,
            accept_incoming_voice,
            poll_incoming_voice,
            stop_incoming_voice,
            remote_ctun_camera,
            remote_ctun_mirror,
            get_incoming_mirror,
            stop_incoming_mirror,
            open_windows_wireless_display,
            request_local_camera_permission,
            request_local_microphone_permission,
            run_remote_device_files,
            open_local_file_workspace,
            run_local_device_files,
            close_local_file_workspace,
            open_local_workspace_file,
            run_remote_ctun_desktop_frame,
            desktop_stream::stream_desktop,
            desktop_stream::desktop_feedback,
            list_remote_ctun_displays,
            remote_ctun_host_control_state,
            list_remote_ctun_display_modes,
            set_remote_ctun_display_resolution,
            set_remote_ctun_host_speaker_mute,
            set_remote_ctun_host_input_blocked,
            set_remote_ctun_privacy_screen,
            set_remote_ctun_monitor_off,
            set_remote_ctun_virtual_displays,
            set_remote_ctun_auto_lock_on_disconnect,
            enhance_remote_ctun_privacy,
            remote_ctun_host_peripherals,
            run_remote_ctun_system_action,
            send_remote_ctun_desktop_input,
            read_remote_ctun_clipboard,
            write_remote_ctun_clipboard,
            sync_remote_ctun_clipboard,
            run_remote_ctun_sftp,
            download_device_file,
            start_remote_ctun_port_forward,
            remote_ctun_forward_status,
            list_remote_forward_destinations,
            cancel_remote_ctun_port_forward,
            start_remote_network_proxy,
            cancel_remote_network_proxy,
            remote_network_proxy_active,
            set_remote_system_proxy,
            system_proxy_status,
            restore_system_proxy,
            close_remote_ctun_session,
            detect_ssh_bootstrap_platform,
            plan_ssh_bootstrap,
            plan_macos_ssh_bootstrap,
            execute_macos_ssh_bootstrap,
            rollback_macos_ssh_bootstrap,
            plan_linux_ssh_bootstrap,
            execute_linux_ssh_bootstrap,
            rollback_linux_ssh_bootstrap,
            plan_windows_ssh_bootstrap,
            execute_windows_ssh_bootstrap,
            rollback_windows_ssh_bootstrap,
            verify_ssh_bootstrap_package,
            ai_share_get_state,
            ai_share_scan_tools,
            ai_share_set_global_enabled,
            ai_share_set_tool_enabled,
            ai_share_import_local_account,
            ai_share_test_account,
            ai_share_remove_account,
            ai_share_upsert_device_policy,
            ai_share_reset_device_usage,
            ai_share_disconnect_device,
            ai_share_create_scoped_token,
            ai_share_revoke_scoped_token,
            ai_share_cpa_status,
            ai_share_cpa_check_update,
            ai_share_cpa_install_or_update,
            ai_share_cpa_restart,
            ai_share_rotate_magic_token,
            ai_share_create_global_token,
            ai_share_revoke_global_token,
            ai_share_fetch_remote_catalog,
            ai_share_start_remote_proxy,
            ai_share_stop_remote_proxy,
            mobile_updater::check_mobile_update,
            mobile_updater::download_and_install_mobile_update,
            mobile_updater::open_mobile_update_installer,
            prepare_app_exit,
        ])
        .build(tauri::generate_context!())
        .expect("error while building aixnn desktop application")
        .run(|app, event| {
            if matches!(
                event,
                tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit
            ) {
                shutdown_all_app_resources(app);
            }
        });
}

pub fn run_mcp_stdio(profile_id: &str) -> Result<(), String> {
    mcp::serve(profile_id)
}

/// 启动零硬编码 `aix-control mcp --stdio` 透传入口（供 `aixnn mcp control` 调用）。
pub fn run_aix_control_mcp_stdio() -> Result<(), String> {
    mcp::serve_aix_control_stdio()
}

pub fn run_ssh_proxy(args: &[String]) -> Result<(), String> {
    ssh_proxy::run_ssh_proxy(args)
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    mod desktop_recovery;

    fn endpoint_material() -> control_plane_client::DirectEndpointMaterial {
        control_plane_client::DirectEndpointMaterial {
            credential_scope: None,
            credential_kind: None,
            direct_session_id: "session-a".into(),
            device_id: "device-a".into(),
            addresses: vec!["127.0.0.1:4000".parse().unwrap()],
            relay: None,
            active_relay_registration: None,
            turn_candidate: None,
            certificate_der: vec![1, 2, 3],
            access_grant_id: "grant-a".into(),
            nonce: "nonce-a".into(),
            capability: "ssh.terminal".into(),
            expires_at: Utc::now() + chrono::Duration::minutes(2),
        }
    }

    #[test]
    fn voice_webview_cannot_submit_pcm_or_remote_microphone_settings() {
        let command: RemoteVoiceCommand = serde_json::from_value(serde_json::json!({"ctun_id":"ctun", "request_id":"request", "operation":"exchange", "voice_id":"voice", "local_microphone":true})).unwrap();
        assert!(command.local_microphone);
        for field in ["samples", "microphone", "sequence"] {
            let mut value = serde_json::json!({"ctun_id":"ctun", "request_id":"request", "operation":"exchange", "voice_id":"voice"});
            value[field] = serde_json::json!([]);
            assert!(serde_json::from_value::<RemoteVoiceCommand>(value).is_err());
        }
    }
    #[test]
    fn remote_audio_webview_envelopes_match_the_wire_contract() {
        for operation in ["start", "read", "stop"] {
            let command: RemoteAudioCommand = serde_json::from_value(serde_json::json!({
                "ctun_id": "ctun-a", "request_id": "request-a", "operation": operation, "audio_id": "audio-a"
            })).unwrap();
            assert_eq!(command.ctun_id, "ctun-a");
            command.operation.validate().unwrap();
            assert_eq!(command.operation.operation.audio_id(), "audio-a");
        }
    }

    #[test]
    fn camera_and_mirror_webview_commands_accept_only_local_operations() {
        for operation in ["start", "read", "stop"] {
            let command: RemoteCameraCommand = serde_json::from_value(serde_json::json!({
                "ctun_id":"ctun-a", "request_id":"request-a", "operation":operation, "camera_id":"camera-a"
            })).unwrap();
            assert_eq!(command.ctun_id, "ctun-a");
            command.operation.validate().unwrap();
        }
        for operation in ["start", "poll", "disconnect_sender", "stop"] {
            let command: RemoteMirrorCommand = serde_json::from_value(serde_json::json!({
                "ctun_id":"ctun-a", "request_id":"request-a", "operation":operation, "mirror_id":"mirror-a"
            })).unwrap();
            assert_eq!(command.ctun_id, "ctun-a");
        }
        // 显式校验 Poll 操作在带 last_sequence 字段时能准确反序列化，防止前端蛇形字段变更导致轮询失败。
        for seq in [0_u64, 42_u64] {
            let poll_cmd: RemoteMirrorCommand = serde_json::from_value(serde_json::json!({
                "ctun_id":"ctun-a", "request_id":"request-poll", "operation":"poll", "mirror_id":"mirror-a", "last_sequence":seq
            }))
            .unwrap();
            assert!(matches!(
                poll_cmd.operation,
                remote_mirror::MirrorOperation::Poll { last_sequence, .. } if last_sequence == seq
            ));
        }
        let select_cmd: RemoteMirrorCommand = serde_json::from_value(serde_json::json!({
            "ctun_id":"ctun-a", "request_id":"request-a", "operation":"select_device", "mirror_id":"mirror-a", "device_id":"adb:192.168.0.55:5555"
        })).unwrap();
        assert_eq!(select_cmd.ctun_id, "ctun-a");
        // 已废弃的旧控制端推帧/抓屏操作必须被反序列化严格拒绝。
        for rejected in [
            serde_json::json!({
                "ctun_id":"ctun-a", "request_id":"request-a", "operation":"frame", "mirror_id":"mirror-a",
                "width":1,"height":1,"jpeg_base64":"AAAAAA==","sequence":1
            }),
            serde_json::json!({
                "ctun_id":"ctun-a", "request_id":"request-a", "operation":"capture", "mirror_id":"mirror-a"
            }),
        ] {
            assert!(serde_json::from_value::<RemoteMirrorCommand>(rejected).is_err());
        }
    }

    #[test]
    fn interactive_terminal_webview_envelopes_match_the_wire_contract() {
        for operation in [
            serde_json::json!({"operation":"open","terminal_id":"term_1","cols":80,"rows":24}),
            serde_json::json!({"operation":"read","terminal_id":"term_1","cursor":0}),
            serde_json::json!({"operation":"write","terminal_id":"term_1","sequence":1,"data":[65,13]}),
            serde_json::json!({"operation":"resize","terminal_id":"term_1","cols":120,"rows":40}),
            serde_json::json!({"operation":"close","terminal_id":"term_1"}),
        ] {
            let mut request = operation.as_object().unwrap().clone();
            request.insert("ctun_id".into(), serde_json::json!("ctun-1"));
            request.insert("request_id".into(), serde_json::json!("request_1"));
            let decoded: InteractiveTerminalCommand =
                serde_json::from_value(request.into()).unwrap();
            assert_eq!(decoded.ctun_id, "ctun-1");
            decoded.operation.validate().unwrap();
        }
    }

    #[test]
    fn endpoint_refresh_cannot_switch_session_identity() {
        let previous = endpoint_material();
        let mut refreshed = previous.clone();
        refreshed.addresses = vec!["192.168.1.20:4000".parse().unwrap()];
        assert!(refreshed_material_preserves_session(
            &previous,
            &refreshed,
            "ssh.terminal",
            previous.expires_at,
        ));

        refreshed.nonce = "nonce-b".into();
        assert!(!refreshed_material_preserves_session(
            &previous,
            &refreshed,
            "ssh.terminal",
            previous.expires_at,
        ));

        let sentinel = DateTime::parse_from_rfc3339("9999-12-31T23:59:59Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut durable = previous.clone();
        durable.capability = "device.connect".into();
        durable.expires_at = sentinel;
        let mut durable_refreshed = durable.clone();
        durable_refreshed.addresses = vec!["10.0.0.8:4000".parse().unwrap()];
        assert!(refreshed_material_preserves_session(
            &durable,
            &durable_refreshed,
            "device.connect",
            sentinel,
        ));
    }

    #[test]
    fn preemptive_ctun_replacement_skips_active_proxy_forward_or_healthy_relay() {
        assert!(!should_skip_preemptive_ctun_replacement(false, false, false));
        assert!(should_skip_preemptive_ctun_replacement(true, false, false));
        assert!(should_skip_preemptive_ctun_replacement(false, true, false));
        assert!(should_skip_preemptive_ctun_replacement(false, false, true));
    }

    #[test]
    fn local_stop_retains_only_public_device_id_for_withdrawal_retry() {
        let endpoint_state = LocalEndpointState::default();
        {
            let mut lifecycle = endpoint_state.lifecycle.lock().unwrap();
            lifecycle.pending_cleanup_device_id = Some("old-device".into());
        }
        assert_eq!(
            stop_local_endpoint_transport(&endpoint_state).unwrap(),
            None
        );
        let lifecycle = endpoint_state.lifecycle.lock().unwrap();
        assert!(lifecycle.endpoint.is_none());
        assert_eq!(
            lifecycle.pending_cleanup_device_id.as_deref(),
            Some("old-device")
        );
    }
}

#[cfg(test)]
mod usb_boundary_tests {
    use super::*;

    #[test]
    fn usb_inventory_denies_without_an_exact_usb_view_grant() {
        let mut control = LocalControlPlane::new("test-device", "test-proof");
        let owner = control.create_account("owner", Role::Member);
        let subject = control.create_account("subject", Role::Member);
        control
            .claim_device(&owner.id, true, Some("test-proof"))
            .unwrap();
        let request = UsbDiagnosticRequest {
            access_grant_id: "not-a-usb-grant".into(),
            account_id: subject.id.0,
            device_id: "test-device".into(),
            locally_confirmed: false,
            timeout_ms: None,
        };
        assert!(authorize_usb_diagnostic(&mut control, &request).is_err());
        let audit = control.audit.recent(1).pop().unwrap();
        assert_eq!(audit.kind, "USB diagnostic denied");
        assert_eq!(audit.detail, "capability=usb_view");
    }

    #[test]
    fn debug_execution_requires_confirmation_even_for_an_unconfirmed_grant() {
        let mut control = LocalControlPlane::new("test-device", "test-proof");
        let owner = control.create_account("owner", Role::Member);
        let subject = control.create_account("subject", Role::Member);
        control
            .claim_device(&owner.id, true, Some("test-proof"))
            .unwrap();
        let grant = control
            .issue_grant(
                &owner.id,
                &subject.id,
                vec![Capability::UsbDebugExecute],
                false,
            )
            .unwrap();
        assert!(authorize_debug_execute(
            &mut control,
            &grant.id,
            &subject.id.0,
            "test-device",
            false,
        )
        .is_err());
        let audit = control.audit.recent(1).pop().unwrap();
        assert_eq!(audit.kind, "Debug execution denied");
        assert!(audit.detail.contains("local_confirmation=required"));
    }

    #[test]
    fn debug_execution_rejects_an_incorrect_capability_grant() {
        let mut control = LocalControlPlane::new("test-device", "test-proof");
        let owner = control.create_account("owner", Role::Member);
        let subject = control.create_account("subject", Role::Member);
        control
            .claim_device(&owner.id, true, Some("test-proof"))
            .unwrap();
        let grant = control
            .issue_grant(&owner.id, &subject.id, vec![Capability::UsbView], true)
            .unwrap();
        assert!(authorize_debug_execute(
            &mut control,
            &grant.id,
            &subject.id.0,
            "test-device",
            true,
        )
        .is_err());
    }

    #[test]
    fn remote_session_issuance_allows_only_complete_paths() {
        assert!(is_complete_remote_session_capability("ssh.terminal"));
        assert!(is_complete_remote_session_capability("sftp.read"));
        assert!(is_complete_remote_session_capability("sftp.write"));
        assert!(is_complete_remote_session_capability("port.forward"));
        assert!(is_complete_remote_session_capability("screen.share"));
        assert!(is_complete_remote_session_capability("desktop.control"));
        assert!(!is_complete_remote_session_capability("remote.desktop"));
        assert!(!is_complete_remote_session_capability("usb.debug"));
    }

    #[test]
    fn contact_management_denies_native_bypass_without_local_confirmation() {
        let mut control = LocalControlPlane::new("test-device", "test-proof");
        assert!(authorize_contact_management(&mut control, false, "block").is_err());
        let audit = control.audit.recent(1).pop().unwrap();
        assert_eq!(audit.kind, "Contact management denied");
        assert!(audit.detail.contains("action=block"));
        assert!(audit.detail.contains("local_confirmation=required"));
    }

    #[test]
    fn contact_management_audits_local_confirmation() {
        let mut control = LocalControlPlane::new("test-device", "test-proof");
        authorize_contact_management(&mut control, true, "invite").unwrap();
        let audit = control.audit.recent(1).pop().unwrap();
        assert_eq!(audit.kind, "Contact management locally confirmed");
        assert_eq!(audit.detail, "action=invite; content=omitted");
    }

    #[test]
    fn local_direct_endpoint_status_command_dto_omits_connection_details() {
        let status = browser_local_endpoint_status(Some(direct_offer_agent::LocalEndpointStatus {
            running: true,
            state: "listening",
            candidate_count: 2,
            candidate: Some("192.168.1.25:4433".into()),
            certificate_fingerprint: Some("sensitive-certificate-fingerprint".into()),
            expires_at: Some(Utc::now()),
            reachability: "local-LAN only; native STUN not configured",
        }));

        let serialized = serde_json::to_value(status).unwrap();
        let object = serialized.as_object().unwrap();
        assert!(!object.contains_key("candidate"));
        assert!(!object.contains_key("certificate_fingerprint"));
        assert!(!serialized.to_string().contains("192.168.1.25:4433"));
        assert!(!serialized
            .to_string()
            .contains("sensitive-certificate-fingerprint"));
    }

    #[test]
    fn managed_ssh_commands_require_confirmation_and_migrate_only_explicit_legacy_blocks() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "aixnn-managed-ssh-command-test-{}-{unique}",
            std::process::id()
        ));
        let path = directory.join("config");
        std::fs::create_dir_all(&directory).unwrap();
        let profile = local_config::SshManagedProfile {
            profile_id: "command-test".into(),
            alias: "aix-command-test".into(),
            host_name: "127.0.0.1".into(),
            user: "aixnn".into(),
            port: Some(22),
            identity_file: None,
        };
        std::fs::write(&path, "Host keep\n").unwrap();
        let request = ApplyManagedSshBlockRequest {
            config_path: path.display().to_string(),
            profile: profile.clone(),
            locally_confirmed: false,
        };
        assert_eq!(
            apply_managed_ssh_block(request).unwrap_err(),
            "local confirmation is required before writing SSH configuration"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "Host keep\n");
        let request = ApplyManagedSshBlockRequest {
            config_path: path.display().to_string(),
            profile: profile.clone(),
            locally_confirmed: true,
        };
        assert_eq!(apply_managed_ssh_block(request).unwrap().action, "create");

        std::fs::remove_file(format!("{}.aixnn.bak", path.display())).unwrap();
        std::fs::write(
            &path,
            "# >>> AixLink managed: command-test >>>\nHost aix-command-test\n# <<< AixLink managed: command-test <<<\n",
        )
        .unwrap();
        let request = ApplyManagedSshBlockRequest {
            config_path: path.display().to_string(),
            profile: profile.clone(),
            locally_confirmed: true,
        };
        assert_eq!(
            apply_managed_ssh_block(request).unwrap_err(),
            "legacy SSH configuration migration requires local confirmation"
        );
        let request = ApplyManagedSshBlockRequest {
            config_path: path.display().to_string(),
            profile,
            locally_confirmed: true,
        };
        assert_eq!(
            migrate_legacy_managed_ssh_block(request).unwrap().action,
            "legacy_migration_requires_confirmation"
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn managed_ssh_revocation_persists_without_a_lifecycle_journal() {
        let directory = std::env::temp_dir().join(format!(
            "aixnn-ssh-revoke-test-{}",
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let persistence = local_state::LocalStateStore::at_app_data_dir(directory.clone()).unwrap();
        let mut control = LocalControlPlane::new("test-device", "test-proof");
        let key = ssh_key_manager::SshKeyMetadata {
            id: "test-ssh-key".into(),
            label: "Test key".into(),
            keychain_account: ssh_key_manager::KeychainAccountLocator::legacy("test-ssh-key"),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest aixnn:Test key".into(),
            fingerprint: "SHA256:test".into(),
            scope: vec![Capability::SshTerminal],
            created_at: Utc::now(),
            expires_at: None,
            rotated_at: None,
            revoked_at: None,
        };
        control.insert_ssh_key(key.clone()).unwrap();
        let mutation = ssh_key_manager::revoke_pending(
            &mut control,
            ssh_key_manager::KeyActionRequest {
                key_id: key.id.clone(),
                locally_confirmed: true,
            },
        )
        .unwrap();
        persist_managed_ssh_key_mutation(&control, &persistence, &mutation).unwrap();
        assert!(control.ssh_key(&key.id).unwrap().revoked_at.is_some());
        assert!(!directory.join("ssh-key-lifecycle.json").exists());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn remote_ctun_sftp_checks_exact_capability_and_bounds() {
        let valid_read = RemoteCtunSftpRequest {
            ctun_id: "ctun-1".into(),
            action: ssh_session::SftpOperation::Read,
            remote_path: "/srv/aixnn/project/file.txt".into(),
            write_bytes: None,
            task_id: None,
            resume: false,
            locally_confirmed: true,
        };
        assert_eq!(remote_ctun_sftp_capability(valid_read.action), "sftp.read");
        assert!(validate_remote_ctun_sftp_request(&valid_read).is_ok());
        assert!(validate_remote_ctun_sftp_request(&RemoteCtunSftpRequest {
            locally_confirmed: false,
            ..valid_read.clone()
        })
        .is_err());

        let valid_write = RemoteCtunSftpRequest {
            action: ssh_session::SftpOperation::Write,
            remote_path: "/tmp/aixnn/payload".into(),
            write_bytes: Some(vec![0; MAX_REMOTE_CTUN_SFTP_WRITE_BYTES]),
            ..valid_read
        };
        assert_eq!(
            remote_ctun_sftp_capability(valid_write.action),
            "sftp.write"
        );
        assert!(validate_remote_ctun_sftp_request(&valid_write).is_ok());
        for write_bytes in [None, Some(Vec::new())] {
            assert!(validate_remote_ctun_sftp_request(&RemoteCtunSftpRequest {
                write_bytes,
                ..valid_write.clone()
            })
            .is_err());
        }

        let too_large = RemoteCtunSftpRequest {
            write_bytes: Some(vec![0; MAX_REMOTE_CTUN_SFTP_WRITE_BYTES + 1]),
            ..valid_write
        };
        assert!(validate_remote_ctun_sftp_request(&too_large).is_err());

        let path_escape = RemoteCtunSftpRequest {
            action: ssh_session::SftpOperation::Read,
            remote_path: "/srv/aixnn/../secrets".into(),
            write_bytes: None,
            ..too_large
        };
        assert!(validate_remote_ctun_sftp_request(&path_escape).is_err());

        let too_long = RemoteCtunSftpRequest {
            action: ssh_session::SftpOperation::Read,
            remote_path: format!("/srv/aixnn/{}", "x".repeat(MAX_REMOTE_CTUN_SFTP_PATH_BYTES)),
            write_bytes: None,
            task_id: None,
            resume: false,
            locally_confirmed: true,
            ctun_id: "ctun-1".into(),
        };
        assert!(validate_remote_ctun_sftp_request(&too_long).is_err());
    }

    #[test]
    fn remote_ctun_sftp_rejects_write_bytes_for_read_operations() {
        let request = RemoteCtunSftpRequest {
            ctun_id: "ctun-1".into(),
            action: ssh_session::SftpOperation::List,
            remote_path: "/srv/aixnn".into(),
            write_bytes: Some(vec![1, 2, 3]),
            task_id: None,
            resume: false,
            locally_confirmed: true,
        };
        assert!(validate_remote_ctun_sftp_request(&request).is_err());
    }

    #[test]
    fn windows_background_commands_suppress_console_window() {
        // Verify Win32 CREATE_NO_WINDOW bitmask and ensure every Windows-reachable
        // background subprocess module routes through configure_background_command.
        assert_eq!(WINDOWS_CREATE_NO_WINDOW, 0x0800_0000);
        let mut command = std::process::Command::new("adb");
        let configured = configure_background_command(&mut command);
        assert_eq!(configured.get_program(), "adb");
        for (name, source) in [
            ("debug.rs", include_str!("debug.rs")),
            ("usb.rs", include_str!("usb.rs")),
            (
                "virtual_lan_windows.rs",
                include_str!("virtual_lan_windows.rs"),
            ),
            ("ssh_session.rs", include_str!("ssh_session.rs")),
            ("ssh_bootstrap.rs", include_str!("ssh_bootstrap.rs")),
            ("wireless_cast.rs", include_str!("wireless_cast.rs")),
            (
                "remote_camera/ffmpeg.rs",
                include_str!("remote_camera/ffmpeg.rs"),
            ),
            (
                "remote_camera/dshow.rs",
                include_str!("remote_camera/dshow.rs"),
            ),
        ] {
            assert!(
                source.contains("configure_background_command"),
                "{name} must apply configure_background_command to avoid flashing a Windows console"
            );
        }
    }

    #[test]
    fn resolve_local_os_username_handles_missing_env_and_validates_ssh_target() {
        assert_eq!(
            resolve_local_os_username(Some(" alice "), Some("bob"), None).as_deref(),
            Some("alice")
        );
        assert_eq!(
            resolve_local_os_username(Some(""), Some("  "), Some("u0_a96")).as_deref(),
            Some("u0_a96")
        );
        assert_eq!(resolve_local_os_username(None, Some("   "), None), None);
        for candidate in ["u0_a96", "android", "mobile"] {
            assert!(ssh_session::validate_target(&ssh_session::SshTarget {
                host: "127.0.0.1".into(),
                user: candidate.into(),
                port: 22,
            })
            .is_ok());
        }
    }

    #[test]
    fn ctun_connect_futures_keep_stack_footprint_bounded() {
        // 验证通过 Box::pin 拆分后的 CTUN 建链 Future 在栈上保持可控体积，防止 Windows
        // 0xc00000fd 栈溢出回归。
        let material = control_plane_client::DirectEndpointMaterial {
            credential_scope: None,
            credential_kind: Some("security_code".into()),
            direct_session_id: "sess-1".into(),
            device_id: "000954162703".into(),
            addresses: vec![],
            relay: None,
            active_relay_registration: None,
            turn_candidate: None,
            certificate_der: vec![],
            access_grant_id: "grant-1".into(),
            nonce: "nonce-1".into(),
            capability: "device.connect".into(),
            expires_at: chrono::Utc::now(),
        };
        let control_plane = Arc::new(tokio::sync::Mutex::new(ControlPlaneClient::default()));
        let transport_future =
            connect_temporary_ctun_transport(&material, "secret", &control_plane);
        let transport_size = std::mem::size_of_val(&transport_future);
        drop(transport_future);
        assert!(
            transport_size < 16 * 1024,
            "connect_temporary_ctun_transport future too large for Windows stack: {transport_size} bytes"
        );
        let ssh_future = open_ssh_proxy_tunnel(
            ssh_proxy::MagicDnsTarget::DeviceId("000954162703".into()),
            control_plane,
            Arc::new(|_| {}),
        );
        let ssh_size = std::mem::size_of_val(&ssh_future);
        drop(ssh_future);
        assert!(
            ssh_size < 16 * 1024,
            "open_ssh_proxy_tunnel future too large for Windows stack: {ssh_size} bytes"
        );
    }

    #[tokio::test]
    async fn connection_cancellation_registry_supports_early_and_live_cancel() {
        let registry = Arc::new(ConnectionCancellationRegistry::default());
        // 1. Cancel arriving BEFORE register must be remembered and immediately observed.
        registry.cancel("early-attempt");
        let early_guard = registry.register("early-attempt".into());
        assert!(*early_guard.rx.borrow());
        drop(early_guard);

        // 2. Live cancel notifies an active receiver.
        let mut live_guard = registry.register("live-attempt".into());
        assert!(!*live_guard.rx.borrow());
        registry.cancel("live-attempt");
        live_guard.rx.changed().await.unwrap();
        assert!(*live_guard.rx.borrow());
    }

    #[tokio::test]
    async fn recv_bound_kind_with_timeout_drains_stale_media_before_control() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key =
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let server =
            ctun::CtunEndpoint::bind_pinned_identity(cert.clone(), key, "127.0.0.1:0".parse().unwrap())
                .unwrap();
        let addr = server.local_addr().unwrap();
        let binding = ctun::GrantBinding {
            session_grant_id: "direct:resync-test".into(),
            access_grant_id: "grant-resync".into(),
            nonce: "0123456789abcdef".into(),
        };
        let scope = &[ctun::CtunStreamKind::Control, ctun::CtunStreamKind::Media];
        let server_grants = Arc::new(ctun::GrantRegistry::default());
        server_grants.allow_scoped(binding.clone(), scope);
        let client_grants = Arc::new(ctun::GrantRegistry::default());
        client_grants.allow_scoped(binding.clone(), scope);

        let accept = tokio::spawn(async move { server.accept(server_grants).await.unwrap() });
        let client_ep = ctun::pinned_client_for(cert, addr).unwrap();
        let client_conn = ctun::connect_pinned(&client_ep, addr, client_grants)
            .await
            .unwrap();
        let server_conn = accept.await.unwrap();

        // Simulate a late Media frame from a timed-out frame request followed by the fresh Control reply.
        server_conn
            .send(ctun::CtunFrame {
                kind: ctun::CtunStreamKind::Media,
                binding: binding.clone(),
                payload: b"stale-media".to_vec(),
            })
            .await
            .unwrap();
        server_conn
            .send(ctun::CtunFrame {
                kind: ctun::CtunStreamKind::Control,
                binding: binding.clone(),
                payload: b"fresh-control".to_vec(),
            })
            .await
            .unwrap();

        let received = recv_bound_kind_with_timeout(
            &client_conn,
            &binding,
            ctun::CtunStreamKind::Control,
            Duration::from_secs(3),
            "timed out",
            "mismatched",
        )
        .await
        .unwrap();
        assert_eq!(received.kind, ctun::CtunStreamKind::Control);
        assert_eq!(received.payload, b"fresh-control");
    }

    #[test]
    fn evaluate_published_endpoint_refresh_triggers_immediately_on_signal_reconnect() {
        let now = Utc::now();
        let fresh_expiry = Some(now + chrono::Duration::minutes(4));
        assert_eq!(
            evaluate_published_endpoint_refresh(true, false, 1, 2, fresh_expiry, now),
            (false, true, true)
        );
    }

    #[test]
    fn evaluate_published_endpoint_refresh_skips_when_generation_and_lease_fresh() {
        let now = Utc::now();
        let fresh_expiry = Some(now + chrono::Duration::minutes(4));
        assert_eq!(
            evaluate_published_endpoint_refresh(true, false, 3, 3, fresh_expiry, now),
            (true, false, false)
        );
    }

    #[test]
    fn evaluate_published_endpoint_refresh_triggers_near_expiry_or_unhealthy_relay() {
        let now = Utc::now();
        let fresh_expiry = Some(now + chrono::Duration::minutes(4));
        let expiring_soon = Some(now + chrono::Duration::seconds(89));
        // 中继需要轮换时需刷新。
        assert_eq!(
            evaluate_published_endpoint_refresh(true, true, 3, 3, fresh_expiry, now),
            (false, false, true)
        );
        // 租约不足 90 秒或缺失时需刷新。
        assert_eq!(
            evaluate_published_endpoint_refresh(true, false, 3, 3, expiring_soon, now),
            (true, false, true)
        );
        assert_eq!(
            evaluate_published_endpoint_refresh(true, false, 3, 3, None, now),
            (true, false, true)
        );
        // 监听器未运行时需刷新。
        assert_eq!(
            evaluate_published_endpoint_refresh(false, false, 3, 3, fresh_expiry, now),
            (false, false, true)
        );
    }
}
