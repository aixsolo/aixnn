//! Headless CLI server runtime (`aixnn-cli serve`).
//!
//! Responsibilities:
//! - Registers and claims the host as an AIXNN device if not already paired.
//! - Runs the CTUN/QUIC endpoint + optional managed OpaqueRelay bridge.
//! - Maintains the outbound authenticated `/v1/rendezvous/ws` signaling connection,
//!   processing `direct_offer` (SSH + Files), `direct_revoke`, and `webssh_offer`.
//! - Optionally listens on LAN port `12222` for public-key SSH connections.
//! - Exposes the local loopback `ssh-proxy` descriptor (`proxy.json`).

use crate::{
    cli::{
        aix_control,
        api::CliApiClient,
        files::{self, CliDeviceFiles},
        ssh_proxy::{self, control_plane_host_suffix},
        ssh_tunnel,
        sshd::EmbeddedSshServer,
        state::{default_hostname, random_hex, CliStateStore, DaemonHealth, DeviceIdentity},
        webssh::{
            run_ssh_gateway_session, run_webssh_session, MdnsSshCancelRegistry, SshGatewayOffer,
            WebSshOffer,
        },
    },
    ctun::{
        CtunConnection, CtunEndpoint, CtunFrame, CtunStreamKind, GrantAuthorizer, GrantBinding,
    },
    signal::offer_decision,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures_util::{SinkExt, StreamExt};
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};
use tokio::sync::{watch, Semaphore};
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

const ENDPOINT_LEASE_SECS: i64 = 180;
const PRESENCE_REFRESH_INTERVAL: Duration = Duration::from_secs(45);
// Control plane sends `signal_keepalive` every 10s; probe/expire aggressively so NAT/IPv6
// rotations or half-open proxy sockets trigger automatic reconnect instead of silent 409 offline.
const SIGNAL_PING_INTERVAL: Duration = Duration::from_secs(20);
const SIGNAL_IDLE_TIMEOUT: Duration = Duration::from_secs(35);
// Bound the entire multi-request relay renewal, including any socket rebind.
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(60);
const SIGNAL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const SIGNAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HIBERNATION_JUMP_GRACE: Duration = Duration::from_secs(15);
const MAX_WEBSSH_SESSIONS: usize = 8;
const MAX_CTUN_CONNECTIONS: usize = 32;
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub display_name: Option<String>,
    pub root_dir: PathBuf,
    pub allow_ssh: bool,
    pub allow_files: bool,
    pub allow_webssh: bool,
    pub allow_security_code: bool,
    pub lan_ssh: bool,
    pub lan_ssh_port: u16,
    pub authorized_keys_path: Option<PathBuf>,
    // When started by a background/system service before OAuth completes, poll
    // the private session file quietly instead of exiting with an error loop.
    pub wait_for_login: bool,
}

#[derive(Clone)]
struct ActiveSession {
    binding: GrantBinding,
    expires_at: DateTime<Utc>,
    allow_ssh: bool,
    allow_files: bool,
    /// 允许同账号所有者经 CTUN `Control`（`AXMC1\n`）透传调用本机已启用的 `aix-control` MCP。
    allow_aix_control: bool,
    allowed_username: Option<String>,
    owner_connection: bool,
}

#[derive(Default)]
struct SessionTable {
    sessions: HashMap<GrantBinding, ActiveSession>,
}

impl SessionTable {
    fn insert(&mut self, session: ActiveSession) {
        self.prune_expired();
        self.sessions.insert(session.binding.clone(), session);
    }

    fn revoke(&mut self, direct_session_id: Uuid) -> Option<GrantBinding> {
        let target_key = format!("direct:{direct_session_id}");
        let found = self
            .sessions
            .keys()
            .find(|b| b.session_grant_id == target_key)
            .cloned();
        if let Some(ref binding) = found {
            self.sessions.remove(binding);
        }
        found
    }

    fn prune_expired(&mut self) {
        let now = Utc::now();
        self.sessions.retain(|_, s| s.expires_at > now);
    }

    fn get(&self, binding: &GrantBinding) -> Option<ActiveSession> {
        self.sessions
            .get(binding)
            .filter(|s| s.expires_at > Utc::now())
            .cloned()
    }
}

struct ServerGrantAuthorizer {
    table: Arc<Mutex<SessionTable>>,
}

impl GrantAuthorizer for ServerGrantAuthorizer {
    fn authorize(
        &self,
        binding: &GrantBinding,
        kind: CtunStreamKind,
    ) -> Result<(), crate::ctun::CtunError> {
        binding.validate_shape()?;
        let guard = self
            .table
            .lock()
            .map_err(|_| crate::ctun::CtunError::GrantDenied)?;
        let Some(session) = guard.get(binding) else {
            return Err(crate::ctun::CtunError::GrantDenied);
        };
        let allowed = match kind {
            CtunStreamKind::Control => true,
            CtunStreamKind::Terminal => session.allow_ssh,
            CtunStreamKind::Sftp => session.allow_files && session.owner_connection,
            _ => false,
        };
        if allowed {
            Ok(())
        } else {
            Err(crate::ctun::CtunError::GrantDenied)
        }
    }
}

#[derive(Debug, Deserialize)]
struct WireDirectOffer {
    direct_session_id: Uuid,
    access_grant_id: Uuid,
    capability: String,
    nonce: String,
    expires_at: DateTime<Utc>,
    requires_local_confirmation: bool,
    #[serde(default)]
    requester_account_id: Option<String>,
    #[serde(default)]
    owner_account_id: Option<String>,
    #[serde(default)]
    same_account: Option<bool>,
    #[serde(default)]
    credential_kind: Option<String>,
    #[serde(default)]
    requested_tool: Option<String>,
    #[serde(default)]
    allowed_username: Option<String>,
}

/// 计算守护进程启动阶段（鉴权 / 设备注册 / 认领）失败时的指数退避秒数：3s -> 6s -> 12s -> 24s -> 48s -> 60s。
pub fn bootstrap_backoff_delay(attempt: u32) -> Duration {
    let shift = attempt.min(5);
    Duration::from_secs((3u64 << shift).min(60))
}

async fn bootstrap_session_and_device(
    store: &CliStateStore,
    saved_session: &crate::cli::state::SavedSession,
    config: &ServerConfig,
) -> Result<
    (
        CliApiClient,
        crate::cli::api::AccountProfile,
        DeviceIdentity,
    ),
    String,
> {
    let api = CliApiClient::new(
        &saved_session.base_url,
        Some(saved_session.access_token.clone()),
    )?;
    let profile = api.account_profile().await?;
    let mut device = store.load_or_create_device(
        &saved_session.base_url,
        Some(&profile.account_id),
        config.display_name.as_deref(),
    )?;
    ensure_registered_and_claimed(&api, store, &mut device, &profile.account_id).await?;
    Ok((api, profile, device))
}

pub async fn run_server(store: CliStateStore, config: ServerConfig) -> Result<(), String> {
    let (saved_session, mut api, profile, device) = if config.wait_for_login {
        let mut ctrl_c = std::pin::pin!(wait_shutdown_signal());
        let mut printed_wait_login = false;
        let mut attempt = 0u32;
        loop {
            let err = match store.load_session() {
                Ok(Some(session)) if session.is_valid() => {
                    if printed_wait_login {
                        println!("Detected authorized session; starting device runtime...");
                        printed_wait_login = false;
                    }
                    match bootstrap_session_and_device(&store, &session, &config).await {
                        Ok((api, profile, device)) => break (session, api, profile, device),
                        Err(err) => err,
                    }
                }
                Ok(_) => {
                    if !printed_wait_login {
                        println!("Waiting for OAuth authorization (run `aixnn-cli login`)...");
                        printed_wait_login = true;
                    }
                    attempt = 0;
                    tokio::select! {
                        biased;
                        _ = &mut ctrl_c => return Ok(()),
                        _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                    }
                    continue;
                }
                Err(err) => err,
            };
            // Reload the workspace on every retry, including after temporary read errors.
            let delay = bootstrap_backoff_delay(attempt);
            attempt = attempt.saturating_add(1);
            eprintln!(
                "Daemon bootstrap failed (attempt {attempt}, retrying in {}s): {err}",
                delay.as_secs()
            );
            write_health(
                Some(&store),
                !config.allow_ssh,
                false,
                false,
                false,
                None,
                attempt,
                Some(err),
            );
            tokio::select! {
                biased;
                _ = &mut ctrl_c => return Ok(()),
                _ = tokio::time::sleep(delay) => {}
            }
        }
    } else {
        let saved_session = store
            .load_session()?
            .filter(|s| s.is_valid())
            .ok_or_else(|| {
                "Not logged in or session expired. Run `aixnn-cli login` first.".to_owned()
            })?;
        let (api, profile, device) =
            bootstrap_session_and_device(&store, &saved_session, &config).await?;
        (saved_session, api, profile, device)
    };

    let device_form_factor = api
        .owned_devices()
        .await
        .ok()
        .and_then(|list| {
            list.into_iter()
                .find(|d| d.id == device.device_id)
                .map(|d| d.form_factor)
        })
        .unwrap_or_else(|| "desktop".to_owned());

    let files_mgr = Arc::new(CliDeviceFiles::new(config.root_dir.clone())?);
    let sshd = Arc::new(EmbeddedSshServer::new(
        store.dir(),
        Arc::new(Vec::new),
        config.authorized_keys_path.clone(),
    )?);

    let sessions = Arc::new(Mutex::new(SessionTable::default()));
    let authorizer: Arc<dyn GrantAuthorizer> = Arc::new(ServerGrantAuthorizer {
        table: sessions.clone(),
    });

    let (cert_der, key_der, cert_b64, cert_fp) = generate_ephemeral_cert()?;
    let direct_endpoint = Arc::new(
        CtunEndpoint::bind_pinned_identity(
            cert_der.clone(),
            key_der.clone_key(),
            SocketAddr::from(([0, 0, 0, 0], 0)),
        )
        .map_err(|e| format!("Failed to bind CTUN QUIC endpoint: {e}"))?,
    );
    let quic_port = direct_endpoint
        .local_addr()
        .map_err(|e| format!("Failed to read CTUN local port: {e}"))?
        .port();

    let (stop_tx, stop_rx) = watch::channel(false);

    if config.lan_ssh {
        let lan_sshd = sshd.clone();
        let lan_stop = stop_rx.clone();
        let lan_port = config.lan_ssh_port;
        tokio::spawn(async move {
            lan_sshd.run_lan_listener(lan_port, lan_stop).await;
        });
    }

    // Start local loopback proxy listener so `ssh <device>.aixnn.com` works out of the box.
    {
        let proxy_store = store.clone();
        let suffix = control_plane_host_suffix(Some(&saved_session.base_url));
        let proxy_stop = stop_rx.clone();
        let proxy_connector: ssh_proxy::TunnelConnector = Arc::new(move |target| {
            let store = proxy_store.clone();
            Box::pin(
                async move { ssh_proxy::open_ssh_tunnel_for_target(&store, target, None).await },
            )
        });
        let proxy_store_srv = store.clone();
        tokio::spawn(async move {
            if let Err(err) = ssh_proxy::start_local_proxy_server(
                proxy_store_srv,
                suffix,
                proxy_connector,
                proxy_stop,
            )
            .await
            {
                eprintln!("Local ssh-proxy listener stopped: {err}");
            }
        });
    }

    // Accept CTUN connections on direct UDP and dynamic managed opaque relay sockets.
    spawn_ctun_accept_loop(
        direct_endpoint.clone(),
        authorizer.clone(),
        sessions.clone(),
        sshd.clone(),
        files_mgr.clone(),
        device.display_name.clone(),
        store.dir().to_path_buf(),
        config.clone(),
        stop_rx.clone(),
    );

    let relay_ctx = RelayBindContext {
        cert_der: &cert_der,
        key_der: &key_der,
        device: &device,
        authorizer: &authorizer,
        sessions: &sessions,
        sshd: &sshd,
        files_mgr: &files_mgr,
        state_dir: store.dir().to_path_buf(),
        config: &config,
        root_stop_rx: &stop_rx,
    };
    let mut relay_configured = false;
    let mut relay_slot = None;

    println!("aixnn-cli server running:");
    println!("  Account:     {}", profile.email);
    println!("  Device ID:   {}", device.device_id);
    println!("  Name:        {}", device.display_name);
    println!("  Control URL: {}", saved_session.base_url);
    println!(
        "  Services:    ssh={}, webssh={}, files={}, lan_ssh={}",
        config.allow_ssh, config.allow_webssh, config.allow_files, config.lan_ssh
    );
    println!("  Files Root:  {}", files_mgr.root_dir().display());
    if config.allow_ssh {
        println!(
            "  MagicDNS:    run `aixnn-cli ssh-link` when online for a private OpenSSH command"
        );
    }

    // Main WSS signaling + endpoint publication loop with automatic reconnect.
    let ws_url = api.rendezvous_ws_url()?;
    let webssh_permits = Arc::new(Semaphore::new(MAX_WEBSSH_SESSIONS));
    let mdns_cancels = Arc::new(MdnsSshCancelRegistry::default());

    let mut ctrl_c = std::pin::pin!(wait_shutdown_signal());
    let mut last_publish_ok_epoch: Option<i64> = None;
    let mut consecutive_failures: u32 = 0;

    write_health(
        Some(&store),
        !config.allow_ssh,
        false,
        relay_configured,
        relay_slot.is_some(),
        last_publish_ok_epoch,
        consecutive_failures,
        None,
    );

    loop {
        if *stop_rx.borrow() {
            break;
        }
        if consecutive_failures > 0 {
            eprintln!(
                "{} serve pid {} starting signaling retry {consecutive_failures}",
                Utc::now(),
                std::process::id()
            );
        }
        let local_candidates = collect_udp_candidates(quic_port);
        let session_fut = async {
            // A new client re-reads proxy settings and drops stale pooled sockets.
            // WebSocket CONNECT (including relay) resolves its proxy on every dial.
            if consecutive_failures > 0 {
                api = CliApiClient::new(
                    &saved_session.base_url,
                    Some(saved_session.access_token.clone()),
                )?;
            }
            run_signaling_cycle(
                &api,
                &ws_url,
                &device,
                &device_form_factor,
                &local_candidates,
                &cert_b64,
                &cert_fp,
                Some(&store),
                Some(&relay_ctx),
                &mut relay_configured,
                &mut relay_slot,
                &sessions,
                &files_mgr,
                &config,
                &webssh_permits,
                &mdns_cancels,
                &mut last_publish_ok_epoch,
                &mut consecutive_failures,
                &stop_rx,
            )
            .await
        };
        let err = tokio::select! {
            biased;
            _ = &mut ctrl_c => {
                eprintln!("\nShutting down aixnn-cli server...");
                let _ = stop_tx.send(true);
                break;
            }
            res = session_fut => match res {
                Ok(()) => break,
                Err(err) => err,
            }
        };
        consecutive_failures = consecutive_failures.saturating_add(1);
        let backoff = reconnect_delay(consecutive_failures);
        write_health(
            Some(&store),
            !config.allow_ssh,
            false,
            relay_configured,
            false,
            last_publish_ok_epoch,
            consecutive_failures,
            Some(err.clone()),
        );
        eprintln!(
            "{} serve pid {} Signaling disconnected ({err}); consecutive failures={consecutive_failures}, retry in {}s",
            Utc::now(), std::process::id(), backoff.as_secs()
        );
        if let Some(slot) = relay_slot.take() {
            slot.retire();
        }
        tokio::select! {
            _ = &mut ctrl_c => {
                let _ = stop_tx.send(true);
                break;
            }
            _ = tokio::time::sleep(backoff) => {}
        }
    }

    let _ = api
        .unpublish_direct_endpoint(&device.device_id, &device.install_proof)
        .await;
    let _ = api
        .update_presence(&device.device_id, &device.install_proof, false)
        .await;
    let _ = store.delete_proxy();
    let _ = store.delete_health();
    direct_endpoint.close();
    if let Some(slot) = relay_slot.take() {
        slot.close();
    }
    Ok(())
}

fn reconnect_delay(failures: u32) -> Duration {
    Duration::from_secs((1u64 << failures.saturating_sub(1).min(5)).min(30))
}

struct ManagedRelaySlot {
    relay_addr: SocketAddr,
    route: String,
    endpoint: Arc<CtunEndpoint>,
    stop_tx: watch::Sender<bool>,
}

impl ManagedRelaySlot {
    // A dead carrier's Quinn endpoint can contend on synchronous locks.
    // Never gate the next dial or its retry timer on that teardown.
    fn retire(self) {
        tokio::task::spawn_blocking(move || self.close());
    }

    fn close(self) {
        let _ = self.stop_tx.send(true);
        self.endpoint.close();
    }
}

struct RelayBindContext<'a> {
    cert_der: &'a CertificateDer<'static>,
    key_der: &'a PrivatePkcs8KeyDer<'static>,
    device: &'a DeviceIdentity,
    authorizer: &'a Arc<dyn GrantAuthorizer>,
    sessions: &'a Arc<Mutex<SessionTable>>,
    sshd: &'a Arc<EmbeddedSshServer>,
    files_mgr: &'a Arc<CliDeviceFiles>,
    state_dir: PathBuf,
    config: &'a ServerConfig,
    root_stop_rx: &'a watch::Receiver<bool>,
}

/// Allocates a fresh relay route and binds a dedicated CTUN relay endpoint so recovery
/// after sandbox hibernation or IPv6 egress changes never stays pinned to a dead UDP socket.
async fn bind_relay_slot(
    api: &CliApiClient,
    ctx: &RelayBindContext<'_>,
) -> Result<Option<ManagedRelaySlot>, String> {
    let route = random_hex(16)?;
    let lease_expiry = Utc::now() + ChronoDuration::seconds(ENDPOINT_LEASE_SECS);
    let assignment = api
        .assign_device_relay(
            &ctx.device.device_id,
            &ctx.device.install_proof,
            &route,
            lease_expiry,
        )
        .await?;
    let Some(assigned) = assignment else {
        return Ok(None);
    };
    let (Some(relay_cand), Some(_reg)) = (
        assigned.relay_candidate.as_deref(),
        assigned.relay_registration.as_deref(),
    ) else {
        return Err("Incomplete managed relay assignment".into());
    };
    let relay_addr = relay_cand
        .parse::<SocketAddr>()
        .map_err(|_| "Invalid managed relay address")?;
    let ep = CtunEndpoint::bind_pinned_identity_via_relay_with_websocket(
        ctx.cert_der.clone(),
        ctx.key_der.clone_key(),
        relay_addr,
        &route,
        assigned.relay_websocket_url.as_deref(),
    )
    .map_err(|e| format!("Failed to bind managed relay: {e}"))?;
    let ep = Arc::new(ep);
    let (slot_stop_tx, slot_stop_rx) = watch::channel(*ctx.root_stop_rx.borrow());
    let mut root_watch = ctx.root_stop_rx.clone();
    let fwd_tx = slot_stop_tx.clone();
    tokio::spawn(async move {
        // Retire the forwarder with this slot, even when the server lives for days.
        tokio::select! {
            _ = fwd_tx.closed() => {}
            _ = root_watch.changed() => { let _ = fwd_tx.send(true); }
        }
    });
    spawn_ctun_accept_loop(
        ep.clone(),
        ctx.authorizer.clone(),
        ctx.sessions.clone(),
        ctx.sshd.clone(),
        ctx.files_mgr.clone(),
        ctx.device.display_name.clone(),
        ctx.state_dir.clone(),
        ctx.config.clone(),
        slot_stop_rx,
    );
    Ok(Some(ManagedRelaySlot {
        relay_addr,
        route,
        endpoint: ep,
        stop_tx: slot_stop_tx,
    }))
}

#[allow(clippy::too_many_arguments)]
fn write_health(
    store: Option<&CliStateStore>,
    ssh_disabled: bool,
    signaling_connected: bool,
    relay_configured: bool,
    relay_ok: bool,
    last_publish_ok_epoch: Option<i64>,
    consecutive_failures: u32,
    last_error: Option<String>,
) {
    let Some(store) = store else {
        return;
    };
    let _ = store.save_health(&DaemonHealth {
        pid: std::process::id(),
        updated_at_epoch: Utc::now().timestamp(),
        ssh_disabled,
        signaling_connected,
        relay_configured,
        relay_ok,
        last_publish_ok_epoch,
        consecutive_failures,
        last_error,
    });
}

/// Detects VM/sandbox hibernation by comparing both monotonic elapsed time (which pauses
/// on some kernels during freeze) and wall-clock advance against expected ping cadence.
fn detect_hibernation_jump(
    mono_gap: Duration,
    wall_gap: Option<Duration>,
    ping_interval: Duration,
    grace: Duration,
) -> bool {
    let threshold = ping_interval + grace;
    if mono_gap > threshold {
        return true;
    }
    match wall_gap {
        None => true, // Wall clock jumped backward.
        Some(gap) => gap > threshold,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_signaling_cycle(
    api: &CliApiClient,
    ws_url: &str,
    device: &DeviceIdentity,
    form_factor: &str,
    local_candidates: &[String],
    cert_b64: &str,
    cert_fp: &str,
    store: Option<&CliStateStore>,
    relay_ctx: Option<&RelayBindContext<'_>>,
    relay_configured: &mut bool,
    relay_slot: &mut Option<ManagedRelaySlot>,
    sessions: &Arc<Mutex<SessionTable>>,
    files_mgr: &Arc<CliDeviceFiles>,
    config: &ServerConfig,
    webssh_permits: &Arc<Semaphore>,
    mdns_cancels: &Arc<MdnsSshCancelRegistry>,
    last_publish_ok_epoch: &mut Option<i64>,
    consecutive_failures: &mut u32,
    stop_rx: &watch::Receiver<bool>,
) -> Result<(), String> {
    let (ws_stream, _) = tokio::time::timeout(
        SIGNAL_CONNECT_TIMEOUT,
        // 经由 ws_proxy 连接信令通道，确保代理沙箱中的 daemon 也能穿透 CONNECT 隧道并携带 User-Agent。
        crate::ws_proxy::connect_websocket(ws_url),
    )
    .await
    .map_err(|_| {
        format!(
            "WSS connect timed out after {}s",
            SIGNAL_CONNECT_TIMEOUT.as_secs()
        )
    })?
    .map_err(|e| format!("WSS connect failed: {e}"))?;
    let (mut sink, mut stream) = ws_stream.split();

    let auth_frame = if form_factor == "linux_headless" {
        // Keep headless enrollment metadata while reporting empty owner scopes after retiring AgentMesh.
        json!({
            "type": "authenticate_device",
            "device_id": device.device_id,
            "install_proof": device.install_proof,
            "platform": std::env::consts::OS,
            "form_factor": "linux_headless",
            "receiver_policy_version": 1,
            "receiver_readiness": "ready",
            "allowed_owner_scopes": [],
        })
    } else if form_factor == "headless_cli" {
        json!({
            "type": "authenticate_device",
            "device_id": device.device_id,
            "install_proof": device.install_proof,
            "form_factor": "headless_cli",
        })
    } else {
        // Legacy DB rows (`desktop`) send `client_mode` instead of `form_factor` so
        // older backends keep authenticating while upgraded backends backfill `headless_cli`.
        json!({
            "type": "authenticate_device",
            "device_id": device.device_id,
            "install_proof": device.install_proof,
            "client_mode": "headless_cli",
        })
    };
    tokio::time::timeout(
        SIGNAL_WRITE_TIMEOUT,
        sink.send(Message::Text(auth_frame.to_string())),
    )
    .await
    .map_err(|_| "WSS auth send timed out".to_owned())?
    .map_err(|e| format!("WSS auth send failed: {e}"))?;

    // Wait for server `authenticated` greeting before advertising endpoint candidates.
    let greeting = tokio::time::timeout(Duration::from_secs(10), stream.next())
        .await
        .map_err(|_| "Timed out waiting for rendezvous greeting".to_owned())?
        .ok_or("Rendezvous closed before authentication")?
        .map_err(|e| format!("Rendezvous error: {e}"))?;
    let Message::Text(greeting_text) = greeting else {
        return Err("Unexpected non-text rendezvous greeting".into());
    };
    let parsed_greeting: Value =
        serde_json::from_str(&greeting_text).map_err(|_| "Malformed rendezvous greeting")?;
    if parsed_greeting.get("type").and_then(Value::as_str) != Some("authenticated") {
        return Err("Device authentication rejected by control plane".into());
    }

    // Don't allocate routes for failed CONNECT or authentication attempts.
    if let Some(ctx) = relay_ctx {
        *relay_slot = bind_relay_slot(api, ctx).await?;
        *relay_configured = relay_slot.is_some();
    }
    let (pub_relay_cfg, pub_relay_ok) = tokio::time::timeout(
        PUBLISH_TIMEOUT,
        publish_endpoint_and_presence(
            api,
            device,
            local_candidates,
            cert_b64,
            cert_fp,
            relay_ctx,
            relay_configured,
            relay_slot,
        ),
    )
    .await
    .map_err(|_| "Endpoint publication timed out")??;
    *last_publish_ok_epoch = Some(Utc::now().timestamp());
    *consecutive_failures = 0;
    write_health(
        store,
        !config.allow_ssh,
        true,
        pub_relay_cfg,
        pub_relay_ok,
        *last_publish_ok_epoch,
        0,
        None,
    );
    eprintln!(
        "{} Rendezvous signaling connected; endpoint published for device {} (relay={})",
        Utc::now(),
        device.device_id,
        if !pub_relay_cfg {
            "direct-only"
        } else if pub_relay_ok {
            "ok"
        } else {
            "failed"
        }
    );

    run_signaling_loop(
        &mut sink,
        &mut stream,
        api,
        ws_url,
        device,
        local_candidates,
        cert_b64,
        cert_fp,
        store,
        relay_ctx,
        relay_configured,
        relay_slot,
        sessions,
        files_mgr,
        config,
        webssh_permits,
        mdns_cancels,
        last_publish_ok_epoch,
        *consecutive_failures,
        stop_rx,
        SIGNAL_PING_INTERVAL,
        SIGNAL_IDLE_TIMEOUT,
        SIGNAL_WRITE_TIMEOUT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_signaling_loop<Si, St, E>(
    sink: &mut Si,
    stream: &mut St,
    api: &CliApiClient,
    ws_url: &str,
    device: &DeviceIdentity,
    local_candidates: &[String],
    cert_b64: &str,
    cert_fp: &str,
    store: Option<&CliStateStore>,
    relay_ctx: Option<&RelayBindContext<'_>>,
    relay_configured: &mut bool,
    relay_slot: &mut Option<ManagedRelaySlot>,
    sessions: &Arc<Mutex<SessionTable>>,
    files_mgr: &Arc<CliDeviceFiles>,
    config: &ServerConfig,
    webssh_permits: &Arc<Semaphore>,
    mdns_cancels: &Arc<MdnsSshCancelRegistry>,
    last_publish_ok_epoch: &mut Option<i64>,
    consecutive_failures: u32,
    stop_rx: &watch::Receiver<bool>,
    ping_interval: Duration,
    idle_timeout: Duration,
    write_timeout: Duration,
) -> Result<(), String>
where
    Si: futures_util::Sink<Message, Error = E> + Unpin,
    St: futures_util::Stream<Item = Result<Message, E>> + Unpin,
    E: std::fmt::Display,
{
    // A failed HTTP renewal does not imply the authenticated WebSocket or
    // the managed relay is dead. Keep them available during short outages.
    let mut renewal_api = api.clone();
    let mut renewal_failures = 0u32;
    let mut refresh_ticker = tokio::time::interval(PRESENCE_REFRESH_INTERVAL);
    // Use Delay instead of Burst so waking from VM/sandbox hibernation does not fire a burst
    // of back-to-back relay-assignment and endpoint POSTs.
    refresh_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    refresh_ticker.tick().await;
    let mut ping_ticker = tokio::time::interval(ping_interval);
    ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping_ticker.tick().await;
    let mut last_signal_rx = tokio::time::Instant::now();
    let mut last_mono_tick = tokio::time::Instant::now();
    let mut last_wall_tick = SystemTime::now();
    let mut stop_local = stop_rx.clone();

    loop {
        tokio::select! {
            biased;
            changed = stop_local.changed() => {
                if changed.is_err() || *stop_local.borrow() {
                    break;
                }
            }
            _ = ping_ticker.tick() => {
                let mono_gap = last_mono_tick.elapsed();
                let wall_now = SystemTime::now();
                let wall_gap = wall_now.duration_since(last_wall_tick).ok();
                if detect_hibernation_jump(mono_gap, wall_gap, ping_interval, HIBERNATION_JUMP_GRACE) {
                    return Err(format!(
                        "Host hibernation or clock jump detected (mono={}s, wall={:?}); rebuilding sockets",
                        mono_gap.as_secs(),
                        wall_gap.map(|d| d.as_secs())
                    ));
                }
                last_mono_tick = tokio::time::Instant::now();
                last_wall_tick = wall_now;

                let elapsed = last_signal_rx.elapsed();
                if elapsed >= idle_timeout {
                    return Err(format!(
                        "Rendezvous keepalive timed out after {}s (stale/half-open socket)",
                        elapsed.as_secs()
                    ));
                }
                match tokio::time::timeout(write_timeout, sink.send(Message::Ping(Vec::new()))).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(format!("Rendezvous ping failed: {e}")),
                    Err(_) => return Err("Rendezvous ping write timed out".into()),
                }
                // A ping is not evidence that a failed publication has recovered.
                if renewal_failures != 0 {
                    continue;
                }
                write_health(
                    store,
                    !config.allow_ssh,
                    true,
                    *relay_configured,
                    !*relay_configured || relay_slot.is_some(),
                    *last_publish_ok_epoch,
                    consecutive_failures,
                    None,
                );
            }
            _ = refresh_ticker.tick() => {
                if renewal_failures > 0 {
                    eprintln!(
                        "{} serve pid {} starting endpoint renewal retry {renewal_failures}",
                        Utc::now(), std::process::id()
                    );
                    renewal_api = api.fresh_transport()?;
                }
                let result = tokio::time::timeout(
                    PUBLISH_TIMEOUT,
                    publish_endpoint_and_presence(
                        &renewal_api,
                        device,
                        local_candidates,
                        cert_b64,
                        cert_fp,
                        relay_ctx,
                        relay_configured,
                        relay_slot,
                    ),
                ).await.map_err(|_| "Endpoint renewal timed out")?;
                let (pub_relay_cfg, pub_relay_ok) = match result {
                    Ok(published) => published,
                    // Never publish direct-only after losing a required relay.
                    // Fall back to the unbounded signaling retry loop if renewal
                    // still fails or the relay must be rebound.
                    Err(err) if renewal_failures >= 2 || (*relay_configured && relay_slot.is_none()) => {
                        return Err(err);
                    }
                    Err(err) => {
                        renewal_failures += 1;
                        let delay = reconnect_delay(renewal_failures);
                        write_health(
                            store, !config.allow_ssh, true, *relay_configured, relay_slot.is_some(),
                            *last_publish_ok_epoch, renewal_failures, Some(err.clone()),
                        );
                        eprintln!(
                            "{} serve pid {} endpoint renewal failed ({err}); retry {renewal_failures} in {}s (keeping signaling)",
                            Utc::now(), std::process::id(), delay.as_secs()
                        );
                        refresh_ticker.reset_after(delay);
                        continue;
                    }
                };
                if renewal_failures > 0 {
                    eprintln!(
                        "{} serve pid {} endpoint renewed after {renewal_failures} retries",
                        Utc::now(), std::process::id()
                    );
                    renewal_failures = 0;
                }
                *last_publish_ok_epoch = Some(Utc::now().timestamp());
                write_health(
                    store,
                    !config.allow_ssh,
                    true,
                    pub_relay_cfg,
                    pub_relay_ok,
                    *last_publish_ok_epoch,
                    0,
                    None,
                );
            }
            incoming = stream.next() => match incoming {
                Some(Ok(Message::Text(text))) => {
                    last_signal_rx = tokio::time::Instant::now();
                    if let Some(reply) = handle_signal_text(
                        &text,
                        device,
                        ws_url,
                        sessions,
                        files_mgr,
                        relay_ctx.map(|ctx| ctx.sshd),
                        config,
                        webssh_permits,
                        mdns_cancels,
                        stop_rx,
                    ) {
                        match tokio::time::timeout(
                            write_timeout,
                            sink.send(Message::Text(reply.to_string())),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => return Err(format!("Failed sending offer decision: {e}")),
                            Err(_) => return Err("Timed out sending offer decision".into()),
                        }
                    }
                }
                Some(Ok(Message::Binary(_))) | Some(Ok(Message::Pong(_))) => {
                    last_signal_rx = tokio::time::Instant::now();
                }
                Some(Ok(Message::Ping(payload))) => {
                    last_signal_rx = tokio::time::Instant::now();
                    tokio::time::timeout(write_timeout, sink.send(Message::Pong(payload)))
                        .await
                        .map_err(|_| "Timed out sending rendezvous pong")?
                        .map_err(|e| format!("Rendezvous pong failed: {e}"))?;
                }
                Some(Err(err)) => return Err(format!("Rendezvous stream error: {err}")),
                Some(Ok(Message::Close(Some(frame)))) => {
                    return Err(format!("Rendezvous stream closed (code {})", frame.code));
                }
                Some(Ok(Message::Close(None))) | None => {
                    return Err("Rendezvous stream closed".into());
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Publishes endpoints + presence and self-heals the relay slot by rebinding a brand-new
/// route/socket whenever registration fails (e.g. after VM hibernation or IPv6 rotation).
#[allow(clippy::too_many_arguments)]
async fn publish_endpoint_and_presence(
    api: &CliApiClient,
    device: &DeviceIdentity,
    local_candidates: &[String],
    cert_b64: &str,
    cert_fp: &str,
    relay_ctx: Option<&RelayBindContext<'_>>,
    relay_configured: &mut bool,
    relay_slot: &mut Option<ManagedRelaySlot>,
) -> Result<(bool, bool), String> {
    for attempt in 0..2 {
        let expires_at = Utc::now() + ChronoDuration::seconds(ENDPOINT_LEASE_SECS);
        let relay_assigned = if let Some(slot) = relay_slot.as_ref() {
            api.assign_device_relay(
                &device.device_id,
                &device.install_proof,
                &slot.route,
                expires_at,
            )
            .await?
            .filter(|assigned| {
                // Only publish a relay assignment if it matches the bound OpaqueRelaySocket address.
                assigned
                    .relay_candidate
                    .as_deref()
                    .and_then(|c| c.parse::<SocketAddr>().ok())
                    == Some(slot.relay_addr)
            })
        } else {
            None
        };

        if relay_slot.is_some() && relay_assigned.is_none() {
            return Err("Managed relay assignment changed; rebinding".into());
        }
        let relay_node_id = relay_assigned
            .as_ref()
            .and_then(|r| r.relay_node_id.as_deref());
        let relay_cand = relay_assigned
            .as_ref()
            .and_then(|r| r.relay_candidate.as_deref());
        let relay_route = match (relay_cand, relay_slot.as_ref()) {
            (Some(_), Some(slot)) => Some(slot.route.as_str()),
            _ => None,
        };

        let registration = api
            .publish_direct_endpoint(
                &device.device_id,
                &device.install_proof,
                local_candidates,
                cert_b64,
                cert_fp,
                expires_at,
                relay_node_id,
                relay_cand,
                relay_route,
            )
            .await?;

        if let (Some(slot), Some(reg)) = (relay_slot.as_ref(), registration.as_deref()) {
            match slot.endpoint.register_relay(reg).await {
                Ok(()) => {
                    *relay_configured = true;
                    api.update_presence(&device.device_id, &device.install_proof, true)
                        .await?;
                    return Ok((true, true));
                }
                Err(err) => {
                    eprintln!(
                        "Warning: opaque relay registration failed ({err}); {}",
                        if attempt == 0 && relay_ctx.is_some() {
                            "rebinding fresh relay socket..."
                        } else {
                            "relay recovery exhausted"
                        }
                    );
                    if attempt == 0 {
                        if let Some(ctx) = relay_ctx {
                            if let Some(old_slot) = relay_slot.take() {
                                old_slot.retire();
                            }
                            *relay_slot = bind_relay_slot(api, ctx).await?;
                            *relay_configured = relay_slot.is_some();
                            continue;
                        }
                    }
                    return Err(format!(
                        "Opaque relay registration failed after socket rebind: {err}"
                    ));
                }
            }
        }

        if relay_slot.is_some() {
            return Err("Missing managed relay registration".into());
        }
        // Control plane did not request/assign a relay registration on this host.
        api.update_presence(&device.device_id, &device.install_proof, true)
            .await?;
        return Ok((*relay_configured && relay_slot.is_some(), true));
    }

    Err("Opaque relay registration exhausted retry budget".into())
}

#[allow(clippy::too_many_arguments)]
fn handle_signal_text(
    text: &str,
    device: &DeviceIdentity,
    ws_url: &str,
    sessions: &Arc<Mutex<SessionTable>>,
    files_mgr: &Arc<CliDeviceFiles>,
    sshd: Option<&Arc<EmbeddedSshServer>>,
    config: &ServerConfig,
    webssh_permits: &Arc<Semaphore>,
    mdns_cancels: &Arc<MdnsSshCancelRegistry>,
    stop_rx: &watch::Receiver<bool>,
) -> Option<Value> {
    let parsed: Value = serde_json::from_str(text).ok()?;
    let kind = parsed.get("type").and_then(Value::as_str)?;
    match kind {
        "direct_offer" => {
            let Ok(offer) = serde_json::from_value::<WireDirectOffer>(parsed) else {
                eprintln!("Ignored malformed direct_offer frame");
                return None;
            };
            let tool = offer.requested_tool.as_deref().unwrap_or("-");
            let decision = evaluate_direct_offer(&offer, device, config);
            match decision {
                Some(active) => {
                    eprintln!(
                        "Accepted direct_offer: session={}, cap={}, tool={}",
                        offer.direct_session_id, offer.capability, tool
                    );
                    if let Ok(mut guard) = sessions.lock() {
                        guard.insert(active);
                    }
                    Some(offer_decision(
                        &device.install_proof,
                        offer.direct_session_id,
                        None,
                    ))
                }
                None => {
                    eprintln!(
                        "Rejected direct_offer: session={}, cap={}, tool={} (headless CLI supports ssh/files only)",
                        offer.direct_session_id, offer.capability, tool
                    );
                    Some(offer_decision(
                        &device.install_proof,
                        offer.direct_session_id,
                        Some("denied"),
                    ))
                }
            }
        }
        "direct_revoke" => {
            if let Some(session_id) = parsed
                .get("direct_session_id")
                .and_then(Value::as_str)
                .and_then(|s| Uuid::parse_str(s).ok())
            {
                if let Some(binding) = sessions.lock().ok().and_then(|mut g| g.revoke(session_id)) {
                    files_mgr.cancel_binding(&binding);
                }
            }
            None
        }
        "webssh_offer" => {
            if !config.allow_webssh || !config.allow_ssh {
                return None;
            }
            let Ok(offer) = WebSshOffer::parse_and_validate(text) else {
                return None;
            };
            if let Ok(permit) = webssh_permits.clone().try_acquire_owned() {
                let ws_url = ws_url.to_owned();
                let device_id = device.device_id.clone();
                let install_proof = device.install_proof.clone();
                let stop = stop_rx.clone();
                let (token_cancel, cancel_guard) = mdns_cancels.register(&offer.token_id);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _cancel_guard = cancel_guard;
                    run_webssh_session(ws_url, device_id, install_proof, offer, stop, token_cancel)
                        .await;
                });
            }
            None
        }
        "ssh_gateway_offer" => {
            // 当公网 TCP SSH 网关以同一 MagicDNS token 接入时，只要开启了 allow_ssh 即桥接本地内置 sshd。
            if !config.allow_ssh {
                return None;
            }
            let Some(sshd) = sshd.cloned() else {
                return None;
            };
            let Ok(offer) = SshGatewayOffer::parse_and_validate(text) else {
                return None;
            };
            if let Ok(permit) = webssh_permits.clone().try_acquire_owned() {
                let ws_url = ws_url.to_owned();
                let device_id = device.device_id.clone();
                let install_proof = device.install_proof.clone();
                let stop = stop_rx.clone();
                let (token_cancel, cancel_guard) = mdns_cancels.register(&offer.token_id);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _cancel_guard = cancel_guard;
                    run_ssh_gateway_session(
                        ws_url,
                        device_id,
                        install_proof,
                        offer,
                        sshd,
                        stop,
                        token_cancel,
                    )
                    .await;
                });
            }
            None
        }
        "mdns_ssh_revoke" => {
            if let Some(token_id) = parsed.get("token_id").and_then(Value::as_str) {
                mdns_cancels.revoke_token(token_id);
            }
            None
        }
        "mdns_ssh_revoke_all" => {
            mdns_cancels.revoke_all();
            None
        }
        _ => None,
    }
}

fn evaluate_direct_offer(
    offer: &WireDirectOffer,
    device: &DeviceIdentity,
    config: &ServerConfig,
) -> Option<ActiveSession> {
    if offer.expires_at <= Utc::now() {
        return None;
    }
    let owner_connection = offer.same_account == Some(true)
        || (offer.owner_account_id.is_some()
            && offer.owner_account_id == offer.requester_account_id)
        || (device.owner_account_id.is_some()
            && device.owner_account_id == offer.requester_account_id);
    let mdns_token_ssh = offer.credential_kind.as_deref() == Some("mdns_ssh_token")
        && offer.capability == "ssh.terminal";
    let security_code_ok =
        config.allow_security_code && offer.credential_kind.as_deref() == Some("security_code");

    let permitted = if offer.requires_local_confirmation {
        owner_connection || mdns_token_ssh || security_code_ok
    } else {
        true
    };
    if !permitted {
        return None;
    }

    let (allow_ssh, allow_files, allow_aix_control) = match offer.capability.as_str() {
        "ssh.terminal" => (config.allow_ssh, false, false),
        "device.connect" => match offer.requested_tool.as_deref() {
            Some("terminal") => (config.allow_ssh, false, false),
            Some("files") => (false, config.allow_files && owner_connection, false),
            Some("control_mcp" | "aix_control") => (false, false, owner_connection),
            None => (
                config.allow_ssh,
                config.allow_files && owner_connection,
                owner_connection,
            ),
            _ => (false, false, false),
        },
        _ => (false, false, false),
    };
    if !allow_ssh && !allow_files && !allow_aix_control {
        return None;
    }

    let binding = GrantBinding {
        session_grant_id: format!("direct:{}", offer.direct_session_id),
        access_grant_id: offer.access_grant_id.to_string(),
        nonce: offer.nonce.clone(),
    };
    binding.validate_shape().ok()?;
    Some(ActiveSession {
        binding,
        expires_at: offer.expires_at,
        allow_ssh,
        allow_files,
        allow_aix_control,
        allowed_username: offer.allowed_username.clone(),
        owner_connection,
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_ctun_accept_loop(
    endpoint: Arc<CtunEndpoint>,
    authorizer: Arc<dyn GrantAuthorizer>,
    sessions: Arc<Mutex<SessionTable>>,
    sshd: Arc<EmbeddedSshServer>,
    files_mgr: Arc<CliDeviceFiles>,
    display_name: String,
    state_dir: PathBuf,
    config: ServerConfig,
    mut stop_rx: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(MAX_CTUN_CONNECTIONS));
    tokio::spawn(async move {
        loop {
            let conn = tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = endpoint.accept(authorizer.clone()) => match res {
                    Ok(conn) => conn,
                    Err(_) => break,
                }
            };
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                conn.close();
                continue;
            };
            let sessions = sessions.clone();
            let sshd = sshd.clone();
            let files_mgr = files_mgr.clone();
            let display_name = display_name.clone();
            let state_dir = state_dir.clone();
            let config = config.clone();
            let stop = stop_rx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                serve_ctun_connection(
                    conn,
                    sessions,
                    sshd,
                    files_mgr,
                    display_name,
                    state_dir,
                    config,
                    stop,
                )
                .await;
            });
        }
    });
}

async fn serve_ctun_connection(
    connection: CtunConnection,
    sessions: Arc<Mutex<SessionTable>>,
    sshd: Arc<EmbeddedSshServer>,
    files_mgr: Arc<CliDeviceFiles>,
    display_name: String,
    state_dir: PathBuf,
    config: ServerConfig,
    stop_rx: watch::Receiver<bool>,
) {
    // Drop idle QUIC peers that do not send an authenticated application frame within 5s.
    let Ok(Ok(mut frame)) = tokio::time::timeout(FIRST_FRAME_TIMEOUT, connection.recv()).await
    else {
        connection.close();
        return;
    };
    let binding = frame.binding.clone();
    loop {
        let Some(session) = sessions.lock().ok().and_then(|g| g.get(&binding)) else {
            connection.close();
            return;
        };

        if ssh_tunnel::is_frame(&frame) {
            if !config.allow_ssh || !session.allow_ssh {
                let _ = connection
                    .send(ssh_tunnel::encode_close_frame(
                        binding.clone(),
                        "SSH is disabled on this node",
                    ))
                    .await;
                connection.close();
                return;
            }
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let sessions_watch = sessions.clone();
            let binding_watch = binding.clone();
            let is_allowed = move || {
                sessions_watch
                    .lock()
                    .ok()
                    .and_then(|g| g.get(&binding_watch))
                    .is_some_and(|s| s.allow_ssh)
            };
            let Ok((duplex, pump_handle)) = ssh_tunnel::serve_target_stream(
                connection.clone(),
                frame,
                is_allowed.clone(),
                cancel_rx.clone(),
            )
            .await
            else {
                connection.close();
                return;
            };
            let mut stop_watch = stop_rx.clone();
            let cancel_tx_watcher = cancel_tx.clone();
            let watcher = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(500));
                loop {
                    tokio::select! {
                        biased;
                        _ = stop_watch.changed() => {
                            if *stop_watch.borrow() {
                                let _ = cancel_tx_watcher.send(true);
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            if !is_allowed() {
                                let _ = cancel_tx_watcher.send(true);
                                break;
                            }
                        }
                    }
                }
            });
            tokio::select! {
                biased;
                _ = connection.closed() => { let _ = cancel_tx.send(true); }
                _ = sshd.serve_ctun_stream(duplex, session.allowed_username, cancel_rx) => {}
            }
            watcher.abort();
            let mut pump = pump_handle;
            if tokio::time::timeout(Duration::from_millis(500), &mut pump)
                .await
                .is_err()
            {
                pump.abort();
            }
            return;
        }

        if files::is_frame(&frame) {
            let allowed = config.allow_files && session.allow_files;
            match files::handle_frame(files_mgr.clone(), frame, allowed).await {
                Ok(resp) => {
                    if connection.send(resp).await.is_err() {
                        return;
                    }
                }
                Err(_) => {
                    connection.close();
                    return;
                }
            }
            frame = match connection.recv_bound(&binding).await {
                Ok(next) => next,
                Err(_) => return,
            };
            continue;
        }

        if frame.kind == CtunStreamKind::Control && frame.payload == b"device-info-v1" {
            let mut info = build_device_info_snapshot_with_control(
                &display_name,
                config.allow_ssh && session.allow_ssh,
                config.allow_files && session.allow_files,
                session.owner_connection && session.allow_aix_control,
            );
            info["aix_control"] =
                serde_json::to_value(aix_control::remote_status_summary(&state_dir))
                    .unwrap_or(Value::Null);
            let _ = connection
                .send(CtunFrame {
                    kind: CtunStreamKind::Control,
                    binding: binding.clone(),
                    payload: serde_json::to_vec(&info).unwrap_or_default(),
                })
                .await;
            frame = match connection.recv_bound(&binding).await {
                Ok(next) => next,
                Err(_) => return,
            };
            continue;
        }

        // 处理来自已授权所有者的 `AXMC1\n` 控制组件 MCP 透传帧（双检 owner 与 allow_aix_control）
        if frame.kind == CtunStreamKind::Control && aix_control::is_wire_payload(&frame.payload) {
            let reply_payload = if !session.owner_connection || !session.allow_aix_control {
                b"TOOL_ERR:PERMISSION_DENIED".to_vec()
            } else {
                aix_control::handle_wire_request(&state_dir, &frame.payload).await
            };
            let _ = connection
                .send(CtunFrame {
                    kind: CtunStreamKind::Control,
                    binding: binding.clone(),
                    payload: reply_payload,
                })
                .await;
            frame = match connection.recv_bound(&binding).await {
                Ok(next) => next,
                Err(_) => return,
            };
            continue;
        }

        // Desktop clients send empty Control keepalive/probe frames on active CTUN sessions;
        // echo them rather than closing the tunnel so repeated/idle sessions stay reusable.
        if frame.kind == CtunStreamKind::Control && frame.payload.is_empty() {
            let _ = connection
                .send(CtunFrame {
                    kind: CtunStreamKind::Control,
                    binding: binding.clone(),
                    payload: Vec::new(),
                })
                .await;
            frame = match connection.recv_bound(&binding).await {
                Ok(next) => next,
                Err(_) => return,
            };
            continue;
        }

        connection.close();
        return;
    }
}

pub(super) async fn ensure_registered_and_claimed(
    api: &CliApiClient,
    store: &CliStateStore,
    device: &mut DeviceIdentity,
    account_id: &str,
) -> Result<(), String> {
    if !device.registered {
        api.register_device(
            &device.device_id,
            &device.install_proof,
            &device.display_name,
        )
        .await?;
        device.registered = true;
        store.save_device(device)?;
    }
    if !device.claimed || device.owner_account_id.as_deref() != Some(account_id) {
        api.claim_device(&device.device_id, &device.install_proof)
            .await?;
        device.claimed = true;
        device.owner_account_id = Some(account_id.to_owned());
        store.save_device(device)?;
    }
    Ok(())
}

fn generate_ephemeral_cert() -> Result<
    (
        CertificateDer<'static>,
        PrivatePkcs8KeyDer<'static>,
        String,
        String,
    ),
    String,
> {
    let CertifiedKey { cert, signing_key } = generate_simple_self_signed(vec!["localhost".into()])
        .map_err(|e| format!("Failed to generate TLS identity: {e}"))?;
    let der = cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());
    // Control plane `validate_endpoint_certificate` and Tauri peers strictly decode
    // `certificate_der_b64` with `URL_SAFE_NO_PAD`; using standard `+`/`/`/`=` alphabet
    // randomly fails with `HTTP 400 invalid certificate DER` across key generations.
    let b64 = URL_SAFE_NO_PAD.encode(der.as_ref());
    let fp = format!("{:x}", Sha256::digest(der.as_ref()));
    Ok((der, key, b64, fp))
}

/// Match the control plane's local candidate policy. CGNAT (100.64/10)
/// is not RFC1918 and including it rejects the entire endpoint publication.
fn is_allowed_local_candidate_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && (v4.is_private() || v4.is_link_local())
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && v4.octets()[0] != 0
                && !(v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (v6.segments()[0] & 0xe000) == 0x2000
        }
    }
}

fn filter_local_candidates(ips: impl IntoIterator<Item = IpAddr>, port: u16) -> Vec<String> {
    let mut out = Vec::new();
    for ip in ips {
        if !is_allowed_local_candidate_ip(ip) {
            continue;
        }
        let cand = SocketAddr::new(ip, port).to_string();
        if !out.contains(&cand) {
            out.push(cand);
        }
    }
    if out.is_empty() {
        out.push(format!("127.0.0.1:{port}"));
    }
    out
}

fn collect_udp_candidates(port: u16) -> Vec<String> {
    let ips = get_if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .map(|iface| iface.ip());
    filter_local_candidates(ips, port)
}

/// Builds a `device-info-v1` payload matching `tauri/src-tauri/src/device_information.rs`.
#[allow(dead_code)]
fn build_device_info_snapshot(display_alias: &str, ssh: bool, files: bool) -> Value {
    build_device_info_snapshot_with_control(display_alias, ssh, files, false)
}

/// 构造含 `aix_control` 会话权限位的 `device-info-v1` 快照，使主控端 UI 能正确识别无头端已授信的控制权限。
fn build_device_info_snapshot_with_control(
    display_alias: &str,
    ssh: bool,
    files: bool,
    aix_control: bool,
) -> Value {
    let mut addresses = get_if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .map(|iface| {
            let ip = iface.ip();
            let scope = if ip.is_loopback() {
                "loopback"
            } else if is_public_ip(ip) {
                "public"
            } else {
                "local"
            };
            json!({
                "interface": iface.name,
                "ip": ip.to_string(),
                "scope": scope,
            })
        })
        .collect::<Vec<_>>();
    addresses.sort_by_key(|v| format!("{}:{}", v["interface"], v["ip"]));
    addresses.dedup();
    let mut public_ips = addresses
        .iter()
        .filter(|v| v["scope"] == "public")
        .filter_map(|v| v["ip"].as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    public_ips.sort();
    public_ips.dedup();

    json!({
        "permissions": {
            "desktop": false,
            "clipboard": false,
            "files": files,
            "ssh": ssh,
            "aix_control": aix_control,
        },
        "form_factor": "headless_cli",
        "headless": true,
        "screen_capture_available": false,
        "desktop_input_available": false,
        "name": default_hostname(),
        "alias": display_alias,
        "os": std::env::consts::OS,
        "architecture": std::env::consts::ARCH,
        "addresses": addresses,
        "public_ips": public_ips,
    })
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        let signal = tokio::select! {
            _ = tokio::signal::ctrl_c() => "SIGINT",
            _ = sigterm.recv() => "SIGTERM",
        };
        eprintln!(
            "{} serve pid {} received {signal}",
            Utc::now(),
            std::process::id()
        );
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn collect_local_candidates_filters_out_public_ips() {
        let ips = vec![
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), // Public IPv4 (TEST-NET-3)
            IpAddr::V4(Ipv4Addr::new(10, 20, 0, 5)),    // RFC1918
            IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2)),   // CGNAT
            IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()), // Public-range IPv6
            IpAddr::V6("fd12:3456:789a::1".parse::<Ipv6Addr>().unwrap()), // ULA IPv6
        ];
        let cands = filter_local_candidates(ips, 40000);
        assert_eq!(
            cands,
            vec![
                "10.20.0.5:40000",
                "[fd12:3456:789a::1]:40000"
            ]
        );

        // Public-only cloud server falls back cleanly to loopback so relay handles WAN.
        let cloud_only =
            filter_local_candidates(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))], 40000);
        assert_eq!(cloud_only, vec!["127.0.0.1:40000"]);
    }

    #[test]
    fn evaluate_direct_offer_enforces_owner_token_and_security_code_policies() {
        let device = DeviceIdentity {
            device_id: "123456789".into(),
            install_proof: "proof".into(),
            display_name: "srv".into(),
            base_url: "https://aixnn.com/".into(),
            owner_account_id: Some("owner-1".into()),
            registered: true,
            claimed: true,
        };
        let cfg = ServerConfig {
            display_name: None,
            root_dir: PathBuf::from("/tmp"),
            allow_ssh: true,
            allow_files: true,
            allow_webssh: true,
            allow_security_code: false,
            lan_ssh: false,
            lan_ssh_port: 12222,
            authorized_keys_path: None,
            wait_for_login: false,
        };
        let make_offer =
            |cap: &str, tool: Option<&str>, kind: Option<&str>, same: bool| WireDirectOffer {
                direct_session_id: Uuid::new_v4(),
                access_grant_id: Uuid::new_v4(),
                capability: cap.into(),
                nonce: "nonce_eval_test_123456789".into(),
                expires_at: Utc::now() + ChronoDuration::minutes(5),
                requires_local_confirmation: true,
                requester_account_id: Some(if same { "owner-1" } else { "other-2" }.into()),
                owner_account_id: Some("owner-1".into()),
                same_account: Some(same),
                credential_kind: kind.map(str::to_owned),
                requested_tool: tool.map(str::to_owned),
                allowed_username: None,
            };

        // Owner connection admits SSH & Files.
        let owner_files = evaluate_direct_offer(
            &make_offer("device.connect", Some("files"), Some("invitation"), true),
            &device,
            &cfg,
        )
        .unwrap();
        assert!(owner_files.allow_files && !owner_files.allow_ssh);

        // MagicDNS SSH token admits SSH even for non-owner, never Files.
        let tok_ssh = evaluate_direct_offer(
            &make_offer(
                "ssh.terminal",
                Some("terminal"),
                Some("mdns_ssh_token"),
                false,
            ),
            &device,
            &cfg,
        )
        .unwrap();
        assert!(tok_ssh.allow_ssh && !tok_ssh.allow_files);

        // Security code rejected when allow_security_code == false, accepted when enabled.
        let sec_offer = make_offer(
            "device.connect",
            Some("terminal"),
            Some("security_code"),
            false,
        );
        assert!(evaluate_direct_offer(&sec_offer, &device, &cfg).is_none());
        let mut cfg_sec = cfg.clone();
        cfg_sec.allow_security_code = true;
        assert!(evaluate_direct_offer(&sec_offer, &device, &cfg_sec).is_some());

        // control_mcp / aix_control 仅放行同账号所有者，且拒绝非所有者（即使持安全码）。
        let owner_mcp = evaluate_direct_offer(
            &make_offer(
                "device.connect",
                Some("control_mcp"),
                Some("invitation"),
                true,
            ),
            &device,
            &cfg,
        )
        .unwrap();
        assert!(owner_mcp.allow_aix_control && !owner_mcp.allow_ssh && !owner_mcp.allow_files);
        let stranger_mcp = make_offer(
            "device.connect",
            Some("aix_control"),
            Some("security_code"),
            false,
        );
        assert!(evaluate_direct_offer(&stranger_mcp, &device, &cfg_sec).is_none());
    }

    #[test]
    fn reconnect_delay_caps_even_after_counter_saturates() {
        assert_eq!(
            [1, 2, 3, 4, 5, 6, 7, u32::MAX].map(|n| reconnect_delay(n).as_secs()),
            [1, 2, 4, 8, 16, 30, 30, 30]
        );
    }

    #[tokio::test]
    async fn signaling_watchdog_detects_silent_half_open_socket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Mock server completes WS upgrade then holds the socket open silently without pongs/keepalives.
        tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(_ws) = tokio_tungstenite::accept_async(tcp).await else {
                return;
            };
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let (ws_stream, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
            .await
            .unwrap();
        let err = signaling_error(ws_stream).await;
        assert!(err.contains("timed out") || err.contains("ping"));
    }

    #[tokio::test]
    async fn tls_peer_eof_without_close_notify_reaches_signaling_retry() {
        use tokio_tungstenite::{connect_async_tls_with_config, Connector};
        let (cert, key, _, _) = generate_ephemeral_cert().unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())
            .unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = tokio::task::spawn_blocking(move || {
            let (tcp, _) = listener.accept().unwrap();
            let tls = rustls::ServerConnection::new(Arc::new(server)).unwrap();
            let ws =
                tokio_tungstenite::tungstenite::accept(rustls::StreamOwned::new(tls, tcp)).unwrap();
            // Terminate TCP without sending either WS Close or TLS close_notify.
            ws.get_ref()
                .sock
                .shutdown(std::net::Shutdown::Write)
                .unwrap();
        });
        let (ws, _) = connect_async_tls_with_config(
            format!("wss://localhost:{port}/v1/rendezvous/ws"),
            None,
            false,
            Some(Connector::Rustls(Arc::new(client))),
        )
        .await
        .unwrap();
        peer.await.unwrap();
        let error = signaling_error(ws).await;
        assert!(
            error.contains("Rendezvous stream error") && error.contains("close_notify"),
            "{error}"
        );
    }

    async fn signaling_error<S>(ws_stream: tokio_tungstenite::WebSocketStream<S>) -> String
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let (mut sink, mut stream) = ws_stream.split();
        let api = CliApiClient::new("https://aixnn.com", None).unwrap();
        let device = DeviceIdentity {
            device_id: "596339135".into(),
            install_proof: "proof".into(),
            display_name: "srv".into(),
            base_url: "https://aixnn.com/".into(),
            owner_account_id: Some("owner-1".into()),
            registered: true,
            claimed: true,
        };
        let root = std::env::temp_dir().join(format!("aixnn-watchdog-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let files_mgr = Arc::new(CliDeviceFiles::new(root.clone()).unwrap());
        let sessions = Arc::new(Mutex::new(SessionTable::default()));
        let webssh_permits = Arc::new(Semaphore::new(1));
        let mdns_cancels = Arc::new(MdnsSshCancelRegistry::default());
        let cfg = ServerConfig {
            display_name: None,
            root_dir: root.clone(),
            allow_ssh: true,
            allow_files: true,
            allow_webssh: true,
            allow_security_code: false,
            lan_ssh: false,
            lan_ssh_port: 12222,
            authorized_keys_path: None,
            wait_for_login: false,
        };
        let (_stop_tx, stop_rx) = watch::channel(false);
        let mut relay_configured = false;
        let mut relay_slot = None;
        let mut last_publish_ok_epoch = None;

        let result = run_signaling_loop(
            &mut sink,
            &mut stream,
            &api,
            "wss://aixnn.com/v1/rendezvous/ws",
            &device,
            &[],
            "",
            "",
            None,
            None,
            &mut relay_configured,
            &mut relay_slot,
            &sessions,
            &files_mgr,
            &cfg,
            &webssh_permits,
            &mdns_cancels,
            &mut last_publish_ok_epoch,
            0,
            &stop_rx,
            Duration::from_millis(40),
            Duration::from_millis(120),
            Duration::from_millis(200),
        )
        .await;

        let _ = std::fs::remove_dir_all(root);
        result.expect_err("unexpectedly ended signaling without a retryable error")
    }

    #[test]
    fn hibernation_jump_detector_catches_wall_and_monotonic_jumps() {
        let ping = Duration::from_secs(20);
        let grace = Duration::from_secs(15);
        assert!(!detect_hibernation_jump(
            Duration::from_secs(20),
            Some(Duration::from_secs(20)),
            ping,
            grace
        ));
        assert!(detect_hibernation_jump(
            Duration::from_secs(40),
            Some(Duration::from_secs(40)),
            ping,
            grace
        ));
        // Wall clock jumped while monotonic stayed frozen during container pause.
        assert!(detect_hibernation_jump(
            Duration::from_secs(20),
            Some(Duration::from_secs(90)),
            ping,
            grace
        ));
        // Wall clock stepped backward.
        assert!(detect_hibernation_jump(
            Duration::from_secs(20),
            None,
            ping,
            grace
        ));
    }

    #[test]
    fn ephemeral_cert_encodes_der_with_url_safe_no_pad() {
        for _ in 0..20 {
            let (der, _key, b64, fp) = generate_ephemeral_cert().expect("cert generation");
            assert!(
                !b64.contains('+') && !b64.contains('/') && !b64.contains('='),
                "certificate_der_b64 must use URL_SAFE_NO_PAD alphabet: {b64}"
            );
            let decoded = URL_SAFE_NO_PAD
                .decode(&b64)
                .expect("URL_SAFE_NO_PAD decode must succeed");
            assert_eq!(decoded.as_slice(), der.as_ref());
            assert_eq!(format!("{:x}", Sha256::digest(der.as_ref())), fp);
        }
    }

    #[test]
    fn device_info_snapshot_marks_cli_node_as_headless() {
        let info = build_device_info_snapshot("cli-box", true, false);
        assert_eq!(info["form_factor"], "headless_cli");
        assert_eq!(info["headless"], true);
        assert_eq!(info["screen_capture_available"], false);
        assert_eq!(info["desktop_input_available"], false);
        assert_eq!(info["permissions"]["ssh"], true);
        assert_eq!(info["permissions"]["desktop"], false);
        assert_eq!(info["permissions"]["aix_control"], false);
        let info_ctl = build_device_info_snapshot_with_control("cli-box", false, false, true);
        assert_eq!(info_ctl["permissions"]["aix_control"], true);
    }

    #[test]
    fn bootstrap_backoff_delay_caps_at_60s() {
        assert_eq!(bootstrap_backoff_delay(0), Duration::from_secs(3));
        assert_eq!(bootstrap_backoff_delay(1), Duration::from_secs(6));
        assert_eq!(bootstrap_backoff_delay(2), Duration::from_secs(12));
        assert_eq!(bootstrap_backoff_delay(3), Duration::from_secs(24));
        assert_eq!(bootstrap_backoff_delay(4), Duration::from_secs(48));
        assert_eq!(bootstrap_backoff_delay(5), Duration::from_secs(60));
        assert_eq!(bootstrap_backoff_delay(9), Duration::from_secs(60));
    }
}
