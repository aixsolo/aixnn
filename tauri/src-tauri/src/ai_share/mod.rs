//! AI Zone token forwarding, local tool detection, non-destructive account import,
//! per-device whitelist/quota enforcement, and upstream-updatable `cli-proxy-api` core.

pub mod accounts;
pub mod cpa_core;
pub mod discovery;
pub mod gateway;
pub mod policy;
pub mod remote_proxy;
pub mod token_meter;
pub(crate) mod transport;
pub mod types;
pub mod vault;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cpa_core::CpaCoreManager;
use discovery::{resolve_home_dir, scan_installed_tools};
use gateway::{cancel_device_streams, start_loopback_gateway, AiShareRuntime};
use policy::{AiPolicyStore, GLOBAL_TOKEN_SCOPE};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use types::{
    AiShareStateSnapshot, AiToolId, GlobalProxyTokenItem, InstalledAiTool, PeerAiSessionGrant,
    QuotaResetPeriod, RemoteAiCatalog, RemoteAllowedTool, DEFAULT_DEVICE_TOKEN_LIMIT,
};
use vault::{AiCredentialVault, StoredCredentialSecret, VaultAccountRecord};

/// 加密金库内保存全局直连 Token 的内部保留 tool_id（不展示在工具本机登录账号列表）。
const GLOBAL_TOKEN_VAULT_TOOL: &str = "magic_token:global";
/// 旧版独立 Orca 魔法令牌常量，仅用于一次性迁移清理，防止出现重复设备行。
const LEGACY_ORCA_MAGIC_VAULT_TOOL: &str = "magic_token:orca";
const LEGACY_ORCA_MAGIC_DEVICE_ID: &str = "magic-link-orca";

/// Managed Tauri state for the AI Share subsystem.
#[derive(Clone)]
pub struct AiShareState(pub Arc<Mutex<AiShareRuntime>>);

/// Label used inside CTUN `TcpForward` when routing peer requests to the host's AI gateway.
pub const AI_GATEWAY_FORWARD_LABEL: &str = "__aixnn_ai_gateway__";

impl AiShareState {
    /// Initializes persistent AI Share state inside `<app_data_dir>/ai-share`.
    pub fn at_app_data_dir(app_data_dir: &std::path::Path) -> Result<Self, String> {
        let dir = app_data_dir.join("ai-share");
        let policy = AiPolicyStore::load_or_init(dir.clone())?;
        let vault = Arc::new(AiCredentialVault::at_dir(dir.clone())?);
        let mut cpa = CpaCoreManager::new(&dir)?;
        #[cfg(target_os = "macos")]
        let auto_start = vault.can_start_silently();
        #[cfg(not(target_os = "macos"))]
        let auto_start = true;
        if auto_start {
            let _ = cpa.start_if_installed(&vault);
        }
        Ok(Self(Arc::new(Mutex::new(AiShareRuntime {
            policy,
            vault,
            cpa,
            peer_grants: HashMap::new(),
            active_streams: HashMap::new(),
            next_stream_id: 1,
            gateway_addr: None,
            gateway_tls: None,
            connected_devices: HashMap::new(),
            aix_control: None,
        }))))
    }

    /// 绑定受管 `aix-control` 状态，使本地网关的 `/mcp` 接口直接透传其最新 MCP 工具。
    pub fn set_aix_control(&self, state: crate::aix_control_sidecar::AixControlSidecarState) {
        if let Ok(mut guard) = self.0.lock() {
            guard.aix_control = Some(state);
        }
    }

    /// 退出时停止 `cli-proxy-api` 子进程并关闭所有活跃转发流。
    pub fn shutdown(&self) {
        if let Ok(mut guard) = self.0.lock() {
            guard.cpa.stop();
            for (_, entry) in guard.active_streams.drain() {
                let _ = entry.cancel_tx.send(true);
            }
        }
    }

    /// Fallback in-memory/home-scoped initialization if app_data_dir was unavailable.
    pub fn fallback_default() -> Result<Self, String> {
        let dir = resolve_home_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join(".aixnn")
            .join("ai-share");
        Self::at_app_data_dir(&dir)
    }

    /// Ensures the loopback Axum AI gateway is listening and returns its socket address.
    pub async fn ensure_gateway_running(&self) -> Result<SocketAddr, String> {
        if let Some(addr) = self
            .0
            .lock()
            .ok()
            .and_then(|g| g.gateway_addr)
        {
            return Ok(addr);
        }
        start_loopback_gateway(self.0.clone()).await
    }

    /// Returns the live gateway address synchronously if already started.
    pub fn gateway_addr(&self) -> Option<SocketAddr> {
        self.0.lock().ok().and_then(|g| g.gateway_addr)
    }

    /// Builds a complete UI snapshot containing only installed local tools (switches default OFF,
    /// except independent Orca gateway which defaults ON on first run so external magic link works out of the box).
    pub fn build_snapshot(&self) -> Result<AiShareStateSnapshot, String> {
        let mut discovered = scan_installed_tools();
        // 将 Orca 作为独立条目置于首位（不放进历史线路），即便本机无 ~/.orca 目录也确保可直接提供网关链接。
        if let Some(pos) = discovered.iter().position(|d| d.tool_id == AiToolId::Orca) {
            if pos > 0 {
                let entry = discovered.remove(pos);
                discovered.insert(0, entry);
            }
        } else {
            discovered.insert(
                0,
                discovery::ToolDiscoveryEntry {
                    tool_id: AiToolId::Orca,
                    installed: true,
                    version: None,
                    executable_path: None,
                    config_dir: None,
                },
            );
        }

        let mut guard = self.0.lock().map_err(|_| "AI Share lock unavailable")?;

        // 首次初始化时自动开启 Orca 分享开关（后续用户若手动关闭则会持久化记录为 false，不再覆盖）。
        if !guard.policy.snapshot().tools.contains_key(AiToolId::Orca.as_str()) {
            let _ = guard.policy.set_tool_enabled(AiToolId::Orca, true);
        }

        // 清理旧版独立 Orca 魔法链接记录，并在首次运行或升级时自动创建默认全局 Token。
        let _ = migrate_and_bootstrap_global_tokens_locked(&mut guard);

        let imported_all = guard.vault.list_records()?;
        let core_status = guard.cpa.status();
        let gateway_addr = guard.gateway_addr;

        // 构造全局 Token 列表（带加密保险箱明文以供前端脱敏显示与一键复制），并据此推导 Orca 兼容字段。
        let mut global_tokens = Vec::new();
        for tok in guard.policy.active_global_tokens() {
            let Some(vault_rec) = imported_all
                .iter()
                .find(|r| r.tool_id == GLOBAL_TOKEN_VAULT_TOOL && r.id == tok.id)
            else {
                continue;
            };
            let Ok(secret) = guard.vault.decrypt_secret(
                &vault_rec.tool_id,
                &vault_rec.id,
                &vault_rec.encrypted_secret,
            ) else {
                continue;
            };
            let Some(raw_token) = secret.access_token else {
                continue;
            };
            global_tokens.push(GlobalProxyTokenItem {
                id: tok.id.clone(),
                device_id: tok.device_id.clone(),
                label: tok.label.clone(),
                token: raw_token,
                prefix: tok.prefix.clone(),
                created_at: tok.created_at.clone(),
                last_used_at: tok.last_used_at.clone(),
                total_tokens: guard.policy.total_tokens_for_device(&tok.device_id),
                enabled_tools: guard.policy.enabled_tools_for_device(&tok.device_id),
            });
        }
        let orca_magic_token = global_tokens
            .iter()
            .find(|t| t.enabled_tools.iter().any(|id| id == AiToolId::Orca.as_str()))
            .map(|t| t.token.clone());

        // Snapshot stream counts and connected device flags before iterating policy.
        let mut stream_counts: HashMap<(String, String), usize> = HashMap::new();
        for stream in guard.active_streams.values() {
            *stream_counts
                .entry((stream.device_id.clone(), stream.tool_id.clone()))
                .or_insert(0) += 1;
        }
        let connected_map = guard.connected_devices.clone();
        let mut live_peer_devices: HashMap<String, String> = HashMap::new();
        for g in guard.peer_grants.values() {
            live_peer_devices.insert(g.peer_device_id.clone(), g.peer_label.clone());
        }

        let policy_snap = guard.policy.snapshot().clone();
        let total_tokens_forwarded = guard.policy.total_tokens_all();

        let mut tools = Vec::with_capacity(discovered.len());
        for entry in discovered {
            let id = entry.tool_id.as_str().to_string();
            let (name_zh, name_en) = entry.tool_id.display_names();
            let detected_login = accounts::detect_local_account(entry.tool_id).map(|d| d.summary);
            let imported_accounts = imported_all
                .iter()
                // 过滤内部魔法链接令牌条目，避免混淆用户的本机登录凭证列表。
                .filter(|r| !r.tool_id.starts_with("magic_token:") && r.tool_id == id)
                .map(accounts::to_summary)
                .collect();

            let tool_policy = policy_snap.tools.get(&id);
            let enabled = tool_policy.is_some_and(|t| t.enabled);
            let mut devices = guard.policy.device_policies_for_tool(&id);
            for dev in &mut devices {
                dev.connected = connected_map.contains_key(&dev.device_id)
                    || live_peer_devices.contains_key(&dev.device_id);
                dev.active_streams = stream_counts
                    .get(&(dev.device_id.clone(), id.clone()))
                    .copied()
                    .unwrap_or(0);
            }
            devices.sort_by(|a, b| {
                b.whitelisted
                    .cmp(&a.whitelisted)
                    .then_with(|| b.connected.cmp(&a.connected))
                    .then_with(|| a.device_name.cmp(&b.device_name))
            });

            let scoped_tokens = guard.policy.tokens_for_tool(&id);
            let whitelisted_count = devices.iter().filter(|d| d.whitelisted).count();
            let active_device_count = devices
                .iter()
                .filter(|d| d.whitelisted && (d.connected || d.active_streams > 0))
                .count();

            tools.push(InstalledAiTool {
                id: id.clone(),
                name_zh: name_zh.into(),
                name_en: name_en.into(),
                installed: true,
                version: entry.version,
                executable_path: entry
                    .executable_path
                    .map(|p| p.to_string_lossy().into_owned()),
                config_dir: entry.config_dir.map(|p| p.to_string_lossy().into_owned()),
                enabled,
                protocols: entry
                    .tool_id
                    .supported_protocols()
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                detected_login,
                imported_accounts,
                devices,
                scoped_tokens,
                total_tokens_forwarded: guard.policy.total_tokens_for_tool(&id),
                whitelisted_count,
                active_device_count,
            });
        }

        let lan_ips = detect_local_lan_ipv4s();
        let public_ips = detect_local_public_ips();

        Ok(AiShareStateSnapshot {
            global_enabled: policy_snap.global_enabled,
            gateway_addr: gateway_addr.map(|a| a.to_string()),
            gateway_port: gateway_addr.map(|a| a.port()),
            default_token_limit: policy_snap.default_token_limit,
            total_tokens_forwarded,
            orca_magic_token,
            global_tokens,
            lan_ips,
            public_ips,
            tools,
            core_status,
        })
    }

    /// 新建全局 Token（带备注），可在下方任意 AI 工具的设备列表中按需开启白名单并设置独立额度。
    pub fn create_global_token(
        &self,
        label: &str,
        initial_tools: Vec<AiToolId>,
    ) -> Result<GlobalProxyTokenItem, String> {
        let mut guard = self.0.lock().map_err(|_| "AI Share lock unavailable")?;
        create_global_token_locked(&mut guard, label, &initial_tools)
    }

    /// 吊销指定全局 Token：立即取消在途流并从所有工具的设备列表与加密金库中移除。
    pub fn revoke_global_token(&self, token_id: &str) -> Result<bool, String> {
        let mut guard = self.0.lock().map_err(|_| "AI Share lock unavailable")?;
        cancel_device_streams(&mut guard, token_id, None);
        let revoked = guard.policy.revoke_global_token(token_id)?;
        let _ = guard
            .vault
            .remove_account(GLOBAL_TOKEN_VAULT_TOOL, Some(token_id));
        Ok(revoked)
    }

    /// 兼容旧版轮换入口：若存在旧 Orca Token 则吊销，并生成新的已授权 Orca 全局 Token。
    pub fn ensure_magic_token(&self, tool_id: AiToolId, rotate: bool) -> Result<String, String> {
        if tool_id != AiToolId::Orca {
            return Err(format!("Magic token is only supported for Orca (got `{}`)", tool_id.as_str()));
        }
        let mut guard = self.0.lock().map_err(|_| "AI Share lock unavailable")?;
        migrate_and_bootstrap_global_tokens_locked(&mut guard)?;
        if !rotate {
            if let Some(tok) = guard
                .policy
                .active_global_tokens()
                .into_iter()
                .find(|t| {
                    guard
                        .policy
                        .enabled_tools_for_device(&t.device_id)
                        .iter()
                        .any(|id| id == AiToolId::Orca.as_str())
                })
            {
                if let Ok(records) = guard.vault.records_for_tool(GLOBAL_TOKEN_VAULT_TOOL) {
                    if let Some(rec) = records.into_iter().find(|r| r.id == tok.id) {
                        if let Ok(secret) =
                            guard
                                .vault
                                .decrypt_secret(&rec.tool_id, &rec.id, &rec.encrypted_secret)
                        {
                            if let Some(raw) = secret.access_token {
                                return Ok(raw);
                            }
                        }
                    }
                }
            }
        }
        let created = create_global_token_locked(&mut guard, "Orca 直连 Token", &[AiToolId::Orca])?;
        Ok(created.token)
    }

    /// 启动后台静默更新任务：应用启动 3 秒后及每 6 小时自动检查并安装/更新上游 `CLIProxyAPI` 核心，
    /// 无需用户在界面手动点击检查更新。
    pub fn spawn_auto_core_updater(&self) {
        let state = self.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            loop {
                if crate::child_process_guard::is_app_shutting_down() {
                    break;
                }
                run_auto_core_update_once(&state).await;
                if crate::child_process_guard::is_app_shutting_down() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(6 * 3600)).await;
            }
        });
    }

    /// Registers or updates an active CTUN peer session's AI tool allowance when the host
    /// accepts a connection or changes live permissions.
    pub fn sync_peer_session_grant(
        &self,
        session_id: &str,
        peer_device_id: &str,
        peer_label: &str,
        ai_share_enabled: bool,
        ai_tools: Option<Vec<String>>,
        default_token_limit: Option<u64>,
    ) -> Result<(), String> {
        let mut guard = self.0.lock().map_err(|_| "AI Share lock unavailable")?;
        guard
            .connected_devices
            .insert(peer_device_id.to_string(), peer_label.to_string());

        if !ai_share_enabled {
            guard
                .peer_grants
                .retain(|_, g| g.session_id != session_id);
            cancel_device_streams(&mut guard, peer_device_id, None);
            return Ok(());
        }

        let explicit_tools: Vec<String> = match ai_tools {
            Some(list) => list
                .into_iter()
                .filter_map(|t| AiToolId::parse(&t).map(|id| id.as_str().to_string()))
                .collect(),
            None => {
                // Default to already-whitelisted & enabled tools for this peer when no explicit
                // list is passed (e.g., auto-accepted same-account owner sessions).
                let snap = guard.policy.snapshot().clone();
                snap.tools
                    .iter()
                    .filter(|(_, tp)| {
                        tp.enabled
                            && tp
                                .devices
                                .get(peer_device_id)
                                .is_some_and(|d| d.whitelisted)
                    })
                    .map(|(k, _)| k.clone())
                    .collect()
            }
        };

        if !explicit_tools.is_empty() {
            guard.policy.apply_peer_consent_tools(
                peer_device_id,
                peer_label,
                &explicit_tools,
                default_token_limit,
            )?;
        }

        // Reuse existing gateway token for `session_id` if present; otherwise mint a new one.
        let existing_tok = guard
            .peer_grants
            .iter()
            .find(|(_, g)| g.session_id == session_id)
            .map(|(k, _)| k.clone());
        let tok = match existing_tok {
            Some(t) => t,
            None => {
                let mut raw = [0u8; 24];
                getrandom::fill(&mut raw)
                    .map_err(|_| "RNG unavailable for peer AI token".to_string())?;
                format!("aixnn_peer_{}", URL_SAFE_NO_PAD.encode(raw))
            }
        };
        guard.peer_grants.insert(
            tok.clone(),
            PeerAiSessionGrant {
                session_id: session_id.to_string(),
                peer_device_id: peer_device_id.to_string(),
                peer_label: peer_label.to_string(),
                gateway_token: tok,
                allowed_tools: explicit_tools,
            },
        );
        Ok(())
    }

    /// Removes a CTUN session's AI grants and aborts any in-flight streams when the session closes.
    pub fn revoke_peer_session(&self, session_id: &str) {
        if let Ok(mut guard) = self.0.lock() {
            let matching_peers: Vec<String> = guard
                .peer_grants
                .values()
                .filter(|g| g.session_id == session_id)
                .map(|g| g.peer_device_id.clone())
                .collect();
            guard
                .peer_grants
                .retain(|_, g| g.session_id != session_id);
            for dev in matching_peers {
                cancel_device_streams(&mut guard, &dev, None);
            }
        }
    }

    /// Builds the `RemoteAiCatalog` returned to the peer over `Control` probe `b"ai-share-catalog-v1"`.
    pub fn build_peer_catalog(
        &self,
        session_id: &str,
        host_device_id: &str,
    ) -> Result<RemoteAiCatalog, String> {
        let mut guard = self.0.lock().map_err(|_| "AI Share lock unavailable")?;
        let Some(grant) = guard
            .peer_grants
            .values()
            .find(|g| g.session_id == session_id)
            .cloned()
        else {
            return Err("AI tool sharing is not enabled for this session".into());
        };
        let policy_snap = guard.policy.snapshot().clone();
        if !policy_snap.global_enabled {
            return Err("Host AI sharing is currently paused".into());
        }

        let mut allowed_tools = Vec::new();
        let mut has_orca = false;
        for tool_id in &grant.allowed_tools {
            let Some(parsed) = AiToolId::parse(tool_id) else {
                continue;
            };
            let Some(tp) = policy_snap.tools.get(tool_id) else {
                continue;
            };
            if !tp.enabled {
                continue;
            }
            let Some(dev) = tp.devices.get(&grant.peer_device_id) else {
                continue;
            };
            if !dev.whitelisted {
                continue;
            }
            if parsed == AiToolId::Orca {
                has_orca = true;
            }
            let (name_zh, name_en) = parsed.display_names();
            let remaining = dev
                .token_limit
                .map(|lim| lim.saturating_sub(dev.total_tokens));
            allowed_tools.push(RemoteAllowedTool {
                id: tool_id.clone(),
                name_zh: name_zh.into(),
                name_en: name_en.into(),
                protocols: parsed
                    .supported_protocols()
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                token_limit: dev.token_limit,
                used_tokens: dev.total_tokens,
                remaining_tokens: remaining,
                reset_period: dev.reset_period,
            });
        }

        Ok(RemoteAiCatalog {
            gateway_label: AI_GATEWAY_FORWARD_LABEL.into(),
            orca_ws_label: has_orca.then(|| AI_GATEWAY_FORWARD_LABEL.into()),
            gateway_token: grant.gateway_token,
            host_device_id: host_device_id.to_string(),
            allowed_tools,
        })
    }
}

/// Ensures `cpa-core` config and credentials stay synced whenever accounts or tools change.
pub fn resync_cpa_if_running(runtime: &mut AiShareRuntime) {
    if runtime.cpa.running_base_url().is_some() {
        let _ = runtime.cpa.start_if_installed(&runtime.vault);
    }
}

/// Helper used by `lib.rs` to normalize user-supplied token limit inputs (default 10,000,000).
pub fn normalize_default_limit(limit: Option<u64>) -> u64 {
    limit.unwrap_or(DEFAULT_DEVICE_TOKEN_LIMIT)
}

fn create_global_token_locked(
    guard: &mut AiShareRuntime,
    label: &str,
    initial_tools: &[AiToolId],
) -> Result<GlobalProxyTokenItem, String> {
    let created = guard.policy.create_global_token(label, initial_tools)?;
    let mut secret = StoredCredentialSecret::default();
    secret.access_token = Some(created.token.clone());
    // 使用唯一 token id 作为记录 ID 与 fingerprint，避免 vault.upsert_account 覆盖其他全局 Token。
    guard.vault.upsert_account(
        VaultAccountRecord {
            id: created.summary.id.clone(),
            tool_id: GLOBAL_TOKEN_VAULT_TOOL.into(),
            label: created.summary.label.clone(),
            email: None,
            account_id: Some(created.summary.device_id.clone()),
            plan_type: None,
            auth_kind: "magic_token".into(),
            fingerprint: created.summary.id.clone(),
            token_preview: format!("{}…", created.summary.prefix),
            expires_at: None,
            can_refresh: false,
            imported_at: created.summary.created_at.clone(),
            last_checked_at: None,
            last_status: Some("active".into()),
            active: true,
            encrypted_secret: String::new(),
        },
        &secret,
    )?;

    let enabled_tools = guard
        .policy
        .enabled_tools_for_device(&created.summary.device_id);
    Ok(GlobalProxyTokenItem {
        id: created.summary.id,
        device_id: created.summary.device_id,
        label: created.summary.label,
        token: created.token,
        prefix: created.summary.prefix,
        created_at: created.summary.created_at,
        last_used_at: created.summary.last_used_at,
        total_tokens: 0,
        enabled_tools,
    })
}

/// 清理旧版 `magic-link-orca` 孤立记录；若从未生成过任何全局 Token（新安装或首次升级），
/// 自动生成一个默认全局 Token 并仅为其开启 Orca 授权，保证开箱即可免装直连且统一受控于设备列表。
fn migrate_and_bootstrap_global_tokens_locked(guard: &mut AiShareRuntime) -> Result<(), String> {
    let old_orca_tokens: Vec<String> = guard
        .policy
        .tokens_for_tool(AiToolId::Orca.as_str())
        .into_iter()
        .filter(|t| t.device_id == LEGACY_ORCA_MAGIC_DEVICE_ID && t.revoked_at.is_none())
        .map(|t| t.id)
        .collect();
    for old_id in old_orca_tokens {
        let _ = guard.policy.revoke_scoped_token(&old_id);
    }
    if guard.policy.remove_device_from_all_tools(LEGACY_ORCA_MAGIC_DEVICE_ID) {
        cancel_device_streams(guard, LEGACY_ORCA_MAGIC_DEVICE_ID, None);
    }
    let _ = guard.vault.remove_account(LEGACY_ORCA_MAGIC_VAULT_TOOL, None);

    let has_global_history = guard
        .policy
        .snapshot()
        .scoped_tokens
        .iter()
        .any(|t| t.tool_id == GLOBAL_TOKEN_SCOPE);
    if !has_global_history {
        let _ = create_global_token_locked(guard, "默认直连 Token", &[AiToolId::Orca])?;
    }
    Ok(())
}

/// 通过内核出站路由探针探测当前主机可用的私有局域网 IPv4（不发包，跨 Windows / macOS / Linux）。
pub fn detect_local_lan_ipv4s() -> Vec<String> {
    let mut ips = Vec::new();
    for probe in ["192.168.0.1:80", "10.0.0.1:80", "172.16.0.1:80", "1.1.1.1:80"] {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(probe).is_ok() {
                if let Ok(std::net::SocketAddr::V4(v4)) = sock.local_addr() {
                    let ip = *v4.ip();
                    if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() {
                        let s = ip.to_string();
                        if !ips.contains(&s) {
                            ips.push(s);
                        }
                    }
                }
            }
        }
    }
    ips
}

/// 读取主机公网 IP（由 device_information 提供，支持 IPv4/IPv6 与后台 WAN 探测缓存）。
pub fn detect_local_public_ips() -> Vec<String> {
    let snap = crate::device_information::snapshot();
    snap.get("public_ips")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim))
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

async fn run_auto_core_update_once(state: &AiShareState) {
    if crate::child_process_guard::is_app_shutting_down() {
        return;
    }
    let (vault, ai_dir, cur_ver, installed, running) = {
        let Ok(mut guard) = state.0.lock() else {
            return;
        };
        let status = guard.cpa.status();
        (
            guard.vault.clone(),
            guard.policy.dir().to_path_buf(),
            status.version,
            status.installed,
            status.running,
        )
    };

    match cpa_core::check_upstream_latest().await {
        Ok((latest, _)) => {
            if crate::child_process_guard::is_app_shutting_down() {
                return;
            }
            let needs_install = !installed
                || cur_ver
                    .as_deref()
                    .map(cpa_core::normalize_ver)
                    != Some(cpa_core::normalize_ver(&latest));
            if needs_install {
                {
                    if let Ok(mut guard) = state.0.lock() {
                        guard.cpa.stop();
                    }
                }
                if let Ok(mut temp_mgr) = CpaCoreManager::new(&ai_dir) {
                    match cpa_core::download_and_install_upstream(&mut temp_mgr, &vault).await {
                        Ok(_) => {
                            // 若下载安装期间主程序已开始退出，立即回收新拉起的进程，防止孤儿残留。
                            if crate::child_process_guard::is_app_shutting_down() {
                                temp_mgr.stop();
                                return;
                            }
                            if let Ok(mut guard) = state.0.lock() {
                                guard.cpa = temp_mgr;
                            }
                        }
                        Err(err) => {
                            if let Ok(mut guard) = state.0.lock() {
                                guard.cpa.record_upstream_check(Some(latest), Some(err));
                            }
                        }
                    }
                }
            } else if let Ok(mut guard) = state.0.lock() {
                guard.cpa.record_upstream_check(Some(latest), None);
                if !running && !crate::child_process_guard::is_app_shutting_down() {
                    let _ = guard.cpa.start_if_installed(&vault);
                }
            }
        }
        Err(err) => {
            if let Ok(mut guard) = state.0.lock() {
                guard.cpa.record_upstream_check(None, Some(err));
            }
        }
    }
}

/// Keeps unused import cleanly referenced when building non-desktop targets.
#[allow(dead_code)]
fn _keep_types_referenced(_: QuotaResetPeriod, _: PathBuf) {}
