//! Shared data transfer objects and domain types for AI Zone token forwarding,
//! local tool discovery, non-destructive account import, and per-device quotas.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Default per-device token quota (10,000,000 / 1000万 tokens) applied when
/// a device is whitelisted or newly approved without an explicit override.
pub const DEFAULT_DEVICE_TOKEN_LIMIT: u64 = 10_000_000;

/// Supported local AI CLI/IDE tools that can be probed and shared over the
/// authenticated CTUN AI gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum AiToolId {
    Orca,
    Claude,
    Codex,
    Kimi,
    Antigravity,
    Deepseek,
    Workbuddy,
    Grokbot,
    Muse,
    Copilot,
    Opencode,
    Codebuddy,
    Zcode,
}

impl AiToolId {
    /// Returns all supported tool IDs in canonical display order so the UI
    /// renders primary tools (orca/claude/codex/kimi/antigravity/deepseek/workbuddy/grokbot/muse)
    /// consistently first.
    pub const ALL: &'static [AiToolId] = &[
        Self::Orca,
        Self::Claude,
        Self::Codex,
        Self::Kimi,
        Self::Antigravity,
        Self::Deepseek,
        Self::Workbuddy,
        Self::Grokbot,
        Self::Muse,
        Self::Copilot,
        Self::Opencode,
        Self::Codebuddy,
        Self::Zcode,
    ];

    /// Parses a canonical tool identifier string into an `AiToolId`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "orca" => Some(Self::Orca),
            "claude" | "claude_code" | "claude-code" => Some(Self::Claude),
            "codex" => Some(Self::Codex),
            "kimi" | "kimi_code" | "kimi-code" => Some(Self::Kimi),
            "antigravity" | "agy" | "gemini" => Some(Self::Antigravity),
            "deepseek" | "dsh" => Some(Self::Deepseek),
            "workbuddy" | "workbuddy_ai" => Some(Self::Workbuddy),
            "grokbot" | "grok" | "xai" => Some(Self::Grokbot),
            "muse" | "mcode" | "muselink" => Some(Self::Muse),
            "copilot" => Some(Self::Copilot),
            "opencode" => Some(Self::Opencode),
            "codebuddy" => Some(Self::Codebuddy),
            "zcode" => Some(Self::Zcode),
            _ => None,
        }
    }

    /// Returns the canonical snake_case identifier used across APIs and policy files.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Orca => "orca",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Kimi => "kimi",
            Self::Antigravity => "antigravity",
            Self::Deepseek => "deepseek",
            Self::Workbuddy => "workbuddy",
            Self::Grokbot => "grokbot",
            Self::Muse => "muse",
            Self::Copilot => "copilot",
            Self::Opencode => "opencode",
            Self::Codebuddy => "codebuddy",
            Self::Zcode => "zcode",
        }
    }

    /// Returns bilingual `(zh, en)` display names for UI rendering and audit logs.
    pub fn display_names(self) -> (&'static str, &'static str) {
        match self {
            Self::Orca => ("Orca", "Orca"),
            Self::Claude => ("Claude Code / Desktop", "Claude Code / Desktop"),
            Self::Codex => ("Codex", "Codex"),
            Self::Kimi => ("Kimi Code", "Kimi Code"),
            Self::Antigravity => ("Antigravity (Gemini)", "Antigravity (Gemini)"),
            Self::Deepseek => ("DeepSeek", "DeepSeek"),
            Self::Workbuddy => ("WorkBuddy", "WorkBuddy"),
            Self::Grokbot => ("Grok / Grokbot", "Grok / Grokbot"),
            Self::Muse => ("Muse / MuseLink", "Muse / MuseLink"),
            Self::Copilot => ("GitHub Copilot", "GitHub Copilot"),
            Self::Opencode => ("OpenCode", "OpenCode"),
            Self::Codebuddy => ("CodeBuddy", "CodeBuddy"),
            Self::Zcode => ("ZCode", "ZCode"),
        }
    }

    /// Returns the supported forwarding protocol tags exposed to clients.
    pub fn supported_protocols(self) -> &'static [&'static str] {
        match self {
            Self::Orca => &["ws", "openai", "mcp"],
            Self::Claude => &["anthropic", "openai"],
            Self::Codex => &["openai", "responses"],
            Self::Kimi => &["openai", "anthropic"],
            Self::Antigravity => &["gemini", "openai", "acp"],
            Self::Deepseek => &["openai", "anthropic"],
            Self::Workbuddy => &["openai"],
            Self::Grokbot => &["openai", "responses"],
            Self::Muse => &["openai", "anthropic"],
            Self::Copilot => &["openai"],
            Self::Opencode => &["openai", "anthropic"],
            Self::Codebuddy => &["openai"],
            Self::Zcode => &["openai"],
        }
    }
}

/// Token counting reset window per device/tool policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaResetPeriod {
    /// Resets `input_tokens`, `output_tokens`, and `total_tokens` at UTC midnight.
    #[default]
    Daily,
    /// Accumulates continuously until manually cleared by the host owner.
    Cumulative,
}

/// Redacted summary of a local logged-in account discovered on disk/keychain.
/// Never carries raw access/refresh tokens across the IPC boundary.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DetectedLocalAccount {
    pub tool_id: String,
    pub label: String,
    pub email: Option<String>,
    pub account_id: Option<String>,
    pub plan_type: Option<String>,
    pub source_hint: String,
    pub fingerprint: String,
    pub auth_kind: String,
    pub expires_at: Option<i64>,
    pub can_refresh: bool,
}

/// Redacted summary of an imported credential stored inside the local encrypted vault.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportedAccountSummary {
    pub id: String,
    pub tool_id: String,
    pub label: String,
    pub email: Option<String>,
    pub account_id: Option<String>,
    pub plan_type: Option<String>,
    pub auth_kind: String,
    pub fingerprint: String,
    pub token_preview: String,
    pub expires_at: Option<i64>,
    pub can_refresh: bool,
    pub imported_at: String,
    pub last_checked_at: Option<String>,
    pub last_status: Option<String>,
    pub active: bool,
}

/// Per-device whitelist entry and token counter (count-only, zero billing).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceToolQuotaPolicy {
    pub device_id: String,
    pub device_name: String,
    pub whitelisted: bool,
    /// `None` means unlimited; defaults to `Some(DEFAULT_DEVICE_TOKEN_LIMIT)` (10,000,000).
    pub token_limit: Option<u64>,
    #[serde(default)]
    pub reset_period: QuotaResetPeriod,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub total_tokens: u64,
    #[serde(default)]
    pub last_reset_day: String,
    #[serde(default)]
    pub last_used_at: Option<String>,
    #[serde(default)]
    pub connected: bool,
    #[serde(default)]
    pub active_streams: usize,
}

/// Safe metadata for a per-tool Scoped Proxy Token (never exposes raw secret after creation).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScopedProxyTokenSummary {
    pub id: String,
    pub tool_id: String,
    pub device_id: String,
    pub device_name: String,
    pub label: String,
    pub prefix: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
}

/// Returned once when a Scoped Proxy Token is created so the user can copy it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScopedProxyTokenCreated {
    pub summary: ScopedProxyTokenSummary,
    pub token: String,
}

/// Installed AI tool card model returned to the UI. Only installed tools are listed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstalledAiTool {
    pub id: String,
    pub name_zh: String,
    pub name_en: String,
    pub installed: bool,
    pub version: Option<String>,
    pub executable_path: Option<String>,
    pub config_dir: Option<String>,
    /// Always defaults to `false` until explicitly toggled on by the host user.
    pub enabled: bool,
    pub protocols: Vec<String>,
    pub detected_login: Option<DetectedLocalAccount>,
    pub imported_accounts: Vec<ImportedAccountSummary>,
    pub devices: Vec<DeviceToolQuotaPolicy>,
    pub scoped_tokens: Vec<ScopedProxyTokenSummary>,
    pub total_tokens_forwarded: u64,
    pub whitelisted_count: usize,
    pub active_device_count: usize,
}

/// Status of the optional upstream-updatable `cli-proxy-api` engine.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CliProxyCoreStatus {
    pub installed: bool,
    pub running: bool,
    pub version: Option<String>,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub listen_addr: Option<String>,
    pub binary_path: Option<String>,
    pub last_error: Option<String>,
}

/// Global token summary returned to the UI so every clientless token is visible in
/// the top External Magic Links list AND manageable as a first-class device per tool.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GlobalProxyTokenItem {
    pub id: String,
    pub device_id: String,
    pub label: String,
    pub token: String,
    pub prefix: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub total_tokens: u64,
    pub enabled_tools: Vec<String>,
}

/// Complete AI Zone state returned to the desktop UI.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AiShareStateSnapshot {
    pub global_enabled: bool,
    pub gateway_addr: Option<String>,
    pub gateway_port: Option<u16>,
    pub default_token_limit: u64,
    pub total_tokens_forwarded: u64,
    /// Non-AIxNN direct clients can authenticate against Orca WS via `?token=<orca_magic_token>`.
    /// Derived from the first Orca-authorized global token so Orca never maintains a separate token.
    pub orca_magic_token: Option<String>,
    /// Unified global tokens shown in the top Magic Links drawer and usable as devices per tool.
    #[serde(default)]
    pub global_tokens: Vec<GlobalProxyTokenItem>,
    /// Private LAN IPv4 addresses detected on this host for direct client magic links.
    pub lan_ips: Vec<String>,
    /// Public/external IP addresses detected on this host for external magic links.
    pub public_ips: Vec<String>,
    pub tools: Vec<InstalledAiTool>,
    pub core_status: CliProxyCoreStatus,
}

/// Remote tool entry returned by the host over CTUN `ai-share-catalog-v1` control probe.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteAllowedTool {
    pub id: String,
    pub name_zh: String,
    pub name_en: String,
    pub protocols: Vec<String>,
    pub token_limit: Option<u64>,
    pub used_tokens: u64,
    pub remaining_tokens: Option<u64>,
    pub reset_period: QuotaResetPeriod,
}

/// Catalog returned to a peer device over an authorized `ai_share` CTUN session.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteAiCatalog {
    pub gateway_label: String,
    pub orca_ws_label: Option<String>,
    pub gateway_token: String,
    pub host_device_id: String,
    pub allowed_tools: Vec<RemoteAllowedTool>,
}

/// Handle for a consumer-side local loopback AI proxy bound to a remote CTUN session.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteAiProxyHandle {
    pub id: String,
    pub ctun_id: String,
    pub device_id: String,
    pub listen_addr: String,
    pub local_port: u16,
    pub openai_base_url: String,
    pub anthropic_base_url: String,
    pub gemini_base_url: String,
    pub orca_ws_url: Option<String>,
    pub allowed_tools: Vec<RemoteAllowedTool>,
}

/// Result of testing connectivity for an imported local account.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountTestResult {
    pub ok: bool,
    pub status: String,
    pub detail: String,
}

// ── Tauri IPC Nested Request DTOs (exact snake_case matching verify-desktop-request-dtos.mjs) ──

#[derive(Clone, Debug, Deserialize)]
pub struct AiShareToolToggleRequest {
    pub tool_id: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AiShareDevicePolicyRequest {
    pub tool_id: String,
    pub device_id: String,
    pub device_name: String,
    pub whitelisted: bool,
    pub token_limit: Option<u64>,
    pub reset_period: QuotaResetPeriod,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AiShareDeviceTargetRequest {
    pub tool_id: String,
    pub device_id: String,
    #[serde(default)]
    pub close_device_session: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AiShareScopedTokenRequest {
    pub tool_id: String,
    pub device_id: String,
    pub device_name: String,
    pub label: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AiShareRemoteProxyStartRequest {
    pub ctun_id: String,
    pub device_id: String,
    pub local_port: Option<u16>,
}

/// Internal per-session peer authorization entry linking a CTUN `device.connect`
/// session to its peer identity, gateway token, and allowed AI tool subset.
#[derive(Clone, Debug)]
pub struct PeerAiSessionGrant {
    pub session_id: String,
    pub peer_device_id: String,
    pub peer_label: String,
    pub gateway_token: String,
    pub allowed_tools: Vec<String>,
}

/// Helper map for fast runtime lookup of active peer sessions by gateway token.
pub type PeerGrantByToken = HashMap<String, PeerAiSessionGrant>;
