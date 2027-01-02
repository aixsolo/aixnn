//! Persistent AI tool sharing policies, per-device whitelists, token counters,
//! and SHA-256-hashed Scoped Proxy Tokens.
//!
//! Design invariants:
//! - Every AI tool defaults to `enabled = false` (off until explicitly shared).
//! - Every newly whitelisted device defaults to `token_limit = Some(10_000_000)` (1000万 tokens)
//!   with `QuotaResetPeriod::Daily` (and supports custom values or unlimited `None`).
//! - Only token counts are tracked (no pricing/billing).
//! - Scoped Proxy Tokens are stored exclusively as `sha256` hex digests + short prefixes.

use crate::ai_share::types::{
    AiToolId, DeviceToolQuotaPolicy, QuotaResetPeriod, ScopedProxyTokenCreated,
    ScopedProxyTokenSummary, DEFAULT_DEVICE_TOKEN_LIMIT,
};
use crate::ai_share::vault::{ensure_private_dir, write_private_bytes};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

const POLICY_FILE_NAME: &str = "ai-share-policy.json";

/// Scope sentinel indicating a unified Global Token that can be attached to any tool's
/// device whitelist so one remarked token governs both clientless APIs and Orca WS access.
pub const GLOBAL_TOKEN_SCOPE: &str = "*";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ToolSharePolicy {
    /// Default OFF (`false`) — user must explicitly flip on per installed tool.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub devices: HashMap<String, DeviceToolQuotaPolicy>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScopedProxyTokenRecord {
    pub id: String,
    pub tool_id: String,
    pub device_id: String,
    pub device_name: String,
    pub label: String,
    pub prefix: String,
    pub token_hash: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
}

impl ScopedProxyTokenRecord {
    pub fn summary(&self) -> ScopedProxyTokenSummary {
        ScopedProxyTokenSummary {
            id: self.id.clone(),
            tool_id: self.tool_id.clone(),
            device_id: self.device_id.clone(),
            device_name: self.device_name.clone(),
            label: self.label.clone(),
            prefix: self.prefix.clone(),
            created_at: self.created_at.clone(),
            last_used_at: self.last_used_at.clone(),
            revoked_at: self.revoked_at.clone(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistentAiPolicy {
    pub version: u32,
    #[serde(default = "default_true")]
    pub global_enabled: bool,
    #[serde(default = "default_limit")]
    pub default_token_limit: u64,
    #[serde(default)]
    pub tools: HashMap<String, ToolSharePolicy>,
    #[serde(default)]
    pub scoped_tokens: Vec<ScopedProxyTokenRecord>,
}

fn default_true() -> bool {
    true
}

fn default_limit() -> u64 {
    DEFAULT_DEVICE_TOKEN_LIMIT
}

impl Default for PersistentAiPolicy {
    fn default() -> Self {
        Self {
            version: 1,
            global_enabled: true,
            default_token_limit: DEFAULT_DEVICE_TOKEN_LIMIT,
            tools: HashMap::new(),
            scoped_tokens: Vec::new(),
        }
    }
}

/// Authorization decision returned before dispatching an upstream AI request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorizeOutcome {
    Allowed { remaining_tokens: Option<u64> },
    Denied(String),
    QuotaExceeded { limit: u64, used: u64 },
}

/// Manages persistent AI sharing policy and enforces per-device quotas & whitelists.
pub struct AiPolicyStore {
    dir: PathBuf,
    path: PathBuf,
    policy: PersistentAiPolicy,
}

impl AiPolicyStore {
    /// Loads `ai-share-policy.json` from `dir` or initializes clean defaults.
    pub fn load_or_init(dir: PathBuf) -> Result<Self, String> {
        ensure_private_dir(&dir)?;
        let path = dir.join(POLICY_FILE_NAME);
        let mut policy = if path.is_file() {
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("Failed to read AI share policy: {e}"))?;
            if raw.trim().is_empty() {
                PersistentAiPolicy::default()
            } else {
                serde_json::from_str(&raw)
                    .map_err(|e| format!("Corrupt AI share policy JSON: {e}"))?
            }
        } else {
            PersistentAiPolicy::default()
        };
        roll_daily_resets(&mut policy, &today_utc());
        Ok(Self { dir, path, policy })
    }

    pub fn snapshot(&mut self) -> &PersistentAiPolicy {
        let today = today_utc();
        if roll_daily_resets(&mut self.policy, &today) {
            let _ = self.save();
        }
        &self.policy
    }

    fn save(&self) -> Result<(), String> {
        ensure_private_dir(&self.dir)?;
        let bytes = serde_json::to_vec_pretty(&self.policy)
            .map_err(|e| format!("Failed to serialize AI policy: {e}"))?;
        write_private_bytes(&self.path, &bytes)
    }

    pub fn set_global_enabled(&mut self, enabled: bool) -> Result<(), String> {
        self.policy.global_enabled = enabled;
        self.save()
    }

    pub fn set_tool_enabled(&mut self, tool_id: AiToolId, enabled: bool) -> Result<(), String> {
        let entry = self
            .policy
            .tools
            .entry(tool_id.as_str().to_string())
            .or_default();
        entry.enabled = enabled;
        self.save()
    }

    pub fn is_tool_enabled(&self, tool_id: &str) -> bool {
        self.policy.global_enabled
            && self
                .policy
                .tools
                .get(tool_id)
                .is_some_and(|t| t.enabled)
    }

    /// Upserts a device whitelist & quota rule for a specific AI tool.
    pub fn upsert_device_policy(
        &mut self,
        tool_id: AiToolId,
        device_id: &str,
        device_name: &str,
        whitelisted: bool,
        token_limit: Option<u64>,
        reset_period: QuotaResetPeriod,
    ) -> Result<DeviceToolQuotaPolicy, String> {
        let today = today_utc();
        let tool = self
            .policy
            .tools
            .entry(tool_id.as_str().to_string())
            .or_default();
        let row = tool
            .devices
            .entry(device_id.to_string())
            .or_insert_with(|| DeviceToolQuotaPolicy {
                device_id: device_id.to_string(),
                device_name: device_name.to_string(),
                whitelisted,
                token_limit: Some(self.policy.default_token_limit),
                reset_period,
                input_tokens: 0,
                output_tokens: 0,
                total_tokens: 0,
                last_reset_day: today.clone(),
                last_used_at: None,
                connected: false,
                active_streams: 0,
            });
        if !device_name.trim().is_empty() {
            row.device_name = device_name.trim().to_string();
        }
        row.whitelisted = whitelisted;
        row.token_limit = token_limit;
        row.reset_period = reset_period;
        if row.last_reset_day.is_empty() {
            row.last_reset_day = today;
        }
        let cloned = row.clone();
        self.save()?;
        Ok(cloned)
    }

    /// Automatically ensures a newly approved peer device is whitelisted for the selected
    /// AI tools during `accept_device_connection` / live permission update.
    pub fn apply_peer_consent_tools(
        &mut self,
        device_id: &str,
        device_name: &str,
        allowed_tools: &[String],
        default_limit: Option<u64>,
    ) -> Result<(), String> {
        let today = today_utc();
        let limit = Some(default_limit.unwrap_or(self.policy.default_token_limit));
        for tool_raw in allowed_tools {
            let Some(tool_id) = AiToolId::parse(tool_raw) else {
                continue;
            };
            let tool = self
                .policy
                .tools
                .entry(tool_id.as_str().to_string())
                .or_default();
            // Only grant consent for tools that exist in policy; keep existing quota if customized.
            let row = tool
                .devices
                .entry(device_id.to_string())
                .or_insert_with(|| DeviceToolQuotaPolicy {
                    device_id: device_id.to_string(),
                    device_name: device_name.to_string(),
                    whitelisted: true,
                    token_limit: limit,
                    reset_period: QuotaResetPeriod::Daily,
                    input_tokens: 0,
                    output_tokens: 0,
                    total_tokens: 0,
                    last_reset_day: today.clone(),
                    last_used_at: None,
                    connected: true,
                    active_streams: 0,
                });
            row.whitelisted = true;
            if !device_name.trim().is_empty() {
                row.device_name = device_name.trim().to_string();
            }
        }
        self.save()
    }

    /// Clears token counters for a device on a given tool without changing its whitelist state.
    pub fn reset_device_usage(&mut self, tool_id: AiToolId, device_id: &str) -> Result<(), String> {
        if let Some(tool) = self.policy.tools.get_mut(tool_id.as_str()) {
            if let Some(row) = tool.devices.get_mut(device_id) {
                row.input_tokens = 0;
                row.output_tokens = 0;
                row.total_tokens = 0;
                row.last_reset_day = today_utc();
                self.save()?;
            }
        }
        Ok(())
    }

    /// Removes `device_id` from `tool_id` whitelist and revokes any scoped proxy tokens for that pair.
    pub fn disconnect_device_tool(
        &mut self,
        tool_id: AiToolId,
        device_id: &str,
    ) -> Result<(), String> {
        if let Some(tool) = self.policy.tools.get_mut(tool_id.as_str()) {
            if let Some(row) = tool.devices.get_mut(device_id) {
                row.whitelisted = false;
            }
        }
        let now = Utc::now().to_rfc3339();
        for tok in &mut self.policy.scoped_tokens {
            if tok.tool_id == tool_id.as_str()
                && tok.device_id == device_id
                && tok.revoked_at.is_none()
            {
                tok.revoked_at = Some(now.clone());
            }
        }
        self.save()
    }

    /// Checks whether `device_id` is currently authorized and within its token budget for `tool_id`.
    pub fn authorize_request(&mut self, tool_id: &str, device_id: &str) -> AuthorizeOutcome {
        if !self.policy.global_enabled {
            return AuthorizeOutcome::Denied("AI sharing is globally paused".into());
        }
        let today = today_utc();
        let rolled = roll_daily_resets(&mut self.policy, &today);
        if rolled {
            let _ = self.save();
        }
        let Some(tool) = self.policy.tools.get(tool_id) else {
            return AuthorizeOutcome::Denied(format!("AI tool `{tool_id}` sharing is disabled"));
        };
        if !tool.enabled {
            return AuthorizeOutcome::Denied(format!("AI tool `{tool_id}` sharing is disabled"));
        }
        let Some(device) = tool.devices.get(device_id) else {
            return AuthorizeOutcome::Denied(format!(
                "Device `{device_id}` is not whitelisted for `{tool_id}`"
            ));
        };
        if !device.whitelisted {
            return AuthorizeOutcome::Denied(format!(
                "Device `{device_id}` is not whitelisted for `{tool_id}`"
            ));
        }
        if let Some(limit) = device.token_limit {
            if device.total_tokens >= limit {
                return AuthorizeOutcome::QuotaExceeded {
                    limit,
                    used: device.total_tokens,
                };
            }
            return AuthorizeOutcome::Allowed {
                remaining_tokens: Some(limit.saturating_sub(device.total_tokens)),
            };
        }
        AuthorizeOutcome::Allowed {
            remaining_tokens: None,
        }
    }

    /// Records observed input/output/total tokens for `(tool_id, device_id)`.
    pub fn record_usage(
        &mut self,
        tool_id: &str,
        device_id: &str,
        input_tokens: u64,
        output_tokens: u64,
        total_tokens: u64,
    ) -> Result<(), String> {
        let today = today_utc();
        roll_daily_resets(&mut self.policy, &today);
        let tool = self
            .policy
            .tools
            .entry(tool_id.to_string())
            .or_default();
        if let Some(row) = tool.devices.get_mut(device_id) {
            row.input_tokens = row.input_tokens.saturating_add(input_tokens);
            row.output_tokens = row.output_tokens.saturating_add(output_tokens);
            let added = if total_tokens > 0 {
                total_tokens
            } else {
                input_tokens.saturating_add(output_tokens)
            };
            row.total_tokens = row.total_tokens.saturating_add(added);
            row.last_used_at = Some(Utc::now().to_rfc3339());
            self.save()?;
        }
        Ok(())
    }

    /// Issues a new per-tool Scoped Proxy Token (for Orca / Muse / Grokbot / LAN direct clients).
    /// Automatically ensures the bound device is whitelisted with the default 10M limit if absent.
    pub fn create_scoped_token(
        &mut self,
        tool_id: AiToolId,
        device_id: &str,
        device_name: &str,
        label: &str,
    ) -> Result<ScopedProxyTokenCreated, String> {
        let mut raw_bytes = [0u8; 24];
        getrandom::fill(&mut raw_bytes)
            .map_err(|_| "RNG unavailable for AI proxy token".to_string())?;
        let raw_token = format!("aixnn_ai_{}", URL_SAFE_NO_PAD.encode(raw_bytes));
        let prefix = raw_token.chars().take(16).collect::<String>();
        let token_hash = hash_token(&raw_token);
        let id = format!(
            "aitok-{}",
            &token_hash[..12]
        );
        let record = ScopedProxyTokenRecord {
            id,
            tool_id: tool_id.as_str().to_string(),
            device_id: device_id.to_string(),
            device_name: device_name.to_string(),
            label: if label.trim().is_empty() {
                format!("{} · {}", tool_id.as_str(), device_name)
            } else {
                label.trim().to_string()
            },
            prefix,
            token_hash,
            created_at: Utc::now().to_rfc3339(),
            last_used_at: None,
            revoked_at: None,
        };
        let summary = record.summary();
        self.policy.scoped_tokens.push(record);
        // Ensure device exists on whitelist (keeping existing limit if already configured).
        let already = self
            .policy
            .tools
            .get(tool_id.as_str())
            .and_then(|t| t.devices.get(device_id))
            .is_some();
        if !already {
            let default_limit = Some(self.policy.default_token_limit);
            self.upsert_device_policy(
                tool_id,
                device_id,
                device_name,
                true,
                default_limit,
                QuotaResetPeriod::Daily,
            )?;
        } else {
            self.save()?;
        }
        Ok(ScopedProxyTokenCreated {
            summary,
            token: raw_token,
        })
    }

    /// Issues a unified Global Proxy Token (`tool_id = "*"`) whose virtual device ID equals
    /// `id` (`aitok-...`), allowing per-tool whitelisting and 10M quotas across every AI tool.
    pub fn create_global_token(
        &mut self,
        label: &str,
        initial_tools: &[AiToolId],
    ) -> Result<ScopedProxyTokenCreated, String> {
        let mut raw_bytes = [0u8; 24];
        getrandom::fill(&mut raw_bytes)
            .map_err(|_| "RNG unavailable for global AI token".to_string())?;
        let raw_token = format!("aixnn_ai_{}", URL_SAFE_NO_PAD.encode(raw_bytes));
        let prefix = raw_token.chars().take(16).collect::<String>();
        let token_hash = hash_token(&raw_token);
        let id = format!("aitok-{}", &token_hash[..12]);
        let clean_label = if label.trim().is_empty() {
            format!("Token {}", &token_hash[..6])
        } else {
            label.trim().to_string()
        };
        let record = ScopedProxyTokenRecord {
            id: id.clone(),
            tool_id: GLOBAL_TOKEN_SCOPE.to_string(),
            device_id: id.clone(),
            device_name: clean_label.clone(),
            label: clean_label.clone(),
            prefix,
            token_hash,
            created_at: Utc::now().to_rfc3339(),
            last_used_at: None,
            revoked_at: None,
        };
        let summary = record.summary();
        self.policy.scoped_tokens.push(record);
        let default_limit = Some(self.policy.default_token_limit);
        for tool_id in initial_tools {
            self.upsert_device_policy(
                *tool_id,
                &id,
                &clean_label,
                true,
                default_limit,
                QuotaResetPeriod::Daily,
            )?;
        }
        if initial_tools.is_empty() {
            self.save()?;
        }
        Ok(ScopedProxyTokenCreated {
            summary,
            token: raw_token,
        })
    }

    /// Revokes a Global Proxy Token and removes its virtual device entry from all tools so
    /// the revoked token no longer clutters tool device lists.
    pub fn revoke_global_token(&mut self, token_id: &str) -> Result<bool, String> {
        let mut changed = false;
        let now = Utc::now().to_rfc3339();
        for tok in &mut self.policy.scoped_tokens {
            if tok.id == token_id && tok.tool_id == GLOBAL_TOKEN_SCOPE && tok.revoked_at.is_none() {
                tok.revoked_at = Some(now.clone());
                changed = true;
            }
        }
        if self.remove_device_from_all_tools(token_id) {
            changed = true;
        }
        if changed {
            self.save()?;
        }
        Ok(changed)
    }

    /// Removes a device/virtual-token ID from every tool's persisted policy map (used for
    /// revoking global tokens and migrating away legacy `magic-link-orca` rows).
    pub fn remove_device_from_all_tools(&mut self, device_id: &str) -> bool {
        let mut removed = false;
        for tool in self.policy.tools.values_mut() {
            if tool.devices.remove(device_id).is_some() {
                removed = true;
            }
        }
        removed
    }

    /// Returns all active (non-revoked) Global Proxy Tokens (`tool_id == "*"`), newest first.
    pub fn active_global_tokens(&self) -> Vec<ScopedProxyTokenRecord> {
        let mut items: Vec<ScopedProxyTokenRecord> = self
            .policy
            .scoped_tokens
            .iter()
            .filter(|t| t.tool_id == GLOBAL_TOKEN_SCOPE && t.revoked_at.is_none())
            .cloned()
            .collect();
        items.reverse();
        items
    }

    /// Resolves the first enabled non-Orca API tool that whitelists `device_id` when a clientless
    /// request hits generic `/v1/*` without specifying an explicit model or tool header.
    pub fn find_first_enabled_api_tool_for_device(&self, device_id: &str) -> Option<String> {
        if !self.policy.global_enabled {
            return None;
        }
        for tool_id in AiToolId::ALL {
            if *tool_id == AiToolId::Orca {
                continue;
            }
            let key = tool_id.as_str();
            if let Some(tp) = self.policy.tools.get(key) {
                if tp.enabled && tp.devices.get(device_id).is_some_and(|d| d.whitelisted) {
                    return Some(key.to_string());
                }
            }
        }
        None
    }

    /// Computes total tokens consumed by `device_id` (or global token ID) across all tools.
    pub fn total_tokens_for_device(&self, device_id: &str) -> u64 {
        self.policy
            .tools
            .values()
            .filter_map(|tp| tp.devices.get(device_id))
            .map(|d| d.total_tokens)
            .sum()
    }

    /// Lists tool IDs where `device_id` (or global token ID) is currently whitelisted.
    pub fn enabled_tools_for_device(&self, device_id: &str) -> Vec<String> {
        AiToolId::ALL
            .iter()
            .filter_map(|tool_id| {
                let key = tool_id.as_str();
                let whitelisted = self
                    .policy
                    .tools
                    .get(key)
                    .and_then(|tp| tp.devices.get(device_id))
                    .is_some_and(|d| d.whitelisted);
                whitelisted.then(|| key.to_string())
            })
            .collect()
    }

    /// Revokes an active Scoped Proxy Token.
    pub fn revoke_scoped_token(&mut self, token_id: &str) -> Result<bool, String> {
        let mut changed = false;
        let now = Utc::now().to_rfc3339();
        for tok in &mut self.policy.scoped_tokens {
            if tok.id == token_id && tok.revoked_at.is_none() {
                tok.revoked_at = Some(now.clone());
                changed = true;
            }
        }
        if changed {
            self.save()?;
        }
        Ok(changed)
    }

    /// Resolves a presented Scoped Proxy Token (`aixnn_ai_...`) via constant-time hash comparison.
    pub fn resolve_scoped_token(&mut self, bearer: &str) -> Option<(String, String, String)> {
        let presented_hash = hash_token(bearer.trim());
        let now = Utc::now().to_rfc3339();
        let mut matched: Option<(String, String, String)> = None;
        for tok in &mut self.policy.scoped_tokens {
            if tok.revoked_at.is_none() && constant_time_eq(&tok.token_hash, &presented_hash) {
                tok.last_used_at = Some(now.clone());
                matched = Some((
                    tok.tool_id.clone(),
                    tok.device_id.clone(),
                    tok.device_name.clone(),
                ));
                break;
            }
        }
        if matched.is_some() {
            let _ = self.save();
        }
        matched
    }

    pub fn tokens_for_tool(&self, tool_id: &str) -> Vec<ScopedProxyTokenSummary> {
        self.policy
            .scoped_tokens
            .iter()
            .filter(|t| t.tool_id == tool_id)
            .map(ScopedProxyTokenRecord::summary)
            .collect()
    }

    pub fn device_policies_for_tool(&self, tool_id: &str) -> Vec<DeviceToolQuotaPolicy> {
        self.policy
            .tools
            .get(tool_id)
            .map(|t| t.devices.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn total_tokens_for_tool(&self, tool_id: &str) -> u64 {
        self.policy
            .tools
            .get(tool_id)
            .map(|t| t.devices.values().map(|d| d.total_tokens).sum())
            .unwrap_or(0)
    }

    pub fn total_tokens_all(&self) -> u64 {
        self.policy
            .tools
            .values()
            .flat_map(|t| t.devices.values())
            .map(|d| d.total_tokens)
            .sum()
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

fn today_utc() -> String {
    Utc::now().format("%Y-%m-%d").to_string()
}

fn roll_daily_resets(policy: &mut PersistentAiPolicy, today: &str) -> bool {
    let mut changed = false;
    for tool in policy.tools.values_mut() {
        for device in tool.devices.values_mut() {
            if device.reset_period == QuotaResetPeriod::Daily && device.last_reset_day != today {
                device.input_tokens = 0;
                device.output_tokens = 0;
                device.total_tokens = 0;
                device.last_reset_day = today.to_string();
                changed = true;
            }
        }
    }
    changed
}

fn hash_token(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_off_ten_million_limit_and_disconnect_enforcement() {
        let dir = std::env::temp_dir().join(format!("aixnn-policy-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = AiPolicyStore::load_or_init(dir.clone()).unwrap();

        // Tool defaults to OFF.
        assert!(!store.is_tool_enabled("claude"));
        assert!(matches!(
            store.authorize_request("claude", "111222333444"),
            AuthorizeOutcome::Denied(_)
        ));

        store.set_tool_enabled(AiToolId::Claude, true).unwrap();
        let row = store
            .upsert_device_policy(
                AiToolId::Claude,
                "111222333444",
                "Dev B",
                true,
                Some(DEFAULT_DEVICE_TOKEN_LIMIT),
                QuotaResetPeriod::Daily,
            )
            .unwrap();
        assert_eq!(row.token_limit, Some(10_000_000));

        assert_eq!(
            store.authorize_request("claude", "111222333444"),
            AuthorizeOutcome::Allowed {
                remaining_tokens: Some(10_000_000)
            }
        );

        store
            .record_usage("claude", "111222333444", 6_000_000, 4_000_000, 10_000_000)
            .unwrap();
        assert_eq!(
            store.authorize_request("claude", "111222333444"),
            AuthorizeOutcome::QuotaExceeded {
                limit: 10_000_000,
                used: 10_000_000
            }
        );

        // Reset clears usage; disconnect revokes whitelist + scoped tokens.
        store.reset_device_usage(AiToolId::Claude, "111222333444").unwrap();
        let tok = store
            .create_scoped_token(AiToolId::Claude, "111222333444", "Dev B", "cli")
            .unwrap();
        assert!(store.resolve_scoped_token(&tok.token).is_some());
        store
            .disconnect_device_tool(AiToolId::Claude, "111222333444")
            .unwrap();
        assert!(store.resolve_scoped_token(&tok.token).is_none());
        assert!(matches!(
            store.authorize_request("claude", "111222333444"),
            AuthorizeOutcome::Denied(_)
        ));

        // Unified Global Token: acts as virtual device across multiple tools independently.
        let gtok = store
            .create_global_token("Phone Orca", &[AiToolId::Orca])
            .unwrap();
        assert_eq!(gtok.summary.tool_id, GLOBAL_TOKEN_SCOPE);
        assert_eq!(
            store.resolve_scoped_token(&gtok.token),
            Some((
                GLOBAL_TOKEN_SCOPE.to_string(),
                gtok.summary.id.clone(),
                "Phone Orca".to_string()
            ))
        );
        // Allowed on Orca when enabled, denied on Claude until whitelisted.
        store.set_tool_enabled(AiToolId::Orca, true).unwrap();
        assert_eq!(
            store.authorize_request("orca", &gtok.summary.id),
            AuthorizeOutcome::Allowed {
                remaining_tokens: Some(10_000_000)
            }
        );
        assert!(matches!(
            store.authorize_request("claude", &gtok.summary.id),
            AuthorizeOutcome::Denied(_)
        ));
        store
            .upsert_device_policy(
                AiToolId::Claude,
                &gtok.summary.id,
                "Phone Orca",
                true,
                Some(DEFAULT_DEVICE_TOKEN_LIMIT),
                QuotaResetPeriod::Daily,
            )
            .unwrap();
        assert_eq!(
            store.enabled_tools_for_device(&gtok.summary.id),
            vec!["orca".to_string(), "claude".to_string()]
        );
        assert_eq!(
            store.find_first_enabled_api_tool_for_device(&gtok.summary.id),
            Some("claude".to_string())
        );
        // Revoking removes virtual device across all tools and invalidates bearer lookup.
        assert!(store.revoke_global_token(&gtok.summary.id).unwrap());
        assert!(store.resolve_scoped_token(&gtok.token).is_none());
        assert!(store.enabled_tools_for_device(&gtok.summary.id).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
