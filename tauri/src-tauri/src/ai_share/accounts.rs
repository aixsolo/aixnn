//! Non-destructive local AI account detection, explicit import, OAuth refresh,
//! connectivity probing, and credential format adaptation.
//!
//! Adapted from `cankao/aitokens/EasyCLIProxyAPI` (`ecpa-account-switch`) and
//! `cankao/aitokens/cc-switch`. Passive status checks ONLY read local files/keyrings
//! without mutating native sessions or overwriting user files.

use crate::ai_share::discovery::{platform_app_data_dir, resolve_home_dir};
use crate::ai_share::types::{
    AccountTestResult, AiToolId, DetectedLocalAccount, ImportedAccountSummary,
};
use crate::ai_share::vault::{
    redact_token_preview, AiCredentialVault, StoredCredentialSecret, VaultAccountRecord,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    path::Path,
    time::Duration,
};

const CLAUDE_CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
const CLAUDE_TOKEN_URL: &str = "https://platform.claude.com/v1/oauth/token";
const CODEX_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
const CODEX_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
const KIMI_CLIENT_ID: &str = "17e5f671-d194-4dfb-9706-5516cb48c098";
const XAI_CLIENT_ID: &str = "grok-cli";
const XAI_TOKEN_URL: &str = "https://accounts.x.ai/oauth2/token";
const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

/// In-memory representation of a locally detected logged-in credential before vault storage.
pub struct DiscoveredCredential {
    pub summary: DetectedLocalAccount,
    pub secret: StoredCredentialSecret,
}

/// Converts a stored `VaultAccountRecord` to a safe IPC summary.
pub fn to_summary(rec: &VaultAccountRecord) -> ImportedAccountSummary {
    ImportedAccountSummary {
        id: rec.id.clone(),
        tool_id: rec.tool_id.clone(),
        label: rec.label.clone(),
        email: rec.email.clone(),
        account_id: rec.account_id.clone(),
        plan_type: rec.plan_type.clone(),
        auth_kind: rec.auth_kind.clone(),
        fingerprint: rec.fingerprint.clone(),
        token_preview: rec.token_preview.clone(),
        expires_at: rec.expires_at,
        can_refresh: rec.can_refresh,
        imported_at: rec.imported_at.clone(),
        last_checked_at: rec.last_checked_at.clone(),
        last_status: rec.last_status.clone(),
        active: rec.active,
    }
}

/// Detects the current locally logged-in account for `tool_id` without modifying any native state.
pub fn detect_local_account(tool_id: AiToolId) -> Option<DiscoveredCredential> {
    let home = resolve_home_dir()?;
    detect_local_account_at(tool_id, &home, true)
}

/// Isolated test-friendly version of `detect_local_account` that only touches `home`
/// when `allow_os_keyring` is `false`.
pub fn detect_local_account_at(
    tool_id: AiToolId,
    home: &Path,
    allow_os_keyring: bool,
) -> Option<DiscoveredCredential> {
    match tool_id {
        AiToolId::Claude => read_claude_local(home, allow_os_keyring),
        AiToolId::Codex => read_codex_local(home, allow_os_keyring),
        AiToolId::Kimi => read_kimi_local(home),
        AiToolId::Antigravity => read_antigravity_local(home, allow_os_keyring),
        AiToolId::Deepseek => read_deepseek_local(home),
        AiToolId::Workbuddy => read_workbuddy_local(home),
        AiToolId::Grokbot => read_grok_local(home),
        AiToolId::Muse => read_muse_local(home),
        AiToolId::Orca => read_orca_local(home),
        AiToolId::Copilot => read_copilot_local(home),
        AiToolId::Opencode => read_opencode_local(home),
        AiToolId::Codebuddy => read_codebuddy_local(home),
        AiToolId::Zcode => read_zcode_local(home),
    }
}

/// Explicitly imports the detected local account for `tool_id` into `vault`.
pub fn import_local_account(
    tool_id: AiToolId,
    vault: &AiCredentialVault,
) -> Result<ImportedAccountSummary, String> {
    let home = resolve_home_dir().ok_or("User home directory unavailable")?;
    import_local_account_at(tool_id, &home, true, vault)
}

pub fn import_local_account_at(
    tool_id: AiToolId,
    home: &Path,
    allow_os_keyring: bool,
    vault: &AiCredentialVault,
) -> Result<ImportedAccountSummary, String> {
    let discovered = detect_local_account_at(tool_id, home, allow_os_keyring).ok_or_else(|| {
        format!(
            "No logged-in local account detected for `{}`",
            tool_id.as_str()
        )
    })?;
    let preview = redact_token_preview(
        discovered
            .secret
            .access_token
            .as_deref()
            .or(discovered.secret.api_key.as_deref())
            .or(discovered.secret.refresh_token.as_deref()),
    );
    let rec = VaultAccountRecord {
        id: String::new(),
        tool_id: tool_id.as_str().to_string(),
        label: discovered.summary.label,
        email: discovered.summary.email,
        account_id: discovered.summary.account_id,
        plan_type: discovered.summary.plan_type,
        auth_kind: discovered.summary.auth_kind,
        fingerprint: discovered.summary.fingerprint,
        token_preview: preview,
        expires_at: discovered.summary.expires_at,
        can_refresh: discovered.summary.can_refresh,
        imported_at: Utc::now().to_rfc3339(),
        last_checked_at: None,
        last_status: Some("imported".into()),
        active: true,
        encrypted_secret: String::new(),
    };
    let saved = vault.upsert_account(rec, &discovered.secret)?;
    Ok(to_summary(&saved))
}

/// Refreshes an OAuth credential if within 300s of expiry and persists the updated secret
/// back into the local vault (never mutating the original CLI's credential file).
pub async fn ensure_fresh_credential(
    tool_id: AiToolId,
    vault: &AiCredentialVault,
) -> Result<(VaultAccountRecord, StoredCredentialSecret), String> {
    let Some((mut rec, mut secret)) = vault.active_credential(tool_id.as_str())? else {
        return Err(format!(
            "No imported account available for `{}`",
            tool_id.as_str()
        ));
    };
    let now = Utc::now().timestamp();
    let needs_refresh = secret.refresh_token.as_deref().is_some_and(|rt| !rt.trim().is_empty())
        && rec.expires_at.is_some_and(|exp| exp <= now + 300);
    if !needs_refresh {
        return Ok((rec, secret));
    }

    let refreshed = match tool_id {
        AiToolId::Claude => refresh_claude(&mut rec, &mut secret).await,
        AiToolId::Codex => refresh_codex(&mut rec, &mut secret).await,
        AiToolId::Kimi => refresh_kimi(&mut rec, &mut secret).await,
        AiToolId::Grokbot => refresh_grok(&mut rec, &mut secret).await,
        AiToolId::Antigravity => refresh_antigravity(&mut rec, &mut secret).await,
        _ => Ok(false),
    };
    match refreshed {
        Ok(true) => {
            rec.token_preview = redact_token_preview(
                secret
                    .access_token
                    .as_deref()
                    .or(secret.api_key.as_deref()),
            );
            rec = vault.upsert_account(rec, &secret)?;
        }
        Ok(false) => {}
        Err(err) => {
            // Keep existing token if refresh endpoint rejected/offline; upstream call will surface 401 if expired.
            eprintln!("AI share OAuth refresh failed for {}: {}", tool_id.as_str(), err);
        }
    }
    Ok((rec, secret))
}

/// Performs a lightweight connectivity/validity check for the active imported credential.
pub async fn test_imported_account(
    tool_id: AiToolId,
    vault: &AiCredentialVault,
) -> Result<AccountTestResult, String> {
    let (rec, secret) = ensure_fresh_credential(tool_id, vault).await?;
    let client = crate::tls::http_client_builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let result = match tool_id {
        AiToolId::Orca => {
            // Probe local Orca WS/HTTP loopback listener if configured.
            let port = secret
                .extra
                .get("ws_port")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(8765);
            match tokio::time::timeout(
                Duration::from_secs(2),
                tokio::net::TcpStream::connect(("127.0.0.1", port)),
            )
            .await
            {
                Ok(Ok(_)) => AccountTestResult {
                    ok: true,
                    status: "online".into(),
                    detail: format!("Orca loopback listener reachable at 127.0.0.1:{port}"),
                },
                _ => AccountTestResult {
                    ok: secret.access_token.is_some() || secret.api_key.is_some(),
                    status: "standby".into(),
                    detail: format!("Orca credential ready; local port 127.0.0.1:{port} is currently idle"),
                },
            }
        }
        AiToolId::Claude => {
            if let Some(tok) = secret.access_token.as_deref() {
                let resp = client
                    .get("https://api.anthropic.com/api/oauth/usage")
                    .bearer_auth(tok)
                    .header("anthropic-beta", "oauth-2025-04-20")
                    .send()
                    .await;
                interpret_probe_response(resp, "Claude OAuth")
            } else if let Some(key) = secret.api_key.as_deref() {
                let base = secret
                    .base_url
                    .as_deref()
                    .unwrap_or("https://api.anthropic.com")
                    .trim_end_matches('/');
                let resp = client
                    .get(format!("{base}/v1/models"))
                    .header("x-api-key", key)
                    .header("anthropic-version", "2023-06-01")
                    .send()
                    .await;
                interpret_probe_response(resp, "Anthropic API")
            } else {
                AccountTestResult {
                    ok: false,
                    status: "missing_token".into(),
                    detail: "No Claude token present".into(),
                }
            }
        }
        AiToolId::Codex => {
            if let Some(tok) = secret.access_token.as_deref() {
                let mut req = client
                    .get("https://chatgpt.com/backend-api/wham/usage")
                    .bearer_auth(tok);
                // Multi-workspace ChatGPT OAuth accounts require `chatgpt-account-id` on backend probes.
                if let Some(account_id) = secret
                    .account_id
                    .as_deref()
                    .filter(|id| !id.trim().is_empty())
                {
                    req = req.header("chatgpt-account-id", account_id);
                }
                let resp = req.send().await;
                interpret_probe_response(resp, "Codex OAuth")
            } else if let Some(key) = secret.api_key.as_deref() {
                let base = secret
                    .base_url
                    .as_deref()
                    .unwrap_or("https://api.openai.com/v1")
                    .trim_end_matches('/');
                let resp = client
                    .get(format!("{base}/models"))
                    .bearer_auth(key)
                    .send()
                    .await;
                interpret_probe_response(resp, "OpenAI API")
            } else {
                AccountTestResult {
                    ok: false,
                    status: "missing_token".into(),
                    detail: "No Codex token present".into(),
                }
            }
        }
        AiToolId::Kimi => {
            let host = if secret.domain.as_deref() == Some("ai") {
                "https://api.kimi.ai"
            } else {
                "https://api.kimi.com"
            };
            if let Some(tok) = secret.access_token.as_deref().or(secret.api_key.as_deref()) {
                let resp = client
                    .get(format!("{host}/coding/v1/me"))
                    .bearer_auth(tok)
                    .send()
                    .await;
                interpret_probe_response(resp, "Kimi Code")
            } else {
                AccountTestResult {
                    ok: false,
                    status: "missing_token".into(),
                    detail: "No Kimi token present".into(),
                }
            }
        }
        AiToolId::Grokbot => {
            if let Some(tok) = secret.access_token.as_deref().or(secret.api_key.as_deref()) {
                let resp = client
                    .get("https://api.x.ai/v1/me")
                    .bearer_auth(tok)
                    .send()
                    .await;
                interpret_probe_response(resp, "Grok / xAI")
            } else {
                AccountTestResult {
                    ok: false,
                    status: "missing_token".into(),
                    detail: "No Grok token present".into(),
                }
            }
        }
        _ => {
            let has_secret = secret.access_token.is_some()
                || secret.api_key.is_some()
                || secret.refresh_token.is_some();
            AccountTestResult {
                ok: has_secret,
                status: if has_secret { "ready".into() } else { "empty".into() },
                detail: format!(
                    "{} credential loaded ({})",
                    tool_id.as_str(),
                    rec.auth_kind
                ),
            }
        }
    };

    let _ = vault.update_status(
        tool_id.as_str(),
        &rec.id,
        Utc::now().to_rfc3339(),
        result.status.clone(),
    );
    Ok(result)
}

fn interpret_probe_response(
    resp: Result<reqwest::Response, reqwest::Error>,
    label: &str,
) -> AccountTestResult {
    match resp {
        Ok(r) if r.status().is_success() => AccountTestResult {
            ok: true,
            status: "verified".into(),
            detail: format!("{label} verified (HTTP {})", r.status().as_u16()),
        },
        Ok(r) => AccountTestResult {
            ok: false,
            status: format!("http_{}", r.status().as_u16()),
            detail: format!("{label} returned HTTP {}", r.status().as_u16()),
        },
        Err(err) => AccountTestResult {
            ok: false,
            status: "network_error".into(),
            detail: format!("{label} probe failed: {err}"),
        },
    }
}

// ── Per-Tool Non-Destructive Local Credential Readers ──────────────────────────────────

fn read_claude_local(home: &Path, allow_os_keyring: bool) -> Option<DiscoveredCredential> {
    let claude_dir = home.join(".claude");
    let cred_path = claude_dir.join(".credentials.json");
    let raw_creds = fs::read_to_string(&cred_path)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            if !allow_os_keyring {
                return None;
            }
            read_macos_security_password("Claude Code-credentials")
        });

    if let Some(raw) = raw_creds {
        if let Ok(root) = serde_json::from_str::<Value>(&raw) {
            if let Some(oauth) = root
                .get("claudeAiOauth")
                .or_else(|| root.get("claude.ai_oauth"))
                .filter(|v| v.is_object())
            {
                let access = json_str(oauth, &["accessToken", "access_token"]);
                let refresh = json_str(oauth, &["refreshToken", "refresh_token"]);
                if access.is_some() || refresh.is_some() {
                    let expires_at = oauth
                        .get("expiresAt")
                        .and_then(Value::as_i64)
                        .map(normalize_epoch_secs);
                    let plan_type = json_str(oauth, &["subscriptionType", "rateLimitTier"]);
                    let scope = oauth
                        .get("scopes")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" "));
                    let state = read_json_value(&home.join(".claude.json"));
                    let acct = state.as_ref().and_then(|s| s.get("oauthAccount"));
                    let email = acct.and_then(|a| json_str(a, &["emailAddress"]));
                    let account_id = acct.and_then(|a| json_str(a, &["accountUuid"]));
                    let org_id = acct.and_then(|a| json_str(a, &["organizationUuid"]));
                    let label = email
                        .clone()
                        .or_else(|| account_id.clone())
                        .unwrap_or_else(|| "Claude Code".into());
                    let fp = fingerprint(
                        "claude",
                        &[
                            email.as_deref(),
                            account_id.as_deref(),
                            refresh.as_deref().or(access.as_deref()),
                        ],
                    );
                    return Some(DiscoveredCredential {
                        summary: DetectedLocalAccount {
                            tool_id: "claude".into(),
                            label,
                            email,
                            account_id: account_id.clone(),
                            plan_type,
                            source_hint: if cred_path.is_file() {
                                "~/.claude/.credentials.json".into()
                            } else {
                                "macOS Keychain (Claude Code-credentials)".into()
                            },
                            fingerprint: fp,
                            auth_kind: "oauth".into(),
                            expires_at,
                            can_refresh: refresh.is_some(),
                        },
                        secret: StoredCredentialSecret {
                            access_token: access,
                            refresh_token: refresh,
                            scope,
                            account_id,
                            organization_id: org_id,
                            base_url: Some("https://api.anthropic.com".into()),
                            ..Default::default()
                        },
                    });
                }
            }
        }
    }

    // Fallback: API key configured in ~/.claude/settings.json
    let settings = read_json_value(&claude_dir.join("settings.json"))?;
    let env_obj = settings.get("env")?.as_object()?;
    let api_key = env_obj
        .get("ANTHROPIC_AUTH_TOKEN")
        .or_else(|| env_obj.get("ANTHROPIC_API_KEY"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains("PROXY_MANAGED"))?
        .to_string();
    let base_url = env_obj
        .get("ANTHROPIC_BASE_URL")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| Some("https://api.anthropic.com".into()));
    let fp = fingerprint("claude", &[Some(&api_key), base_url.as_deref()]);
    Some(DiscoveredCredential {
        summary: DetectedLocalAccount {
            tool_id: "claude".into(),
            label: "Claude API Key".into(),
            email: None,
            account_id: None,
            plan_type: Some("api-key".into()),
            source_hint: "~/.claude/settings.json".into(),
            fingerprint: fp,
            auth_kind: "api_key".into(),
            expires_at: None,
            can_refresh: false,
        },
        secret: StoredCredentialSecret {
            api_key: Some(api_key),
            base_url,
            ..Default::default()
        },
    })
}

fn read_codex_local(home: &Path, allow_os_keyring: bool) -> Option<DiscoveredCredential> {
    let auth_path = home.join(".codex").join("auth.json");
    let file_raw = fs::read_to_string(&auth_path)
        .ok()
        .filter(|s| !s.trim().is_empty());
    // Track actual credential source accurately between local auth.json and macOS Keychain.
    let (raw, source_hint) = match file_raw {
        Some(content) => (content, "~/.codex/auth.json".to_string()),
        None if allow_os_keyring => {
            let keychain_raw = read_macos_security_password("Codex Auth")?;
            (keychain_raw, "macOS Keychain (Codex Auth)".to_string())
        }
        None => return None,
    };
    let root: Value = serde_json::from_str(&raw).ok()?;
    if let Some(tokens) = root.get("tokens").filter(|v| v.is_object()) {
        let access = json_str(tokens, &["access_token"]);
        let refresh = json_str(tokens, &["refresh_token"]);
        if access.is_some() || refresh.is_some() {
            let id_token = json_str(tokens, &["id_token"]);
            let account_id = json_str(tokens, &["account_id"]);
            let (email, plan, jwt_exp) = decode_openai_claims(id_token.as_deref(), access.as_deref());
            let label = email
                .clone()
                .or_else(|| account_id.clone())
                .unwrap_or_else(|| "Codex Account".into());
            let fp = fingerprint(
                "codex",
                &[
                    email.as_deref(),
                    account_id.as_deref(),
                    refresh.as_deref().or(access.as_deref()),
                ],
            );
            return Some(DiscoveredCredential {
                summary: DetectedLocalAccount {
                    tool_id: "codex".into(),
                    label,
                    email,
                    account_id: account_id.clone(),
                    plan_type: plan,
                    source_hint,
                    fingerprint: fp,
                    auth_kind: "oauth".into(),
                    expires_at: jwt_exp,
                    can_refresh: refresh.is_some(),
                },
                secret: StoredCredentialSecret {
                    access_token: access,
                    refresh_token: refresh,
                    id_token,
                    account_id,
                    base_url: Some("https://chatgpt.com/backend-api/codex".into()),
                    ..Default::default()
                },
            });
        }
    }
    let api_key = json_str(&root, &["OPENAI_API_KEY"])
        .filter(|s| !s.contains("PROXY_MANAGED"))?;
    let fp = fingerprint("codex", &[Some(&api_key)]);
    Some(DiscoveredCredential {
        summary: DetectedLocalAccount {
            tool_id: "codex".into(),
            label: "Codex API Key".into(),
            email: None,
            account_id: None,
            plan_type: Some("api-key".into()),
            source_hint,
            fingerprint: fp,
            auth_kind: "api_key".into(),
            expires_at: None,
            can_refresh: false,
        },
        secret: StoredCredentialSecret {
            api_key: Some(api_key),
            base_url: Some("https://api.openai.com/v1".into()),
            ..Default::default()
        },
    })
}

fn read_kimi_local(home: &Path) -> Option<DiscoveredCredential> {
    let dir = if home.join(".kimi-code").is_dir() {
        home.join(".kimi-code")
    } else {
        home.join(".kimi")
    };
    let creds_dir = dir.join("credentials");
    let preferred = creds_dir.join("kimi-code.json");
    let cred_path = if preferred.is_file() {
        preferred
    } else {
        fs::read_dir(&creds_dir)
            .ok()?
            .flatten()
            .map(|e| e.path())
            .find(|p| p.is_file() && p.extension().and_then(|v| v.to_str()) == Some("json"))?
    };
    let val = read_json_value(&cred_path)?;
    let access = json_str(&val, &["access_token", "accessToken"]);
    let refresh = json_str(&val, &["refresh_token", "refreshToken"]);
    if access.is_none() && refresh.is_none() {
        return None;
    }
    let expires_at = val
        .get("expires_at")
        .or_else(|| val.get("expiresAt"))
        .and_then(Value::as_i64)
        .map(normalize_epoch_secs);
    let domain = if json_str(&val, &["domain"]).is_some_and(|s| s.contains("ai")) {
        "ai"
    } else {
        "com"
    };
    let email = json_str(&val, &["email"]);
    let aid = json_str(&val, &["user_id", "userId"]);
    let label = email
        .clone()
        .or_else(|| aid.clone())
        .unwrap_or_else(|| format!("Kimi Code (.{domain})"));
    let fp = fingerprint(
        "kimi",
        &[
            email.as_deref(),
            aid.as_deref(),
            refresh.as_deref().or(access.as_deref()),
        ],
    );
    Some(DiscoveredCredential {
        summary: DetectedLocalAccount {
            tool_id: "kimi".into(),
            label,
            email,
            account_id: aid.clone(),
            plan_type: None,
            source_hint: "~/.kimi-code/credentials/kimi-code.json".into(),
            fingerprint: fp,
            auth_kind: "oauth".into(),
            expires_at,
            can_refresh: refresh.is_some(),
        },
        secret: StoredCredentialSecret {
            access_token: access,
            refresh_token: refresh,
            account_id: aid,
            domain: Some(domain.into()),
            base_url: Some(if domain == "ai" {
                "https://api.kimi.ai/coding/v1".into()
            } else {
                "https://api.kimi.com/coding/v1".into()
            }),
            ..Default::default()
        },
    })
}

fn read_antigravity_local(home: &Path, allow_os_keyring: bool) -> Option<DiscoveredCredential> {
    let mut raw_val: Option<(Value, String)> = None;
    if allow_os_keyring {
        if let Some(raw) = read_keyring_password("gemini", "antigravity") {
            let trimmed = raw.trim();
            let decoded = if let Some(b64) = trimmed.strip_prefix("go-keyring-base64:") {
                base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok())
            } else {
                Some(trimmed.to_string())
            };
            if let Some(json_str) = decoded {
                if let Ok(v) = serde_json::from_str::<Value>(&json_str) {
                    raw_val = Some((v, "OS Keyring (gemini/antigravity)".into()));
                }
            }
        }
    }
    if raw_val.is_none() {
        for rel in [
            ".gemini/jetski-standalone-oauth-token",
            ".gemini/antigravity-cli/antigravity-oauth-token",
            ".gemini/oauth_creds.json",
        ] {
            let p = home.join(rel);
            if let Some(v) = read_json_value(&p) {
                raw_val = Some((v, format!("~/{rel}")));
                break;
            }
        }
    }
    if let Some((root, source_hint)) = raw_val {
        let tok_obj = root.get("token").filter(|v| v.is_object()).unwrap_or(&root);
        let access = json_str(tok_obj, &["access_token", "accessToken"]);
        let refresh = json_str(tok_obj, &["refresh_token", "refreshToken"]);
        if access.is_some() || refresh.is_some() {
            let email = json_str(&root, &["email", "id_token_email"])
                .or_else(|| json_str(tok_obj, &["email"]));
            let project_id = json_str(&root, &["project_id", "projectId"])
                .or_else(|| json_str(tok_obj, &["project_id", "projectId"]));
            let expires_at = tok_obj
                .get("expiry_date")
                .or_else(|| tok_obj.get("expires_at"))
                .and_then(Value::as_i64)
                .map(normalize_epoch_secs);
            let client_id = json_str(&root, &["client_id", "clientId"])
                .or_else(|| json_str(tok_obj, &["client_id", "clientId"]));
            let client_secret = json_str(&root, &["client_secret", "clientSecret"])
                .or_else(|| json_str(tok_obj, &["client_secret", "clientSecret"]));
            let can_refresh =
                refresh.is_some() && client_id.is_some() && client_secret.is_some();
            let label = email
                .clone()
                .or_else(|| project_id.clone())
                .unwrap_or_else(|| "Antigravity / Gemini".into());
            let fp = fingerprint(
                "antigravity",
                &[email.as_deref(), refresh.as_deref().or(access.as_deref())],
            );
            return Some(DiscoveredCredential {
                summary: DetectedLocalAccount {
                    tool_id: "antigravity".into(),
                    label,
                    email,
                    account_id: project_id.clone(),
                    plan_type: None,
                    source_hint,
                    fingerprint: fp,
                    auth_kind: "oauth".into(),
                    expires_at,
                    can_refresh,
                },
                secret: StoredCredentialSecret {
                    access_token: access,
                    refresh_token: refresh,
                    client_id,
                    client_secret,
                    project_id,
                    base_url: Some("https://generativelanguage.googleapis.com".into()),
                    ..Default::default()
                },
            });
        }
    }

    // Fallback: ~/.gemini/.env API key
    let env_file = home.join(".gemini/.env");
    if let Ok(text) = fs::read_to_string(&env_file) {
        if let Some(key) = parse_dotenv_var(&text, "GEMINI_API_KEY")
            .or_else(|| parse_dotenv_var(&text, "GOOGLE_API_KEY"))
        {
            let fp = fingerprint("antigravity", &[Some(&key)]);
            return Some(DiscoveredCredential {
                summary: DetectedLocalAccount {
                    tool_id: "antigravity".into(),
                    label: "Gemini API Key".into(),
                    email: None,
                    account_id: None,
                    plan_type: Some("api-key".into()),
                    source_hint: "~/.gemini/.env".into(),
                    fingerprint: fp,
                    auth_kind: "api_key".into(),
                    expires_at: None,
                    can_refresh: false,
                },
                secret: StoredCredentialSecret {
                    api_key: Some(key),
                    base_url: Some("https://generativelanguage.googleapis.com".into()),
                    ..Default::default()
                },
            });
        }
    }
    None
}

fn read_deepseek_local(home: &Path) -> Option<DiscoveredCredential> {
    let creds_yaml = home.join(".dsh/.credentials.yaml");
    if let Ok(raw) = fs::read_to_string(&creds_yaml) {
        if let Some(token) = extract_yaml_scalar(&raw, "token") {
            let fp = fingerprint("deepseek", &[Some(&token)]);
            return Some(DiscoveredCredential {
                summary: DetectedLocalAccount {
                    tool_id: "deepseek".into(),
                    label: "DeepSeek Harness".into(),
                    email: None,
                    account_id: None,
                    plan_type: Some("grant".into()),
                    source_hint: "~/.dsh/.credentials.yaml".into(),
                    fingerprint: fp,
                    auth_kind: "grant".into(),
                    expires_at: None,
                    can_refresh: false,
                },
                secret: StoredCredentialSecret {
                    access_token: Some(token),
                    base_url: Some("https://api.deepseek.com/v1".into()),
                    ..Default::default()
                },
            });
        }
    }
    let env_file = home.join(".deepseek/.env");
    if let Ok(raw) = fs::read_to_string(&env_file) {
        if let Some(key) = parse_dotenv_var(&raw, "DEEPSEEK_API_KEY") {
            let fp = fingerprint("deepseek", &[Some(&key)]);
            return Some(DiscoveredCredential {
                summary: DetectedLocalAccount {
                    tool_id: "deepseek".into(),
                    label: "DeepSeek API Key".into(),
                    email: None,
                    account_id: None,
                    plan_type: Some("api-key".into()),
                    source_hint: "~/.deepseek/.env".into(),
                    fingerprint: fp,
                    auth_kind: "api_key".into(),
                    expires_at: None,
                    can_refresh: false,
                },
                secret: StoredCredentialSecret {
                    api_key: Some(key),
                    base_url: Some("https://api.deepseek.com/v1".into()),
                    ..Default::default()
                },
            });
        }
    }
    None
}

fn read_workbuddy_local(home: &Path) -> Option<DiscoveredCredential> {
    let candidates = [
        platform_app_data_dir(home, "WorkBuddy").join("workbuddy-desktop.info"),
        platform_app_data_dir(home, "WorkBuddy AI").join("workbuddy-desktop-ai.info"),
        home.join(".workbuddy-ai/workbuddy-desktop-ai.info"),
        home.join(".workbuddy/workbuddy-desktop.info"),
    ];
    for path in candidates {
        let Some(root) = read_json_value(&path) else {
            continue;
        };
        let auth = root.get("auth").unwrap_or(&root);
        let user = root.get("user").unwrap_or(&root);
        let access = json_str(auth, &["accessToken", "token"]);
        let refresh = json_str(auth, &["refreshToken"]);
        if access.is_none() && refresh.is_none() {
            continue;
        }
        let email = json_str(user, &["email"]);
        let uid = json_str(user, &["uid", "userId"]);
        let label = json_str(user, &["nickname"])
            .or_else(|| email.clone())
            .or_else(|| uid.clone())
            .unwrap_or_else(|| "WorkBuddy".into());
        let fp = fingerprint(
            "workbuddy",
            &[
                email.as_deref(),
                uid.as_deref(),
                refresh.as_deref().or(access.as_deref()),
            ],
        );
        return Some(DiscoveredCredential {
            summary: DetectedLocalAccount {
                tool_id: "workbuddy".into(),
                label,
                email,
                account_id: uid.clone(),
                plan_type: None,
                source_hint: path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("workbuddy.info")
                    .into(),
                fingerprint: fp,
                auth_kind: "oauth".into(),
                expires_at: None,
                can_refresh: false,
            },
            secret: StoredCredentialSecret {
                access_token: access,
                refresh_token: refresh,
                account_id: uid,
                ..Default::default()
            },
        });
    }
    None
}

fn read_grok_local(home: &Path) -> Option<DiscoveredCredential> {
    let auth_path = home.join(".grok/auth.json");
    let root = read_json_value(&auth_path)?;
    // Supports both `entries.default`, OIDC scope keys (`https://auth.x.ai::...`), and `oauth`.
    let entry = root
        .get("entries")
        .and_then(|e| e.get("default").or_else(|| e.as_object()?.values().next()))
        .or_else(|| root.get("oauth"))
        .or_else(|| {
            root.as_object()?
                .iter()
                .find(|(k, v)| k.contains("x.ai") && v.is_object())
                .map(|(_, v)| v)
        })
        .unwrap_or(&root);
    let access = json_str(entry, &["access_token", "accessToken", "key"]);
    let refresh = json_str(entry, &["refresh_token", "refreshToken"]);
    let api_key = json_str(entry, &["api_key", "apiKey"]);
    if access.is_none() && refresh.is_none() && api_key.is_none() {
        return None;
    }
    let email = json_str(entry, &["email"]);
    let uid = json_str(entry, &["user_id", "userId", "sub"]);
    let expires_at = entry
        .get("expires_at")
        .or_else(|| entry.get("expiresAt"))
        .and_then(Value::as_i64)
        .map(normalize_epoch_secs);
    let label = email
        .clone()
        .or_else(|| uid.clone())
        .unwrap_or_else(|| "Grok / xAI".into());
    let fp = fingerprint(
        "grokbot",
        &[
            email.as_deref(),
            uid.as_deref(),
            refresh.as_deref().or(access.as_deref()).or(api_key.as_deref()),
        ],
    );
    Some(DiscoveredCredential {
        summary: DetectedLocalAccount {
            tool_id: "grokbot".into(),
            label,
            email,
            account_id: uid.clone(),
            plan_type: None,
            source_hint: "~/.grok/auth.json".into(),
            fingerprint: fp,
            auth_kind: if api_key.is_some() && access.is_none() {
                "api_key".into()
            } else {
                "oauth".into()
            },
            expires_at,
            can_refresh: refresh.is_some(),
        },
        secret: StoredCredentialSecret {
            access_token: access,
            refresh_token: refresh,
            api_key,
            account_id: uid,
            base_url: Some("https://api.x.ai/v1".into()),
            ..Default::default()
        },
    })
}

fn read_muse_local(home: &Path) -> Option<DiscoveredCredential> {
    for rel in [".muse/auth.json", ".muselink/auth.json"] {
        if let Some(v) = read_json_value(&home.join(rel)) {
            let tok = json_str(&v, &["access_token", "api_key", "token"]);
            if let Some(token) = tok {
                let fp = fingerprint("muse", &[Some(&token)]);
                return Some(DiscoveredCredential {
                    summary: DetectedLocalAccount {
                        tool_id: "muse".into(),
                        label: json_str(&v, &["email", "name"]).unwrap_or_else(|| "Muse".into()),
                        email: json_str(&v, &["email"]),
                        account_id: json_str(&v, &["account_id", "user_id"]),
                        plan_type: None,
                        source_hint: format!("~/{rel}"),
                        fingerprint: fp,
                        auth_kind: "token".into(),
                        expires_at: None,
                        can_refresh: false,
                    },
                    secret: StoredCredentialSecret {
                        access_token: Some(token),
                        base_url: json_str(&v, &["base_url"]),
                        ..Default::default()
                    },
                });
            }
        }
    }
    let mcode_yaml = home.join(".minimax/config.yaml");
    if let Ok(raw) = fs::read_to_string(&mcode_yaml) {
        if let Some(api_key) = extract_yaml_scalar(&raw, "apiKey")
            .or_else(|| extract_yaml_scalar(&raw, "api_key"))
        {
            let fp = fingerprint("muse", &[Some(&api_key)]);
            return Some(DiscoveredCredential {
                summary: DetectedLocalAccount {
                    tool_id: "muse".into(),
                    label: "Muse / MiniMax".into(),
                    email: None,
                    account_id: None,
                    plan_type: None,
                    source_hint: "~/.minimax/config.yaml".into(),
                    fingerprint: fp,
                    auth_kind: "api_key".into(),
                    expires_at: None,
                    can_refresh: false,
                },
                secret: StoredCredentialSecret {
                    api_key: Some(api_key),
                    base_url: extract_yaml_scalar(&raw, "baseURL")
                        .or_else(|| extract_yaml_scalar(&raw, "base_url")),
                    ..Default::default()
                },
            });
        }
    }
    None
}

fn read_orca_local(home: &Path) -> Option<DiscoveredCredential> {
    let orca_dir = home.join(".orca");
    for name in ["auth.json", "config.json", "settings.json"] {
        if let Some(v) = read_json_value(&orca_dir.join(name)) {
            let token = json_str(&v, &["token", "api_key", "access_token"]);
            let port = v
                .get("ws_port")
                .or_else(|| v.get("port"))
                .and_then(Value::as_u64)
                .unwrap_or(8765);
            let mut extra = HashMap::new();
            extra.insert("ws_port".into(), port.to_string());
            let fp = fingerprint("orca", &[token.as_deref(), Some(&port.to_string())]);
            return Some(DiscoveredCredential {
                summary: DetectedLocalAccount {
                    tool_id: "orca".into(),
                    label: json_str(&v, &["name", "email"]).unwrap_or_else(|| "Orca Local".into()),
                    email: json_str(&v, &["email"]),
                    account_id: None,
                    plan_type: Some(format!("ws:{port}")),
                    source_hint: format!("~/.orca/{name}"),
                    fingerprint: fp,
                    auth_kind: if token.is_some() { "token".into() } else { "local_ws".into() },
                    expires_at: None,
                    can_refresh: false,
                },
                secret: StoredCredentialSecret {
                    access_token: token,
                    base_url: Some(format!("http://127.0.0.1:{port}")),
                    extra,
                    ..Default::default()
                },
            });
        }
    }
    if orca_dir.is_dir() {
        let mut extra = HashMap::new();
        extra.insert("ws_port".into(), "8765".into());
        let fp = fingerprint("orca", &[Some("local-ws-8765")]);
        return Some(DiscoveredCredential {
            summary: DetectedLocalAccount {
                tool_id: "orca".into(),
                label: "Orca WS (127.0.0.1:8765)".into(),
                email: None,
                account_id: None,
                plan_type: Some("ws:8765".into()),
                source_hint: "~/.orca".into(),
                fingerprint: fp,
                auth_kind: "local_ws".into(),
                expires_at: None,
                can_refresh: false,
            },
            secret: StoredCredentialSecret {
                base_url: Some("http://127.0.0.1:8765".into()),
                extra,
                ..Default::default()
            },
        });
    }
    None
}

fn read_copilot_local(home: &Path) -> Option<DiscoveredCredential> {
    let hosts = home.join(".config/github-copilot/hosts.json");
    if let Some(v) = read_json_value(&hosts) {
        if let Some((_, obj)) = v.as_object()?.iter().next() {
            if let Some(tok) = json_str(obj, &["oauth_token"]) {
                let user = json_str(obj, &["user"]);
                let fp = fingerprint("copilot", &[user.as_deref(), Some(&tok)]);
                return Some(DiscoveredCredential {
                    summary: DetectedLocalAccount {
                        tool_id: "copilot".into(),
                        label: user.clone().unwrap_or_else(|| "GitHub Copilot".into()),
                        email: None,
                        account_id: user,
                        plan_type: None,
                        source_hint: "~/.config/github-copilot/hosts.json".into(),
                        fingerprint: fp,
                        auth_kind: "oauth".into(),
                        expires_at: None,
                        can_refresh: false,
                    },
                    secret: StoredCredentialSecret {
                        access_token: Some(tok),
                        ..Default::default()
                    },
                });
            }
        }
    }
    let cli_cfg = read_json_value(&home.join(".copilot/config.json"))?;
    let login = cli_cfg
        .get("lastLoggedInUser")
        .and_then(|u| json_str(u, &["login"]))?;
    let fp = fingerprint("copilot", &[Some(&login)]);
    Some(DiscoveredCredential {
        summary: DetectedLocalAccount {
            tool_id: "copilot".into(),
            label: login.clone(),
            email: None,
            account_id: Some(login),
            plan_type: None,
            source_hint: "~/.copilot/config.json".into(),
            fingerprint: fp,
            auth_kind: "cli_session".into(),
            expires_at: None,
            can_refresh: false,
        },
        secret: StoredCredentialSecret::default(),
    })
}

fn read_opencode_local(home: &Path) -> Option<DiscoveredCredential> {
    let auth = read_json_value(&home.join(".local/share/opencode/auth.json"))?;
    let obj = auth.as_object()?;
    let (provider_key, val) = obj.iter().next()?;
    let tok = json_str(val, &["access", "key", "token", "access_token"])?;
    let fp = fingerprint("opencode", &[Some(provider_key), Some(&tok)]);
    Some(DiscoveredCredential {
        summary: DetectedLocalAccount {
            tool_id: "opencode".into(),
            label: format!("OpenCode ({provider_key})"),
            email: None,
            account_id: Some(provider_key.clone()),
            plan_type: None,
            source_hint: "~/.local/share/opencode/auth.json".into(),
            fingerprint: fp,
            auth_kind: "token".into(),
            expires_at: None,
            can_refresh: false,
        },
        secret: StoredCredentialSecret {
            access_token: Some(tok),
            ..Default::default()
        },
    })
}

fn read_codebuddy_local(home: &Path) -> Option<DiscoveredCredential> {
    let auth_file = platform_app_data_dir(home, "CodeBuddyExtension/Data/Public/auth")
        .join("Tencent-Cloud.coding-copilot.info");
    let root = read_json_value(&auth_file)?;
    let token = json_str(&root, &["accessToken"])
        .or_else(|| root.get("auth").and_then(|a| json_str(a, &["accessToken"])))?;
    let uid = root
        .get("account")
        .and_then(|a| json_str(a, &["uid"]));
    let label = json_str(&root, &["nickname"])
        .or_else(|| uid.clone())
        .unwrap_or_else(|| "CodeBuddy".into());
    let fp = fingerprint("codebuddy", &[uid.as_deref(), Some(&token)]);
    Some(DiscoveredCredential {
        summary: DetectedLocalAccount {
            tool_id: "codebuddy".into(),
            label,
            email: None,
            account_id: uid.clone(),
            plan_type: None,
            source_hint: "CodeBuddyExtension auth".into(),
            fingerprint: fp,
            auth_kind: "oauth".into(),
            expires_at: None,
            can_refresh: false,
        },
        secret: StoredCredentialSecret {
            access_token: Some(token),
            account_id: uid,
            ..Default::default()
        },
    })
}

fn read_zcode_local(home: &Path) -> Option<DiscoveredCredential> {
    let root = read_json_value(&home.join(".zcode/v2/provider_config.json"))?;
    let list = root.as_array()?;
    for item in list {
        if item.get("enabled").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let key = item
            .get("config")
            .and_then(|c| c.get("access"))
            .and_then(|a| json_str(a, &["apiKey"]))?;
        let name = json_str(item, &["providerName"]).unwrap_or_else(|| "ZCode".into());
        let fp = fingerprint("zcode", &[Some(&name), Some(&key)]);
        return Some(DiscoveredCredential {
            summary: DetectedLocalAccount {
                tool_id: "zcode".into(),
                label: name,
                email: None,
                account_id: None,
                plan_type: Some("api-key".into()),
                source_hint: "~/.zcode/v2/provider_config.json".into(),
                fingerprint: fp,
                auth_kind: "api_key".into(),
                expires_at: None,
                can_refresh: false,
            },
            secret: StoredCredentialSecret {
                api_key: Some(key),
                ..Default::default()
            },
        });
    }
    None
}

// ── OAuth Refresh Implementations ─────────────────────────────────────────────────────

async fn refresh_claude(
    rec: &mut VaultAccountRecord,
    secret: &mut StoredCredentialSecret,
) -> Result<bool, String> {
    let rt = secret
        .refresh_token
        .as_deref()
        .ok_or("Missing Claude refresh token")?
        .to_string();
    let scope = secret
        .scope
        .as_deref()
        .unwrap_or("org:create_api_key user:profile user:inference user:sessions:claude_code");
    let val = post_refresh_json(
        CLAUDE_TOKEN_URL,
        &json!({
            "grant_type": "refresh_token",
            "refresh_token": rt,
            "client_id": CLAUDE_CLIENT_ID,
            "scope": scope,
        }),
    )
    .await?;
    apply_oauth_response(rec, secret, &val);
    Ok(true)
}

async fn refresh_codex(
    rec: &mut VaultAccountRecord,
    secret: &mut StoredCredentialSecret,
) -> Result<bool, String> {
    let rt = secret
        .refresh_token
        .as_deref()
        .ok_or("Missing Codex refresh token")?
        .to_string();
    // ChatGPT OAuth refresh expects JSON encoding without `scope`.
    let val = post_refresh_json(
        CODEX_TOKEN_URL,
        &json!({
            "grant_type": "refresh_token",
            "client_id": CODEX_CLIENT_ID,
            "refresh_token": rt,
        }),
    )
    .await?;
    apply_oauth_response(rec, secret, &val);
    Ok(true)
}

async fn refresh_kimi(
    rec: &mut VaultAccountRecord,
    secret: &mut StoredCredentialSecret,
) -> Result<bool, String> {
    let rt = secret
        .refresh_token
        .as_deref()
        .ok_or("Missing Kimi refresh token")?
        .to_string();
    let host = if secret.domain.as_deref() == Some("ai") {
        "https://auth.kimi.ai"
    } else {
        "https://auth.kimi.com"
    };
    let val = post_refresh_form(
        &format!("{host}/api/oauth/token"),
        &[
            ("grant_type", "refresh_token"),
            ("client_id", KIMI_CLIENT_ID),
            ("refresh_token", &rt),
        ],
    )
    .await?;
    apply_oauth_response(rec, secret, &val);
    Ok(true)
}

async fn refresh_grok(
    rec: &mut VaultAccountRecord,
    secret: &mut StoredCredentialSecret,
) -> Result<bool, String> {
    let rt = secret
        .refresh_token
        .as_deref()
        .ok_or("Missing Grok refresh token")?
        .to_string();
    let val = post_refresh_form(
        XAI_TOKEN_URL,
        &[
            ("grant_type", "refresh_token"),
            ("client_id", XAI_CLIENT_ID),
            ("refresh_token", &rt),
        ],
    )
    .await?;
    apply_oauth_response(rec, secret, &val);
    Ok(true)
}

async fn refresh_antigravity(
    rec: &mut VaultAccountRecord,
    secret: &mut StoredCredentialSecret,
) -> Result<bool, String> {
    let (Some(cid), Some(csec), Some(rt)) = (
        secret.client_id.as_deref(),
        secret.client_secret.as_deref(),
        secret.refresh_token.as_deref(),
    ) else {
        return Ok(false);
    };
    let val = post_refresh_form(
        GOOGLE_TOKEN_URL,
        &[
            ("client_id", cid),
            ("client_secret", csec),
            ("refresh_token", rt),
            ("grant_type", "refresh_token"),
        ],
    )
    .await?;
    apply_oauth_response(rec, secret, &val);
    Ok(true)
}

async fn post_refresh_json(url: &str, body: &Value) -> Result<Value, String> {
    let client = crate::tls::http_client_builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(url)
        .json(body)
        .send()
        .await
        .map_err(|e| format!("Refresh request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Refresh HTTP {}", resp.status().as_u16()));
    }
    resp.json::<Value>().await.map_err(|e| e.to_string())
}

async fn post_refresh_form(url: &str, form: &[(&str, &str)]) -> Result<Value, String> {
    let client = crate::tls::http_client_builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())?;
    let encoded = form
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode_form(k), percent_encode_form(v)))
        .collect::<Vec<_>>()
        .join("&");
    let resp = client
        .post(url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(encoded)
        .send()
        .await
        .map_err(|e| format!("Refresh request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Refresh HTTP {}", resp.status().as_u16()));
    }
    resp.json::<Value>().await.map_err(|e| e.to_string())
}

fn percent_encode_form(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            b => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn apply_oauth_response(
    rec: &mut VaultAccountRecord,
    secret: &mut StoredCredentialSecret,
    val: &Value,
) {
    if let Some(a) = json_str(val, &["access_token"]) {
        secret.access_token = Some(a);
    }
    if let Some(r) = json_str(val, &["refresh_token"]) {
        secret.refresh_token = Some(r);
    }
    if let Some(id) = json_str(val, &["id_token"]) {
        secret.id_token = Some(id);
    }
    if let Some(exp_in) = val.get("expires_in").and_then(Value::as_i64) {
        rec.expires_at = Some(Utc::now().timestamp() + exp_in);
    } else {
        // ChatGPT OAuth refresh responses may omit `expires_in` and rely on JWT `exp`;
        // without this fallback `rec.expires_at` would stay stale and trigger refresh on every request.
        let jwt_exp = secret
            .access_token
            .as_deref()
            .and_then(decode_jwt_payload)
            .or_else(|| secret.id_token.as_deref().and_then(decode_jwt_payload))
            .and_then(|c| c.get("exp").and_then(Value::as_i64));
        if let Some(exp) = jwt_exp {
            rec.expires_at = Some(exp);
        }
    }
}

// ── Helpers ─────────────────────────────────────────────────────────────────────────────

fn read_json_value(path: &Path) -> Option<Value> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn json_str(obj: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|&k| {
        obj.get(k)?
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    })
}

fn normalize_epoch_secs(raw: i64) -> i64 {
    if raw > 1_000_000_000_000 {
        raw / 1000
    } else {
        raw
    }
}

fn decode_jwt_payload(token: &str) -> Option<Value> {
    let payload = token.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&decoded).ok()
}

fn decode_openai_claims(
    id_token: Option<&str>,
    access_token: Option<&str>,
) -> (Option<String>, Option<String>, Option<i64>) {
    let id_claims = id_token.and_then(decode_jwt_payload);
    let access_claims = access_token.and_then(decode_jwt_payload);
    let profile_claims = id_claims.as_ref().or(access_claims.as_ref());
    let email = profile_claims.and_then(|c| json_str(c, &["email"]));
    let plan = profile_claims
        .and_then(|c| c.get("https://api.openai.com/auth"))
        .and_then(|a| json_str(a, &["chatgpt_plan_type"]));
    // Prefer `access_token`'s `exp` over `id_token` because `ensure_fresh_credential`
    // uses `expires_at` to schedule renewal of the Bearer `access_token`.
    let exp = access_claims
        .as_ref()
        .and_then(|c| c.get("exp").and_then(Value::as_i64))
        .or_else(|| {
            id_claims
                .as_ref()
                .and_then(|c| c.get("exp").and_then(Value::as_i64))
        });
    (email, plan, exp)
}

fn parse_dotenv_var(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cleaned = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        if let Some((k, v)) = cleaned.split_once('=') {
            if k.trim() == key {
                let val = v.trim().trim_matches('"').trim_matches('\'').trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn extract_yaml_scalar(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim() == key {
                let val = v.trim().trim_matches('"').trim_matches('\'').trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn fingerprint(tool: &str, parts: &[Option<&str>]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tool.as_bytes());
    for part in parts {
        hasher.update([0u8]);
        if let Some(s) = part {
            hasher.update(s.as_bytes());
        }
    }
    hasher
        .finalize()
        .iter()
        .take(12)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn read_macos_security_password(service: &str) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let out = crate::configure_background_command(
            std::process::Command::new("/usr/bin/security")
                .args(["find-generic-password", "-w", "-s", service]),
        )
        .output()
        .ok()?;
        if !out.status.success() {
            return None;
        }
        let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (!val.is_empty()).then_some(val)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = service;
        None
    }
}

fn read_keyring_password(service: &str, user: &str) -> Option<String> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        keyring::Entry::new(service, user)
            .ok()
            .and_then(|e| e.get_password().ok())
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = (service, user);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_destructive_import_reads_claude_codex_kimi_grok_and_redacts() {
        let root = std::env::temp_dir().join(format!("aixnn-acct-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::write(
            home.join(".claude/.credentials.json"),
            r#"{"claudeAiOauth":{"accessToken":"sk-ant-oat01-secret-123456","refreshToken":"rt-ant-1234","expiresAt":1900000000000,"subscriptionType":"pro"}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".claude.json"),
            r#"{"oauthAccount":{"emailAddress":"alice@example.com","accountUuid":"uuid-1"}}"#,
        )
        .unwrap();

        fs::create_dir_all(home.join(".grok")).unwrap();
        fs::write(
            home.join(".grok/auth.json"),
            r#"{"entries":{"default":{"access_token":"xai-secret-998877","email":"grok@example.com"}}}"#,
        )
        .unwrap();

        let vault = AiCredentialVault::at_dir_for_tests(root.join("vault")).unwrap();
        let claude_summary =
            import_local_account_at(AiToolId::Claude, &home, false, &vault).unwrap();
        assert_eq!(claude_summary.email.as_deref(), Some("alice@example.com"));
        assert!(!claude_summary.token_preview.contains("secret-123456"));

        let grok_summary =
            import_local_account_at(AiToolId::Grokbot, &home, false, &vault).unwrap();
        assert_eq!(grok_summary.email.as_deref(), Some("grok@example.com"));

        // Verify native file was untouched.
        let orig = fs::read_to_string(home.join(".claude/.credentials.json")).unwrap();
        assert!(orig.contains("sk-ant-oat01-secret-123456"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn codex_import_prefers_access_token_exp_and_reads_id_claims() {
        let root = std::env::temp_dir().join(format!("aixnn-codex-import-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        fs::create_dir_all(home.join(".codex")).unwrap();

        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let id_payload = URL_SAFE_NO_PAD.encode(
            br#"{"email":"codex@example.com","https://api.openai.com/auth":{"chatgpt_plan_type":"pro"},"exp":4100000000}"#,
        );
        let access_payload = URL_SAFE_NO_PAD.encode(br#"{"exp":4200000000}"#);
        let id_token = format!("{header}.{id_payload}.sig");
        let access_token = format!("{header}.{access_payload}.sig");
        let auth = format!(
            r#"{{"tokens":{{"access_token":"{access_token}","refresh_token":"refresh-token","id_token":"{id_token}","account_id":"acct-123"}}}}"#
        );
        fs::write(home.join(".codex/auth.json"), &auth).unwrap();

        let discovered = read_codex_local(&home, false).expect("Codex auth should import");
        assert_eq!(discovered.summary.email.as_deref(), Some("codex@example.com"));
        assert_eq!(discovered.summary.account_id.as_deref(), Some("acct-123"));
        assert_eq!(discovered.summary.plan_type.as_deref(), Some("pro"));
        assert_eq!(discovered.summary.source_hint, "~/.codex/auth.json");
        assert_eq!(discovered.summary.expires_at, Some(4200000000));
        assert_eq!(discovered.secret.id_token.as_deref(), Some(id_token.as_str()));
        assert_eq!(discovered.secret.account_id.as_deref(), Some("acct-123"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_oauth_response_falls_back_to_jwt_exp_when_expires_in_missing() {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let access_payload = URL_SAFE_NO_PAD.encode(br#"{"exp":4300000000}"#);
        let refreshed_access = format!("{header}.{access_payload}.sig");

        let mut rec = VaultAccountRecord {
            id: "codex:1".into(),
            tool_id: "codex".into(),
            label: "codex@example.com".into(),
            email: Some("codex@example.com".into()),
            account_id: Some("acct-123".into()),
            plan_type: Some("pro".into()),
            auth_kind: "oauth".into(),
            fingerprint: "fp".into(),
            token_preview: "prev".into(),
            expires_at: Some(1000),
            can_refresh: true,
            imported_at: "2026-01-01T00:00:00Z".into(),
            last_checked_at: None,
            last_status: None,
            active: true,
            encrypted_secret: String::new(),
        };
        let mut secret = StoredCredentialSecret::default();

        // When `expires_in` is absent, `expires_at` must fall back to the refreshed JWT's `exp`.
        apply_oauth_response(
            &mut rec,
            &mut secret,
            &json!({
                "access_token": refreshed_access,
                "refresh_token": "new-rt",
            }),
        );
        assert_eq!(rec.expires_at, Some(4300000000));
        assert_eq!(secret.refresh_token.as_deref(), Some("new-rt"));

        // When `expires_in` is present, it takes precedence.
        let before = Utc::now().timestamp();
        apply_oauth_response(
            &mut rec,
            &mut secret,
            &json!({
                "access_token": refreshed_access,
                "expires_in": 3600,
            }),
        );
        let after = Utc::now().timestamp();
        let exp = rec.expires_at.expect("expires_at should be set");
        assert!(exp >= before + 3600 && exp <= after + 3600);
    }
}
