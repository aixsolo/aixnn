//! Upstream-updatable `CLIProxyAPI` (`router-for-me/CLIProxyAPI`) engine manager.
//!
//! Design:
//! - Allows checking and downloading the latest upstream `CLIProxyAPI` release binary
//!   directly from GitHub (`https://api.github.com/repos/router-for-me/CLIProxyAPI/releases/latest`,
//!   with Atom feed fallback if API rate-limited).
//! - Always binds `cli-proxy-api` strictly to `127.0.0.1:<ephemeral_port>` with an
//!   internal CSPRNG bearer key so external/LAN peers NEVER bypass the Rust Policy Gateway.
//! - Syncs imported credentials from `AiCredentialVault` into private `0600` auth files
//!   and loopback `config.yaml` without touching the original local CLI logins.

use crate::ai_share::types::{AiToolId, CliProxyCoreStatus};
use crate::ai_share::vault::{ensure_private_dir, write_private_bytes, AiCredentialVault};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Cursor,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

const UPSTREAM_LATEST_API: &str =
    "https://api.github.com/repos/router-for-me/CLIProxyAPI/releases/latest";
const UPSTREAM_ATOM_FEED: &str =
    "https://github.com/router-for-me/CLIProxyAPI/releases.atom";
const META_FILE: &str = "core-meta.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct CoreMeta {
    version: String,
    binary_name: String,
    installed_at: String,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
}

/// Manages the optional upstream `cli-proxy-api` child process and installation directory.
pub struct CpaCoreManager {
    base_dir: PathBuf,
    auth_dir: PathBuf,
    config_path: PathBuf,
    internal_key: String,
    listen_port: Option<u16>,
    child: Option<Child>,
    latest_version: Option<String>,
    last_error: Option<String>,
}

impl Drop for CpaCoreManager {
    fn drop(&mut self) {
        self.stop();
    }
}

impl CpaCoreManager {
    pub fn new(ai_share_dir: &Path) -> Result<Self, String> {
        let base_dir = ai_share_dir.join("cpa-core");
        let auth_dir = ai_share_dir.join("cpa-auth");
        ensure_private_dir(&base_dir)?;
        ensure_private_dir(&auth_dir)?;
        let mut key_bytes = [0u8; 24];
        getrandom::fill(&mut key_bytes)
            .map_err(|_| "RNG unavailable for CPA internal key".to_string())?;
        let internal_key = format!("sk-aixnn-cpa-{}", URL_SAFE_NO_PAD.encode(key_bytes));
        Ok(Self {
            config_path: base_dir.join("config.yaml"),
            base_dir,
            auth_dir,
            internal_key,
            listen_port: None,
            child: None,
            latest_version: None,
            last_error: None,
        })
    }

    pub fn internal_api_key(&self) -> &str {
        &self.internal_key
    }

    /// 记录后台自动检查更新结果（由后台静默更新任务调用）。
    pub fn record_upstream_check(&mut self, latest: Option<String>, error: Option<String>) {
        if let Some(ver) = latest {
            self.latest_version = Some(normalize_ver(&ver));
        }
        self.last_error = error;
    }

    pub fn running_base_url(&mut self) -> Option<String> {
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(None) => {
                    return self
                        .listen_port
                        .map(|p| format!("http://127.0.0.1:{p}"));
                }
                Ok(Some(status)) => {
                    self.last_error = Some(format!("cli-proxy-api exited ({status})"));
                    self.child = None;
                    self.listen_port = None;
                }
                Err(err) => {
                    self.last_error = Some(err.to_string());
                    self.child = None;
                    self.listen_port = None;
                }
            }
        }
        None
    }

    pub fn status(&mut self) -> CliProxyCoreStatus {
        let running = self.running_base_url().is_some();
        let meta = self.read_meta();
        let bin = self.binary_path();
        let installed = bin.is_file();
        let installed_ver = meta.as_ref().map(|m| m.version.clone());
        let update_available = match (&installed_ver, &self.latest_version) {
            (Some(cur), Some(latest)) => normalize_ver(cur) != normalize_ver(latest),
            (None, Some(_)) => true,
            _ => false,
        };
        CliProxyCoreStatus {
            installed,
            running,
            version: installed_ver,
            latest_version: self.latest_version.clone(),
            update_available,
            listen_addr: self.listen_port.map(|p| format!("127.0.0.1:{p}")),
            binary_path: installed.then(|| bin.to_string_lossy().into_owned()),
            last_error: self.last_error.clone(),
        }
    }

    fn binary_filename() -> &'static str {
        #[cfg(windows)]
        {
            "cli-proxy-api.exe"
        }
        #[cfg(not(windows))]
        {
            "cli-proxy-api"
        }
    }

    pub fn binary_path(&self) -> PathBuf {
        self.base_dir.join(Self::binary_filename())
    }

    fn read_meta(&self) -> Option<CoreMeta> {
        let raw = fs::read_to_string(self.base_dir.join(META_FILE)).ok()?;
        serde_json::from_str(&raw).ok()
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.listen_port = None;
    }

    /// Writes private `config.yaml` + syncs compatible credentials from `vault` into `cpa-auth/`.
    pub fn sync_config_and_credentials(
        &mut self,
        vault: &AiCredentialVault,
    ) -> Result<u16, String> {
        ensure_private_dir(&self.auth_dir)?;
        let port = self.listen_port.unwrap_or_else(pick_loopback_port);
        self.listen_port = Some(port);

        // Clean stale auth JSONs previously synced by aixnn before writing current set.
        if let Ok(entries) = fs::read_dir(&self.auth_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("aixnn-") && n.ends_with(".json"))
                {
                    let _ = fs::remove_file(&path);
                }
            }
        }

        let mut openai_compat_blocks: Vec<String> = Vec::new();
        for tool_id in AiToolId::ALL {
            let Ok(Some((rec, secret))) = vault.active_credential(tool_id.as_str()) else {
                continue;
            };
            match tool_id {
                AiToolId::Claude if rec.auth_kind == "oauth" => {
                    if let Some(access) = secret.access_token.as_deref() {
                        let payload = serde_json::json!({
                            "type": "claude",
                            "access_token": access,
                            "refresh_token": secret.refresh_token.as_deref().unwrap_or_default(),
                            "email": rec.email,
                            "expired": rec.expires_at,
                        });
                        let bytes = serde_json::to_vec_pretty(&payload).map_err(|e| e.to_string())?;
                        write_private_bytes(&self.auth_dir.join("aixnn-claude.json"), &bytes)?;
                    }
                }
                AiToolId::Codex if rec.auth_kind == "oauth" => {
                    if let Some(access) = secret.access_token.as_deref() {
                        let payload = serde_json::json!({
                            "type": "codex",
                            "access_token": access,
                            "refresh_token": secret.refresh_token.as_deref().unwrap_or_default(),
                            "id_token": secret.id_token,
                            "account_id": secret.account_id,
                            "email": rec.email,
                            "expired": rec.expires_at,
                        });
                        let bytes = serde_json::to_vec_pretty(&payload).map_err(|e| e.to_string())?;
                        write_private_bytes(&self.auth_dir.join("aixnn-codex.json"), &bytes)?;
                    }
                }
                AiToolId::Kimi if rec.auth_kind == "oauth" => {
                    if let Some(access) = secret.access_token.as_deref() {
                        let payload = serde_json::json!({
                            "type": "kimi",
                            "access_token": access,
                            "refresh_token": secret.refresh_token.as_deref().unwrap_or_default(),
                            "domain": secret.domain.as_deref().unwrap_or("com"),
                        });
                        let bytes = serde_json::to_vec_pretty(&payload).map_err(|e| e.to_string())?;
                        write_private_bytes(&self.auth_dir.join("aixnn-kimi.json"), &bytes)?;
                    }
                }
                AiToolId::Antigravity if rec.auth_kind == "oauth" => {
                    if let Some(access) = secret.access_token.as_deref() {
                        let payload = serde_json::json!({
                            "type": "antigravity",
                            "access_token": access,
                            "refresh_token": secret.refresh_token.as_deref().unwrap_or_default(),
                            "project_id": secret.project_id,
                            "email": rec.email,
                        });
                        let bytes = serde_json::to_vec_pretty(&payload).map_err(|e| e.to_string())?;
                        write_private_bytes(
                            &self.auth_dir.join("aixnn-antigravity.json"),
                            &bytes,
                        )?;
                    }
                }
                _ => {
                    // API-key or OpenAI-compatible providers (DeepSeek / Grok / Muse / WorkBuddy / Orca HTTP).
                    if let (Some(base), Some(key)) = (
                        secret.base_url.as_deref(),
                        secret.api_key.as_deref().or(secret.access_token.as_deref()),
                    ) {
                        openai_compat_blocks.push(format!(
                            "  - name: \"aixnn-{name}\"\n    base-url: \"{base}\"\n    api-key-entries:\n      - api-key: \"{key}\"",
                            name = tool_id.as_str(),
                            base = escape_yaml_str(base),
                            key = escape_yaml_str(key),
                        ));
                    }
                }
            }
        }

        let compat_section = if openai_compat_blocks.is_empty() {
            String::new()
        } else {
            format!(
                "openai-compatibility:\n{}\n",
                openai_compat_blocks.join("\n")
            )
        };

        let yaml = format!(
            "host: \"127.0.0.1\"\nport: {port}\nauth-dir: \"{}\"\napi-keys:\n  - \"{}\"\n{compat_section}",
            escape_yaml_str(&self.auth_dir.to_string_lossy()),
            escape_yaml_str(&self.internal_key),
        );
        write_private_bytes(&self.config_path, yaml.as_bytes())?;
        Ok(port)
    }

    /// Starts (or restarts) `cli-proxy-api` if the binary is installed.
    pub fn start_if_installed(&mut self, vault: &AiCredentialVault) -> Result<bool, String> {
        if crate::child_process_guard::is_app_shutting_down() {
            return Ok(false);
        }
        let bin = self.binary_path();
        if !bin.is_file() {
            return Ok(false);
        }
        self.stop();
        let port = self.sync_config_and_credentials(vault)?;
        let mut cmd = Command::new(&bin);
        cmd.arg("-config")
            .arg(&self.config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        crate::configure_background_command(&mut cmd);
        match cmd.spawn() {
            Ok(mut child) => {
                // 纳入全局生命周期守卫（Windows Job Object + 退出竞态拦截），防止主进程退出后残留。
                if crate::child_process_guard::bind_child_to_app_lifecycle(&mut child).is_err() {
                    return Ok(false);
                }
                self.child = Some(child);
                self.listen_port = Some(port);
                self.last_error = None;
                Ok(true)
            }
            Err(err) => {
                self.last_error = Some(format!("Failed to launch cli-proxy-api: {err}"));
                Err(self.last_error.clone().unwrap())
            }
        }
    }
}

/// Checks GitHub for the latest `router-for-me/CLIProxyAPI` release tag and matching archive URL.
pub async fn check_upstream_latest() -> Result<(String, Option<(String, String)>), String> {
    let client = crate::tls::http_client_builder()
        .timeout(Duration::from_secs(15))
        .user_agent("aixnn-ai-share/1.0")
        .build()
        .map_err(|e| e.to_string())?;

    if let Ok(resp) = client.get(UPSTREAM_LATEST_API).send().await {
        if resp.status().is_success() {
            if let Ok(rel) = resp.json::<GitHubRelease>().await {
                let ver = normalize_ver(&rel.tag_name);
                let asset = select_platform_asset(&rel.assets)
                    .map(|a| (a.name.clone(), a.browser_download_url.clone()));
                return Ok((ver, asset));
            }
        }
    }

    // Fallback to Atom feed if GitHub REST API is unauthenticated rate-limited.
    let atom = client
        .get(UPSTREAM_ATOM_FEED)
        .send()
        .await
        .map_err(|e| format!("Failed to reach upstream CLIProxyAPI releases: {e}"))?
        .text()
        .await
        .map_err(|e| e.to_string())?;
    let tag = parse_first_tag_from_atom(&atom)
        .ok_or_else(|| "Unable to parse latest CLIProxyAPI release tag".to_string())?;
    let ver = normalize_ver(&tag);
    let asset_name = expected_asset_name(&ver);
    let url = format!(
        "https://github.com/router-for-me/CLIProxyAPI/releases/download/{tag}/{asset_name}"
    );
    Ok((ver, Some((asset_name, url))))
}

/// Downloads and unpacks the latest upstream `CLIProxyAPI` archive into `cpa-core/`.
pub async fn download_and_install_upstream(
    manager: &mut CpaCoreManager,
    vault: &AiCredentialVault,
) -> Result<CliProxyCoreStatus, String> {
    let (ver, asset_opt) = check_upstream_latest().await?;
    manager.latest_version = Some(ver.clone());
    let (asset_name, url) = asset_opt
        .ok_or_else(|| "No matching CLIProxyAPI release archive for this OS/arch".to_string())?;

    let client = crate::tls::http_client_builder()
        .timeout(Duration::from_secs(120))
        .user_agent("aixnn-ai-share/1.0")
        .build()
        .map_err(|e| e.to_string())?;
    let bytes = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("Download failed: {e}"))?
        .error_for_status()
        .map_err(|e| format!("Download HTTP error: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("Failed reading archive bytes: {e}"))?;

    manager.stop();
    let stage = manager.base_dir.join("stage");
    let _ = fs::remove_dir_all(&stage);
    ensure_private_dir(&stage)?;

    if asset_name.ends_with(".tar.gz") || asset_name.ends_with(".tgz") {
        let gz = flate2::read::GzDecoder::new(Cursor::new(&bytes));
        let mut archive = tar::Archive::new(gz);
        archive
            .unpack(&stage)
            .map_err(|e| format!("Failed to unpack tar.gz archive: {e}"))?;
    } else if asset_name.ends_with(".zip") {
        let zip_path = stage.join("archive.zip");
        fs::write(&zip_path, &bytes).map_err(|e| e.to_string())?;
        extract_zip_cross_platform(&zip_path, &stage)?;
    } else {
        return Err(format!("Unsupported archive format: {asset_name}"));
    }

    let extracted_bin = find_binary_recursive(&stage)
        .ok_or_else(|| "Downloaded archive did not contain cli-proxy-api binary".to_string())?;
    let target_bin = manager.binary_path();
    fs::copy(&extracted_bin, &target_bin)
        .map_err(|e| format!("Failed to install cli-proxy-api binary: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("Failed to mark binary executable: {e}"))?;
    }
    let _ = fs::remove_dir_all(&stage);

    let meta = CoreMeta {
        version: ver,
        binary_name: CpaCoreManager::binary_filename().into(),
        installed_at: chrono::Utc::now().to_rfc3339(),
    };
    let meta_bytes = serde_json::to_vec_pretty(&meta).map_err(|e| e.to_string())?;
    write_private_bytes(&manager.base_dir.join(META_FILE), &meta_bytes)?;

    let _ = manager.start_if_installed(vault);
    Ok(manager.status())
}

fn find_binary_recursive(dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if let Some(found) = find_binary_recursive(&p) {
                return Some(found);
            }
        } else if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            let lower = name.to_ascii_lowercase();
            if lower == "cli-proxy-api"
                || lower == "cli-proxy-api.exe"
                || lower.starts_with("cliproxyapi")
                    && !lower.ends_with(".txt")
                    && !lower.ends_with(".md")
                    && !lower.ends_with(".yaml")
            {
                return Some(p);
            }
        }
    }
    None
}

fn extract_zip_cross_platform(zip_path: &Path, dest: &Path) -> Result<(), String> {
    let out = crate::configure_background_command(
        Command::new("tar")
            .arg("-xf")
            .arg(zip_path)
            .arg("-C")
            .arg(dest),
    )
    .output();
    if let Ok(o) = out {
        if o.status.success() {
            return Ok(());
        }
    }
    #[cfg(windows)]
    {
        let script = format!(
            "Expand-Archive -Path '{}' -DestinationPath '{}' -Force",
            zip_path.to_string_lossy().replace('\'', "''"),
            dest.to_string_lossy().replace('\'', "''"),
        );
        let out = crate::configure_background_command(
            Command::new("powershell").args(["-NoProfile", "-Command", &script]),
        )
        .output()
        .map_err(|e| format!("Failed to extract zip: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
    }
    Err("Unable to extract zip archive".into())
}

fn select_platform_asset(assets: &[GitHubAsset]) -> Option<&GitHubAsset> {
    let (os_key, arch_key, ext) = platform_asset_keys();
    assets.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        lower.contains(os_key)
            && lower.contains(arch_key)
            && lower.ends_with(ext)
            && !lower.contains("no-plugin")
    })
}

fn expected_asset_name(ver: &str) -> String {
    let (os_key, arch_key, ext) = platform_asset_keys();
    format!("CLIProxyAPI_{ver}_{os_key}_{arch_key}{ext}")
}

fn platform_asset_keys() -> (&'static str, &'static str, &'static str) {
    let os_key = if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    };
    let arch_key = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "amd64"
    };
    let ext = if cfg!(target_os = "windows") {
        ".zip"
    } else {
        ".tar.gz"
    };
    (os_key, arch_key, ext)
}

fn parse_first_tag_from_atom(atom: &str) -> Option<String> {
    let (_, after) = atom.split_once("/releases/tag/")?;
    let tag = after.split(['"', '<', '\'', ' ']).next()?.trim();
    (!tag.is_empty()).then(|| tag.to_string())
}

pub(crate) fn normalize_ver(raw: &str) -> String {
    raw.trim().trim_start_matches('v').to_string()
}

fn pick_loopback_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
        .unwrap_or(18318)
}

fn escape_yaml_str(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_loopback_cpa_config_without_exposing_0_0_0_0() {
        let root = std::env::temp_dir().join(format!("aixnn-cpa-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let vault = AiCredentialVault::at_dir_for_tests(root.join("vault")).unwrap();
        let mut mgr = CpaCoreManager::new(&root).unwrap();
        let port = mgr.sync_config_and_credentials(&vault).unwrap();
        assert!(port > 0);
        let yaml = fs::read_to_string(&mgr.config_path).unwrap();
        assert!(yaml.contains("host: \"127.0.0.1\""));
        assert!(!yaml.contains("0.0.0.0"));
        assert!(yaml.contains(mgr.internal_api_key()));

        let _ = fs::remove_dir_all(&root);
    }
}
