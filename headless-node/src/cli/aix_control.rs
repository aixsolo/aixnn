//! Headless `aixnn-cli` 的 `aix-control` 组件生命周期、按需下载与 `AXMC1\n` MCP 透传。
//!
//! 设计意图：
//! - 与桌面端保持完全一致的组件契约：默认关闭（`enabled = false`），开启时才按需从
//!   `https://dive.aixuc.com` 下载并做 HTTPS + SHA-256 fail-closed 校验；
//! - 版本检查与更新完全委托给 `aix-control update check|apply`，不在 `aixnn-cli` 内复制工具清单；
//! - 服务端通过 CTUN `Control`（`AXMC1\n`，上限 1 MiB）直接透传 MCP JSON-RPC 到 `aix-control mcp --stdio`；
//! - 客户端支持 `aixnn-cli control mcp --device <id> --stdio` 或 `--listen 127.0.0.1:<port>`（带 Bearer Token）。

use crate::ctun::{CtunConnection, CtunFrame, CtunStreamKind, GrantBinding};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, sync::Mutex as TokioMutex, time::timeout};

/// CTUN `Control` 通道上 `aix-control` MCP 透传帧固定前缀（与桌面端对齐）。
pub const AIX_CONTROL_MCP_PREFIX: &[u8] = b"AXMC1\n";
/// 严格对齐 `CtunStreamKind::Control.max_payload()`（1 MiB）。
const MAX_WIRE_BYTES: usize = 1024 * 1024;
const OPEN_TIMEOUT: Duration = Duration::from_secs(15);

/// `aix-control` 自托管版本管理域名与默认清单路径。
pub const AIX_CONTROL_UPDATE_DOMAIN: &str = "dive.aixuc.com";
pub const AIX_CONTROL_DEFAULT_BASE_URL: &str = "https://dive.aixuc.com";
const AIX_CONTROL_MANIFEST_PATH: &str = "/releases/aix-control/latest.json";
const COMPONENT_CONFIG_FILE: &str = "aix-control-component.json";

pub fn is_wire_payload(data: &[u8]) -> bool {
    data.starts_with(AIX_CONTROL_MCP_PREFIX)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub installed_version: Option<String>,
    #[serde(default)]
    pub last_download_at: Option<String>,
    #[serde(default = "default_update_domain")]
    pub update_domain: String,
}

fn default_update_domain() -> String {
    AIX_CONTROL_UPDATE_DOMAIN.to_owned()
}

impl Default for ComponentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            installed_version: None,
            last_download_at: None,
            update_domain: default_update_domain(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WireRequest {
    Status,
    JsonRpc { payload: Value },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteStatus {
    pub enabled: bool,
    pub installed: bool,
    #[serde(default)]
    pub version: Option<String>,
    pub update_domain: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WireResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub payload: Option<Value>,
    #[serde(default)]
    pub status: Option<RemoteStatus>,
}

#[derive(Debug, Clone, Deserialize)]
struct ReleaseTarget {
    url: String,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    archive: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ReleaseManifest {
    version: String,
    #[serde(default, alias = "platforms")]
    targets: BTreeMap<String, ReleaseTarget>,
}

pub fn encode_request(req: &WireRequest) -> Result<Vec<u8>, String> {
    let mut out = Vec::from(AIX_CONTROL_MCP_PREFIX);
    let body = serde_json::to_vec(req).map_err(|e| format!("Failed encoding AXMC1 request: {e}"))?;
    out.extend_from_slice(&body);
    if out.len() > MAX_WIRE_BYTES {
        return Err("AXMC1 request exceeds 1 MiB CTUN Control limit".into());
    }
    Ok(out)
}

pub fn decode_request(data: &[u8]) -> Result<WireRequest, String> {
    if !is_wire_payload(data) || data.len() > MAX_WIRE_BYTES {
        return Err("Malformed AXMC1 request frame".into());
    }
    serde_json::from_slice(&data[AIX_CONTROL_MCP_PREFIX.len()..])
        .map_err(|e| format!("Invalid AXMC1 request JSON: {e}"))
}

pub fn encode_response(resp: &WireResponse) -> Result<Vec<u8>, String> {
    let mut out = Vec::from(AIX_CONTROL_MCP_PREFIX);
    let body =
        serde_json::to_vec(resp).map_err(|e| format!("Failed encoding AXMC1 response: {e}"))?;
    out.extend_from_slice(&body);
    if out.len() > MAX_WIRE_BYTES {
        return Err("AXMC1 response exceeds 1 MiB CTUN Control limit".into());
    }
    Ok(out)
}

pub fn decode_response(data: &[u8]) -> Result<WireResponse, String> {
    if !is_wire_payload(data) || data.len() > MAX_WIRE_BYTES {
        return Err("Malformed AXMC1 response frame".into());
    }
    serde_json::from_slice(&data[AIX_CONTROL_MCP_PREFIX.len()..])
        .map_err(|e| format!("Invalid AXMC1 response JSON: {e}"))
}

fn binary_name() -> &'static str {
    if cfg!(windows) {
        "aix-control.exe"
    } else {
        "aix-control"
    }
}

pub fn load_config(state_dir: &Path) -> ComponentConfig {
    let path = state_dir.join(COMPONENT_CONFIG_FILE);
    let Ok(raw) = fs::read_to_string(&path) else {
        return ComponentConfig::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_config(state_dir: &Path, cfg: &ComponentConfig) -> Result<(), String> {
    fs::create_dir_all(state_dir)
        .map_err(|e| format!("Failed creating state dir for aix-control config: {e}"))?;
    let path = state_dir.join(COMPONENT_CONFIG_FILE);
    let tmp = state_dir.join(format!("{COMPONENT_CONFIG_FILE}.tmp.{}", std::process::id()));
    let body = serde_json::to_vec_pretty(cfg)
        .map_err(|e| format!("Failed serializing aix-control config: {e}"))?;
    fs::write(&tmp, body).map_err(|e| format!("Failed writing aix-control config tmp: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("Failed committing aix-control config: {e}")
    })
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// 二进制查找优先级：`AIX_CONTROL_BIN` -> `<state_dir>/bin/aix-control[.exe]` -> 同级 -> `PATH`。
pub fn resolve_binary(state_dir: &Path) -> Option<(PathBuf, String)> {
    if let Some(p) = std::env::var_os("AIX_CONTROL_BIN").map(PathBuf::from) {
        if p.is_file() {
            return Some((p, "env_override".to_owned()));
        }
    }
    let managed = state_dir.join("bin").join(binary_name());
    if managed.is_file() {
        return Some((managed, "managed_runtime".to_owned()));
    }
    if let Some(sib) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(binary_name())))
    {
        if sib.is_file() {
            return Some((sib, "bundled_sibling".to_owned()));
        }
    }
    if let Some(path_bin) = find_in_path(binary_name()) {
        return Some((path_bin, "system_path".to_owned()));
    }
    None
}

fn probe_version(bin: &Path) -> Option<String> {
    let out = Command::new(bin).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// 供 `device-info-v1` 与 `AXMC1 Status` 返回紧凑组件状态摘要。
pub fn remote_status_summary(state_dir: &Path) -> RemoteStatus {
    let cfg = load_config(state_dir);
    let resolved = resolve_binary(state_dir);
    let version = resolved
        .as_ref()
        .and_then(|(p, _)| probe_version(p))
        .or(cfg.installed_version);
    RemoteStatus {
        enabled: cfg.enabled,
        installed: resolved.is_some(),
        version,
        update_domain: AIX_CONTROL_UPDATE_DOMAIN.to_owned(),
    }
}

fn is_loopback_http(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("http://127.0.0.1:")
        || lower.starts_with("http://127.0.0.1/")
        || lower.starts_with("http://localhost:")
        || lower.starts_with("http://localhost/")
        || lower.starts_with("http://[::1]:")
        || lower.starts_with("http://[::1]/")
}

fn validate_download_url(url: &str, allow_loopback_http: bool) -> Result<(), String> {
    let lower = url.trim().to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Ok(());
    }
    if allow_loopback_http && is_loopback_http(url) {
        return Ok(());
    }
    Err(format!(
        "Refusing non-HTTPS aix-control download URL `{url}`"
    ))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn verify_sha256_if_present(bytes: &[u8], expected: Option<&str>) -> Result<(), String> {
    let Some(exp_raw) = expected.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let expected_norm = exp_raw
        .strip_prefix("sha256:")
        .or_else(|| exp_raw.strip_prefix("SHA256:"))
        .unwrap_or(exp_raw)
        .trim()
        .to_ascii_lowercase();
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let actual = hex_encode(&hasher.finalize());
    if actual != expected_norm {
        return Err(format!(
            "aix-control SHA-256 mismatch: expected {expected_norm}, got {actual}"
        ));
    }
    Ok(())
}

fn platform_target_candidates(os: &str, arch: &str) -> Vec<String> {
    let lower_os = os.to_ascii_lowercase();
    let norm_os = match lower_os.as_str() {
        "macos" | "darwin" => "macos",
        "linux" => "linux",
        "windows" => "windows",
        other => other,
    };
    let lower_arch = arch.to_ascii_lowercase();
    let norm_arch = match lower_arch.as_str() {
        "aarch64" | "arm64" => "aarch64",
        "x86_64" | "x64" | "amd64" => "x86_64",
        other => other,
    };
    let mut keys = vec![format!("{norm_os}-{norm_arch}")];
    match (norm_os, norm_arch) {
        ("macos", "aarch64") => {
            keys.extend(["darwin-arm64", "darwin-aarch64", "macos-arm64"].map(str::to_owned));
        }
        ("macos", "x86_64") => {
            keys.extend(["darwin-x64", "darwin-x86_64", "macos-x64"].map(str::to_owned));
        }
        ("linux", "x86_64") => keys.extend(["linux-x64", "linux-amd64"].map(str::to_owned)),
        ("linux", "aarch64") => keys.push("linux-arm64".to_owned()),
        ("windows", "x86_64") => {
            keys.extend(["windows-x64", "win32-x64", "windows-amd64"].map(str::to_owned));
        }
        ("windows", "aarch64") => {
            keys.extend(["windows-arm64", "win32-arm64"].map(str::to_owned));
        }
        _ => {}
    }
    keys
}

fn resolve_manifest_candidates(base_url_override: Option<&str>) -> (Vec<String>, bool) {
    if let Some(raw) = base_url_override.map(str::trim).filter(|s| !s.is_empty()) {
        let allow_loopback = is_loopback_http(raw);
        if raw.ends_with(".json") {
            return (vec![raw.to_owned()], allow_loopback);
        }
        let base = raw.trim_end_matches('/');
        return (
            vec![
                format!("{base}{AIX_CONTROL_MANIFEST_PATH}"),
                format!("{base}/latest.json"),
            ],
            allow_loopback,
        );
    }
    if let Ok(explicit) = std::env::var("AIX_CONTROL_MANIFEST_URL") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return (vec![trimmed.to_owned()], is_loopback_http(trimmed));
        }
    }
    let base = std::env::var("AIX_CONTROL_UPDATE_BASE_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| AIX_CONTROL_DEFAULT_BASE_URL.to_owned());
    let allow_loopback = is_loopback_http(&base);
    (
        vec![
            format!("{base}{AIX_CONTROL_MANIFEST_PATH}"),
            format!("{base}/latest.json"),
        ],
        allow_loopback,
    )
}

fn find_binary_recursive(dir: &Path) -> Option<PathBuf> {
    let target = binary_name();
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if let Some(found) = find_binary_recursive(&p) {
                return Some(found);
            }
        } else if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            let lower = name.to_ascii_lowercase();
            if lower == target
                || (lower.starts_with("aix-control")
                    && !lower.ends_with(".json")
                    && !lower.ends_with(".txt")
                    && !lower.ends_with(".md")
                    && !lower.ends_with(".sha256")
                    && !lower.ends_with(".tar.gz")
                    && !lower.ends_with(".tgz")
                    && !lower.ends_with(".zip"))
            {
                return Some(p);
            }
        }
    }
    None
}

fn detect_archive_kind(url: &str, declared: Option<&str>) -> &'static str {
    if let Some(hint) = declared.map(|s| s.trim().to_ascii_lowercase()) {
        if hint.contains("tar") || hint.contains("tgz") {
            return "tar.gz";
        }
        if hint.contains("zip") {
            return "zip";
        }
        if hint.contains("raw") || hint.contains("bin") || hint.contains("exe") {
            return "raw";
        }
    }
    let clean = url.split('?').next().unwrap_or(url).to_ascii_lowercase();
    if clean.ends_with(".tar.gz") || clean.ends_with(".tgz") {
        "tar.gz"
    } else if clean.ends_with(".zip") {
        "zip"
    } else {
        "raw"
    }
}

/// 按需从 `dive.aixuc.com` 下载并校验安装 `aix-control` 到 `<state_dir>/bin/`。
pub async fn download_binary(
    state_dir: &Path,
    base_url_override: Option<&str>,
) -> Result<(PathBuf, Option<String>), String> {
    let (candidates, allow_loopback) = resolve_manifest_candidates(base_url_override);
    const MAX_DOWNLOAD_BYTES: usize = 128 * 1024 * 1024;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent("aixnn-cli-aix-control-loader/1.0")
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("Too many redirects while downloading aix-control");
            }
            if validate_download_url(attempt.url().as_str(), allow_loopback).is_ok() {
                attempt.follow()
            } else {
                attempt.error("Refused redirect to non-HTTPS aix-control URL")
            }
        }))
        .build()
        .map_err(|e| format!("HTTP client init failed: {e}"))?;

    let mut manifest_opt: Option<(String, ReleaseManifest)> = None;
    let mut last_err = String::new();
    for url in candidates {
        if let Err(err) = validate_download_url(&url, allow_loopback) {
            last_err = err;
            continue;
        }
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.json::<ReleaseManifest>().await {
                Ok(m) => {
                    manifest_opt = Some((url, m));
                    break;
                }
                Err(e) => last_err = format!("Invalid manifest JSON from `{url}`: {e}"),
            },
            Ok(resp) => last_err = format!("Failed fetching `{url}`: HTTP {}", resp.status()),
            Err(e) => last_err = format!("Failed reaching `{AIX_CONTROL_UPDATE_DOMAIN}`: {e}"),
        }
    }
    let (manifest_url, manifest) = manifest_opt.ok_or_else(|| {
        if last_err.is_empty() {
            format!("Unable to fetch aix-control manifest from {AIX_CONTROL_UPDATE_DOMAIN}")
        } else {
            last_err
        }
    })?;

    let target = platform_target_candidates(std::env::consts::OS, std::env::consts::ARCH)
        .into_iter()
        .find_map(|key| manifest.targets.get(&key))
        .ok_or_else(|| {
            format!(
                "No aix-control release target for {}-{} in `{manifest_url}`",
                std::env::consts::OS,
                std::env::consts::ARCH
            )
        })?;
    validate_download_url(&target.url, allow_loopback)?;

    let resp = client
        .get(&target.url)
        .send()
        .await
        .map_err(|e| format!("Download failed: {e}"))?
        .error_for_status()
        .map_err(|e| format!("Download HTTP error: {e}"))?;
    if resp.content_length().is_some_and(|n| n > MAX_DOWNLOAD_BYTES as u64) {
        return Err("aix-control download exceeds 128 MiB limit".to_owned());
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Failed reading download body: {e}"))?;
    if bytes.len() > MAX_DOWNLOAD_BYTES {
        return Err("aix-control download body exceeds 128 MiB limit".to_owned());
    }
    verify_sha256_if_present(&bytes, target.sha256.as_deref())?;

    let bin_dir = state_dir.join("bin");
    fs::create_dir_all(&bin_dir).map_err(|e| format!("Failed creating bin dir: {e}"))?;
    let stage = bin_dir.join(format!(".aix-control-stage-{}", std::process::id()));
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage).map_err(|e| format!("Failed creating stage dir: {e}"))?;

    let kind = detect_archive_kind(&target.url, target.archive.as_deref());
    let install_res: Result<PathBuf, String> = (|| {
        let staged_bin = match kind {
            "tar.gz" => {
                let archive_path = stage.join("payload.tar.gz");
                fs::write(&archive_path, &bytes).map_err(|e| e.to_string())?;
                let out = Command::new("tar")
                    .args([
                        "-xzf",
                        &archive_path.to_string_lossy(),
                        "-C",
                        &stage.to_string_lossy(),
                    ])
                    .output()
                    .map_err(|e| format!("Failed invoking tar: {e}"))?;
                if !out.status.success() {
                    return Err(format!(
                        "Failed extracting tar.gz: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
                let _ = fs::remove_file(&archive_path);
                find_binary_recursive(&stage)
                    .ok_or_else(|| "Archive missing aix-control binary".to_owned())?
            }
            "zip" => {
                let archive_path = stage.join("payload.zip");
                fs::write(&archive_path, &bytes).map_err(|e| e.to_string())?;
                #[cfg(windows)]
                {
                    let script = format!(
                        "Expand-Archive -Force -Path '{}' -DestinationPath '{}'",
                        archive_path.to_string_lossy().replace('\'', "''"),
                        stage.to_string_lossy().replace('\'', "''")
                    );
                    let out = Command::new("powershell")
                        .args(["-NoProfile", "-Command", &script])
                        .output()
                        .map_err(|e| format!("Failed invoking Expand-Archive: {e}"))?;
                    if !out.status.success() {
                        return Err("Failed extracting zip".to_owned());
                    }
                }
                #[cfg(not(windows))]
                {
                    let out = Command::new("unzip")
                        .args([
                            "-o",
                            &archive_path.to_string_lossy(),
                            "-d",
                            &stage.to_string_lossy(),
                        ])
                        .output()
                        .map_err(|e| format!("Failed invoking unzip: {e}"))?;
                    if !out.status.success() {
                        return Err("Failed extracting zip".to_owned());
                    }
                }
                let _ = fs::remove_file(&archive_path);
                find_binary_recursive(&stage)
                    .ok_or_else(|| "Zip missing aix-control binary".to_owned())?
            }
            _ => {
                let raw = stage.join(binary_name());
                fs::write(&raw, &bytes).map_err(|e| e.to_string())?;
                raw
            }
        };

        let target_bin = bin_dir.join(binary_name());
        let tmp = bin_dir.join(format!(".{}.tmp.{}", binary_name(), std::process::id()));
        fs::copy(&staged_bin, &tmp).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("Failed setting executable bit: {e}"))?;
        }
        #[cfg(windows)]
        {
            let backup = bin_dir.join("aix-control.exe.old");
            let _ = fs::remove_file(&backup);
            if target_bin.exists() {
                let _ = fs::rename(&target_bin, &backup);
            }
            fs::rename(&tmp, &target_bin).map_err(|e| {
                let _ = fs::rename(&backup, &target_bin);
                let _ = fs::remove_file(&tmp);
                e.to_string()
            })?;
            let _ = fs::remove_file(&backup);
        }
        #[cfg(not(windows))]
        {
            fs::rename(&tmp, &target_bin).map_err(|e| {
                let _ = fs::remove_file(&tmp);
                e.to_string()
            })?;
        }
        Ok(target_bin)
    })();
    let _ = fs::remove_dir_all(&stage);

    let path = install_res?;
    let ver = probe_version(&path).or(Some(manifest.version));
    Ok((path, ver))
}

/// 启用组件（缺失时按需从 `dive.aixuc.com` 下载）或关闭组件。
pub async fn set_enabled(state_dir: &Path, enabled: bool) -> Result<RemoteStatus, String> {
    if !enabled {
        let mut cfg = load_config(state_dir);
        cfg.enabled = false;
        save_config(state_dir, &cfg)?;
        return Ok(remote_status_summary(state_dir));
    }
    let mut cfg = load_config(state_dir);
    if resolve_binary(state_dir).is_none() {
        let (_path, ver) = download_binary(state_dir, None).await?;
        cfg.installed_version = ver;
        cfg.last_download_at = Some(chrono::Utc::now().to_rfc3339());
    }
    cfg.enabled = true;
    cfg.update_domain = AIX_CONTROL_UPDATE_DOMAIN.to_owned();
    save_config(state_dir, &cfg)?;
    Ok(remote_status_summary(state_dir))
}

/// 委托 `aix-control` 自身向 `dive.aixuc.com` 检查或执行更新。
pub fn run_self_update(state_dir: &Path, apply: bool) -> Result<Value, String> {
    let (bin, src) = resolve_binary(state_dir).ok_or_else(|| {
        "aix-control binary not found; run `aixnn-cli control enable` first".to_owned()
    })?;
    let sub = if apply { "apply" } else { "check" };
    let mut cmd = Command::new(&bin);
    cmd.args(["update", sub]);
    // 非受管且非环境变量覆盖源时重定向安装至 `<state_dir>/bin/`，避免只读目录权限错误
    if apply && src != "env_override" && src != "managed_runtime" {
        let managed = state_dir.join("bin").join(binary_name());
        cmd.arg("--target-path").arg(managed);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("Failed invoking aix-control update {sub}: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(if !stderr.is_empty() { stderr } else { stdout });
    }
    let val: Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("Invalid aix-control update JSON: {e}"))?;
    if apply {
        if let Some(new_ver) = val.get("new_version").and_then(Value::as_str) {
            let mut cfg = load_config(state_dir);
            cfg.installed_version = Some(new_ver.to_owned());
            cfg.last_download_at = Some(chrono::Utc::now().to_rfc3339());
            let _ = save_config(state_dir, &cfg);
        }
    }
    Ok(val)
}

/// 从 CLI 参数中提取 `--api-key` 并改写为 `AIX_CONTROL_SET_API_KEY` 环境变量引用，避免秘密进入进程 `argv`。
pub fn redact_cli_secret_args(args: &[String]) -> (Vec<String>, Option<String>) {
    let mut sanitized = Vec::with_capacity(args.len() + 1);
    let mut extracted_secret: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        let cur = &args[i];
        if cur == "--api-key" {
            if let Some(val) = args.get(i + 1) {
                if !val.trim().is_empty() {
                    extracted_secret = Some(val.clone());
                    sanitized.push("--api-key-env".to_owned());
                    sanitized.push("AIX_CONTROL_SET_API_KEY".to_owned());
                }
                i += 2;
                continue;
            }
        } else if let Some(val) = cur.strip_prefix("--api-key=") {
            if !val.trim().is_empty() {
                extracted_secret = Some(val.to_owned());
                sanitized.push("--api-key-env".to_owned());
                sanitized.push("AIX_CONTROL_SET_API_KEY".to_owned());
            }
            i += 1;
            continue;
        }
        sanitized.push(cur.clone());
        i += 1;
    }
    (sanitized, extracted_secret)
}

/// 在本机受管 `aix-control` 上执行子命令（用于 `control provider` 与 `control ask`），自动剥离明文 `--api-key`。
pub fn run_managed_cli(state_dir: &Path, args: &[String]) -> Result<Value, String> {
    let cfg = load_config(state_dir);
    if !cfg.enabled {
        return Err("aix-control component is disabled; run `aixnn-cli control enable` first".to_owned());
    }
    let (bin, _) = resolve_binary(state_dir).ok_or_else(|| {
        "aix-control binary not found; run `aixnn-cli control enable` first".to_owned()
    })?;
    let (safe_args, api_key_secret) = redact_cli_secret_args(args);
    let mut cmd = Command::new(&bin);
    if let Some(secret) = api_key_secret {
        cmd.env("AIX_CONTROL_SET_API_KEY", secret);
    }
    let out = cmd
        .args(&safe_args)
        .output()
        .map_err(|e| format!("Failed executing aix-control CLI: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("aix-control exited with {:?}", out.status.code())
        };
        return Err(detail);
    }
    if stdout.is_empty() {
        return Ok(json!({ "ok": true }));
    }
    serde_json::from_str::<Value>(&stdout)
        .map_err(|e| format!("Invalid JSON from aix-control CLI: {e}"))
}

/// 一次性透传单条 MCP JSON-RPC 到 `aix-control mcp --stdio`（零硬编码工具清单）。
pub fn forward_mcp_jsonrpc_oneshot(state_dir: &Path, request: &Value) -> Result<Value, String> {
    let cfg = load_config(state_dir);
    if !cfg.enabled {
        return Err("aix-control component is disabled on this device".to_owned());
    }
    let (bin, _) = resolve_binary(state_dir).ok_or_else(|| {
        "aix-control binary not found; run `aixnn-cli control enable` first".to_owned()
    })?;
    let mut child = Command::new(&bin)
        .args(["mcp", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed launching aix-control mcp --stdio: {e}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "aix-control mcp --stdio missing stdin".to_owned())?;
    let stdout_raw = child
        .stdout
        .take()
        .ok_or_else(|| "aix-control mcp --stdio missing stdout".to_owned())?;
    let serialized =
        serde_json::to_string(request).map_err(|e| format!("Failed serializing MCP JSON: {e}"))?;
    stdin
        .write_all(format!("{serialized}\n").as_bytes())
        .and_then(|_| stdin.flush())
        .map_err(|e| format!("Failed writing MCP request to aix-control: {e}"))?;
    drop(stdin);
    let mut reader = BufReader::new(stdout_raw);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("Failed reading MCP response: {e}"))?;
    let _ = child.wait();
    if n == 0 || line.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str::<Value>(line.trim())
        .map_err(|e| format!("Invalid MCP response JSON from aix-control: {e}"))
}

/// 服务端接收 `AXMC1\n` 帧并生成对应的 `AXMC1\n` 响应字节。
pub async fn handle_wire_request(state_dir: &Path, raw_payload: &[u8]) -> Vec<u8> {
    let resp = match decode_request(raw_payload) {
        Err(err) => WireResponse {
            ok: false,
            error: Some(err),
            payload: None,
            status: None,
        },
        Ok(WireRequest::Status) => WireResponse {
            ok: true,
            error: None,
            payload: None,
            status: Some(remote_status_summary(state_dir)),
        },
        Ok(WireRequest::JsonRpc { payload }) => {
            let sd = state_dir.to_path_buf();
            match tokio::task::spawn_blocking(move || forward_mcp_jsonrpc_oneshot(&sd, &payload))
                .await
            {
                Ok(Ok(reply)) => WireResponse {
                    ok: true,
                    error: None,
                    payload: Some(reply),
                    status: None,
                },
                Ok(Err(err)) => WireResponse {
                    ok: false,
                    error: Some(err),
                    payload: None,
                    status: None,
                },
                Err(e) => WireResponse {
                    ok: false,
                    error: Some(format!("aix-control worker failed: {e}")),
                    payload: None,
                    status: None,
                },
            }
        }
    };
    encode_response(&resp).unwrap_or_else(|_| b"TOOL_ERR:UNSUPPORTED".to_vec())
}

/// 客户端在已建立的 CTUN 连接上发送一次 `AXMC1\n` 请求并读取绑定响应。
pub async fn send_wire_request(
    connection: &CtunConnection,
    binding: &GrantBinding,
    lock: &Arc<TokioMutex<()>>,
    req: &WireRequest,
) -> Result<WireResponse, String> {
    let payload = encode_request(req)?;
    let _guard = lock.lock().await;
    connection
        .send(CtunFrame {
            kind: CtunStreamKind::Control,
            binding: binding.clone(),
            payload,
        })
        .await
        .map_err(|e| format!("Failed sending AXMC1 request: {e}"))?;
    let frame = timeout(OPEN_TIMEOUT, connection.recv_bound(binding))
        .await
        .map_err(|_| "Timed out waiting for remote aix-control response".to_owned())?
        .map_err(|e| format!("Failed receiving AXMC1 response: {e}"))?;
    if frame.kind != CtunStreamKind::Control {
        return Err("Unexpected stream kind in AXMC1 response".into());
    }
    if frame.payload.starts_with(b"TOOL_ERR:") {
        let code = String::from_utf8_lossy(&frame.payload);
        return Err(format!("Remote device denied aix-control ({code})"));
    }
    decode_response(&frame.payload)
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn generate_bearer_token() -> Result<String, String> {
    let mut raw = [0u8; 24];
    getrandom::fill(&mut raw).map_err(|_| "RNG unavailable for MCP bridge token".to_owned())?;
    Ok(format!("aixctl_cli_{}", URL_SAFE_NO_PAD.encode(raw)))
}

#[derive(Clone)]
struct CliBridgeCtx {
    device_id: String,
    bearer_token: String,
    connection: CtunConnection,
    binding: GrantBinding,
    lock: Arc<TokioMutex<()>>,
}

async fn cli_bridge_health(State(ctx): State<CliBridgeCtx>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "service": "aixnn-cli-remote-aix-control-mcp",
        "device_id": ctx.device_id,
        "passthrough": true,
    }))
}

async fn cli_bridge_mcp_post(
    State(ctx): State<CliBridgeCtx>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    let provided = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .unwrap_or("")
        .trim();
    if !constant_time_eq_bytes(provided.as_bytes(), ctx.bearer_token.as_bytes()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    match send_wire_request(
        &ctx.connection,
        &ctx.binding,
        &ctx.lock,
        &WireRequest::JsonRpc { payload },
    )
    .await
    {
        Ok(resp) if resp.ok => match resp.payload {
            Some(v) if !v.is_null() => (StatusCode::OK, Json(v)).into_response(),
            _ => (StatusCode::ACCEPTED, Json(json!({}))).into_response(),
        },
        Ok(resp) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "jsonrpc": "2.0",
                "error": { "code": -32000, "message": resp.error.unwrap_or_default() }
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "jsonrpc": "2.0", "error": { "code": -32001, "message": err } })),
        )
            .into_response(),
    }
}

/// 在 `aixnn-cli` 客户端启动远程 MCP 透传桥（`stdio` 或 `127.0.0.1:<port>` HTTP）。
pub async fn run_remote_mcp_bridge(
    device_id: &str,
    connection: CtunConnection,
    binding: GrantBinding,
    listen: Option<SocketAddr>,
    stdio_mode: bool,
    json_output: bool,
) -> Result<(), String> {
    let lock = Arc::new(TokioMutex::new(()));
    if stdio_mode {
        let stdin = std::io::stdin();
        let mut stdout = std::io::stdout();
        for line in stdin.lock().lines() {
            let Ok(raw) = line else { break };
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(payload) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            match send_wire_request(
                &connection,
                &binding,
                &lock,
                &WireRequest::JsonRpc { payload },
            )
            .await
            {
                Ok(resp) if resp.ok => {
                    if let Some(reply) = resp.payload.filter(|v| !v.is_null()) {
                        let _ = writeln!(stdout, "{}", serde_json::to_string(&reply).unwrap_or_default());
                        let _ = stdout.flush();
                    }
                }
                Ok(resp) => {
                    let err_reply = json!({
                        "jsonrpc": "2.0",
                        "error": { "code": -32000, "message": resp.error.unwrap_or_default() }
                    });
                    let _ = writeln!(stdout, "{}", serde_json::to_string(&err_reply).unwrap_or_default());
                    let _ = stdout.flush();
                }
                Err(err) => {
                    let err_reply = json!({
                        "jsonrpc": "2.0",
                        "error": { "code": -32001, "message": err }
                    });
                    let _ = writeln!(stdout, "{}", serde_json::to_string(&err_reply).unwrap_or_default());
                    let _ = stdout.flush();
                }
            }
        }
        return Ok(());
    }

    let bind_addr = listen.unwrap_or_else(|| "127.0.0.1:18892".parse().expect("valid loopback"));
    if !bind_addr.ip().is_loopback() {
        return Err("--listen must bind a loopback address (e.g. 127.0.0.1:18892)".into());
    }
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("Failed binding {bind_addr}: {e}"))?;
    let bound = listener.local_addr().map_err(|e| e.to_string())?;
    let bearer_token = generate_bearer_token()?;
    if json_output {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "device_id": device_id,
                "listen": bound.to_string(),
                "mcp_url": format!("http://{bound}/mcp"),
                "bearer_token": bearer_token,
            }))
            .unwrap_or_default()
        );
    } else {
        println!("aix-control remote MCP bridge listening on http://{bound}/mcp");
        println!("Authorization: Bearer {bearer_token}");
    }
    let ctx = CliBridgeCtx {
        device_id: device_id.to_owned(),
        bearer_token,
        connection: connection.clone(),
        binding,
        lock,
    };
    let app = Router::new()
        .route("/health", get(cli_bridge_health))
        .route("/mcp", axum::routing::post(cli_bridge_mcp_post))
        .with_state(ctx);
    let _ = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = connection.closed() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        })
        .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_disabled_and_persists() {
        let dir = std::env::temp_dir().join(format!(
            "aixnn_cli_ctl_cfg_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = fs::create_dir_all(&dir);
        let init = load_config(&dir);
        assert!(!init.enabled);
        assert_eq!(init.update_domain, AIX_CONTROL_UPDATE_DOMAIN);

        save_config(
            &dir,
            &ComponentConfig {
                enabled: true,
                installed_version: Some("0.4.0".into()),
                last_download_at: None,
                update_domain: AIX_CONTROL_UPDATE_DOMAIN.into(),
            },
        )
        .unwrap();
        let reloaded = load_config(&dir);
        assert!(reloaded.enabled);
        assert_eq!(reloaded.installed_version.as_deref(), Some("0.4.0"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn axmc1_wire_roundtrip_and_disabled_fail_closed() {
        let req = WireRequest::JsonRpc {
            payload: json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        };
        let encoded = encode_request(&req).unwrap();
        assert!(is_wire_payload(&encoded));
        let decoded = decode_request(&encoded).unwrap();
        match decoded {
            WireRequest::JsonRpc { payload } => assert_eq!(payload["id"], 1),
            _ => panic!("expected JsonRpc"),
        }

        let dir = std::env::temp_dir().join(format!(
            "aixnn_cli_ctl_off_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = fs::create_dir_all(&dir);
        let err = forward_mcp_jsonrpc_oneshot(
            &dir,
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        )
        .unwrap_err();
        assert!(err.contains("disabled"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sha256_check_rejects_mismatch() {
        let data = b"hello-aix-control";
        let mut h = Sha256::new();
        h.update(data);
        let good = hex_encode(&h.finalize());
        assert!(verify_sha256_if_present(data, Some(&good)).is_ok());
        assert!(verify_sha256_if_present(data, Some("bad000")).is_err());
    }

    #[test]
    fn redact_cli_secret_args_moves_api_key_out_of_argv() {
        let raw = vec![
            "provider".to_owned(),
            "set".to_owned(),
            "--api-key".to_owned(),
            "sk-headless-secret".to_owned(),
        ];
        let (safe, secret) = redact_cli_secret_args(&raw);
        assert_eq!(secret.as_deref(), Some("sk-headless-secret"));
        assert!(!safe.iter().any(|a| a.contains("sk-headless-secret")));
        assert!(safe.windows(2).any(|w| w == ["--api-key-env", "AIX_CONTROL_SET_API_KEY"]));
    }
}
