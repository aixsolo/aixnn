//! `aix-control` 跨平台控制 CLI 托管、按需下载与 Sidecar 管理器（AIXNN 桌面端）。
//!
//! 设计意图：
//! - 作为设备可选组件默认关闭（`enabled = false`），开启后才按需从 `https://dive.aixuc.com` 下载
//!   对应平台二进制到 `<app_data_dir>/bin/aix-control[.exe]`（强制 HTTPS + SHA-256 fail-closed 校验）；
//! - `aix-control` 的版本检查与自更新完全由其自身负责：宿主通过调用 `aix-control update check|apply`
//!   协同完成版本管理，避免在 AIXNN 中维护两套版本逻辑；
//! - 默认以 `sidecar --mode cli --exit-with-parent` 运行（零常驻监听端口），支持内联 MCP JSON-RPC 透传
//!   （`{"id": N, "mcp": { ... }}`），旧版本不支持时自动回退至一次性 `aix-control mcp --stdio`，
//!   宿主侧零硬编码工具清单，确保接口与 MCP 始终同步更新；
//! - 二进制查找优先级：`AIX_CONTROL_BIN` -> `<app_data_dir>/bin/aix-control[.exe]` ->
//!   与 `aixnn[.exe]` 同级的 `aix-control[.exe]` -> 系统 `PATH`。

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Manager, State};

pub const DEFAULT_AIX_CONTROL_MCP_PORT: u16 = 18890;
pub const SUPPORTED_MODES: [&str; 5] = ["cli", "sidecar", "mcp-stdio", "mcp-http", "daemon"];
/// `aix-control` 自托管版本管理域名。
pub const AIX_CONTROL_UPDATE_DOMAIN: &str = "dive.aixuc.com";
/// `aix-control` 默认版本管理基础 URL。
pub const AIX_CONTROL_DEFAULT_BASE_URL: &str = "https://dive.aixuc.com";
const AIX_CONTROL_MANIFEST_PATH: &str = "/releases/aix-control/latest.json";
const COMPONENT_CONFIG_FILE: &str = "aix-control-component.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AixControlMode {
    #[default]
    Cli,
    McpHttp,
}

impl AixControlMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::McpHttp => "mcp-http",
        }
    }

    pub fn parse_mode(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cli" | "sidecar" => Ok(Self::Cli),
            "mcp" | "mcp-http" | "mcp_http" => Ok(Self::McpHttp),
            other => Err(format!(
                "Unsupported aix-control mode `{other}` (expected `cli`, `sidecar`, or `mcp-http`)"
            )),
        }
    }
}

/// 持久化在 `<app_data_dir>/aix-control-component.json` 的组件开关与模式配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AixControlComponentConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: AixControlMode,
    #[serde(default = "default_mcp_http_port")]
    pub mcp_http_port: u16,
    #[serde(default)]
    pub installed_version: Option<String>,
    #[serde(default)]
    pub last_download_at: Option<String>,
    #[serde(default = "default_update_domain")]
    pub update_domain: String,
}

fn default_mcp_http_port() -> u16 {
    DEFAULT_AIX_CONTROL_MCP_PORT
}

fn default_update_domain() -> String {
    AIX_CONTROL_UPDATE_DOMAIN.to_owned()
}

impl Default for AixControlComponentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: AixControlMode::Cli,
            mcp_http_port: DEFAULT_AIX_CONTROL_MCP_PORT,
            installed_version: None,
            last_download_at: None,
            update_domain: default_update_domain(),
        }
    }
}

pub fn component_config_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join(COMPONENT_CONFIG_FILE)
}

pub fn load_component_config(app_data_dir: &Path) -> AixControlComponentConfig {
    let path = component_config_path(app_data_dir);
    let Ok(raw) = fs::read_to_string(&path) else {
        return AixControlComponentConfig::default();
    };
    serde_json::from_str::<AixControlComponentConfig>(&raw).unwrap_or_default()
}

pub fn save_component_config(
    app_data_dir: &Path,
    cfg: &AixControlComponentConfig,
) -> Result<(), String> {
    fs::create_dir_all(app_data_dir)
        .map_err(|e| format!("Failed creating app data dir for aix-control config: {e}"))?;
    let path = component_config_path(app_data_dir);
    let tmp = app_data_dir.join(format!("{COMPONENT_CONFIG_FILE}.tmp.{}", std::process::id()));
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AixControlStatus {
    pub enabled: bool,
    pub installed: bool,
    pub downloading: bool,
    pub binary_path: Option<String>,
    pub source: Option<String>,
    pub version: Option<String>,
    pub update_domain: String,
    pub mode: String,
    pub default_mode: String,
    pub supported_modes: Vec<String>,
    pub sidecar_running: bool,
    pub mcp_http_running: bool,
    pub mcp_http_endpoint: Option<String>,
    /// 本机常驻 HTTP MCP 运行时读取的 Bearer Token（仅在 `mcp_http_running` 时返回，供前端生成鉴权配置）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_http_token: Option<String>,
    pub last_error: Option<String>,
}

/// 读取 `aix-control mcp --http` 使用的本地 Bearer Token（环境变量优先，其次 `~/.aixrr/aix-control-mcp.token`）。
fn read_local_mcp_http_token() -> Option<String> {
    if let Ok(tok) = std::env::var("AIX_CONTROL_MCP_TOKEN") {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    let path = PathBuf::from(home).join(".aixrr").join("aix-control-mcp.token");
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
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

fn binary_name() -> &'static str {
    if cfg!(windows) {
        "aix-control.exe"
    } else {
        "aix-control"
    }
}

fn apply_hidden_window(cmd: &mut Command) {
    crate::configure_background_command(cmd);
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

pub fn resolve_aix_control_binary(app_data_dir: &Path) -> Option<(PathBuf, String)> {
    let mut app_candidates = Vec::new();
    #[cfg(target_os = "macos")]
    {
        app_candidates.push(PathBuf::from("/Applications/Aixdive.app/Contents/MacOS/aix-control"));
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            app_candidates.push(home.join("Applications/Aixdive.app/Contents/MacOS/aix-control"));
        }
    }
    #[cfg(target_os = "windows")]
    {
        // 自动发现 Windows 独立安装的 Aixdive 目录下的 aix-control.exe，避免重复下载并消除 unused_mut 告警。
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            app_candidates.push(local_app_data.join("Aixdive").join(binary_name()));
        }
        if let Some(program_files) = std::env::var_os("ProgramFiles").map(PathBuf::from) {
            app_candidates.push(program_files.join("Aixdive").join(binary_name()));
        }
    }
    resolve_aix_control_binary_with_candidates(
        app_data_dir,
        std::env::var_os("AIX_CONTROL_BIN").map(PathBuf::from),
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join(binary_name()))),
        &app_candidates,
    )
}

#[cfg(test)]
fn resolve_aix_control_binary_with_sibling(
    app_data_dir: &Path,
    env_override: Option<PathBuf>,
    sibling_path: Option<PathBuf>,
) -> Option<(PathBuf, String)> {
    resolve_aix_control_binary_with_candidates(app_data_dir, env_override, sibling_path, &[])
}

fn resolve_aix_control_binary_with_candidates(
    app_data_dir: &Path,
    env_override: Option<PathBuf>,
    sibling_path: Option<PathBuf>,
    aixdive_app_candidates: &[PathBuf],
) -> Option<(PathBuf, String)> {
    if let Some(p) = env_override {
        if p.is_file() {
            return Some((p, "env_override".to_owned()));
        }
    }
    let managed = app_data_dir.join("bin").join(binary_name());
    if managed.is_file() {
        return Some((managed, "managed_runtime".to_owned()));
    }
    if let Some(sib) = sibling_path {
        if sib.is_file() {
            return Some((sib, "bundled_sibling".to_owned()));
        }
    }
    // 自动发现独立安装的 Aixdive.app 内嵌内核，避免重复下载
    for candidate in aixdive_app_candidates {
        if candidate.is_file() {
            return Some((candidate.clone(), "aixdive_app".to_owned()));
        }
    }
    if let Some(path_bin) = find_in_path(binary_name()) {
        return Some((path_bin, "system_path".to_owned()));
    }
    None
}

fn probe_binary_version(bin: &Path) -> Option<String> {
    let mut cmd = Command::new(bin);
    apply_hidden_window(&mut cmd);
    let out = cmd.arg("--version").output().ok()?;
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

fn is_loopback_http(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("http://127.0.0.1:")
        || lower.starts_with("http://127.0.0.1/")
        || lower.starts_with("http://localhost:")
        || lower.starts_with("http://localhost/")
        || lower.starts_with("http://[::1]:")
        || lower.starts_with("http://[::1]/")
}

/// 强制校验下载源使用 HTTPS；仅显式指向本地回环的测试源允许 HTTP。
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

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn verify_sha256_if_present(bytes: &[u8], expected: Option<&str>) -> Result<(), String> {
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

fn extract_zip_cross_platform(zip_path: &Path, dest: &Path) -> Result<(), String> {
    let mut tar_cmd = Command::new("tar");
    apply_hidden_window(&mut tar_cmd);
    if let Ok(o) = tar_cmd.arg("-xf").arg(zip_path).arg("-C").arg(dest).output() {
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
        let mut ps_cmd = Command::new("powershell");
        apply_hidden_window(&mut ps_cmd);
        let out = ps_cmd
            .args(["-NoProfile", "-Command", &script])
            .output()
            .map_err(|e| format!("Failed extracting aix-control zip: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
    }
    Err("Unable to extract aix-control zip archive".into())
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

/// 按需从 `dive.aixuc.com`（或测试指定的 `base_url_override`）下载并校验安装 `aix-control`。
pub async fn download_aix_control_binary_from_base(
    app_data_dir: &Path,
    base_url_override: Option<&str>,
) -> Result<(PathBuf, Option<String>), String> {
    let (candidates, allow_loopback_http) = resolve_manifest_candidates(base_url_override);
    const MAX_DOWNLOAD_BYTES: usize = 128 * 1024 * 1024;
    let client = crate::tls::http_client_builder()
        .timeout(Duration::from_secs(120))
        .user_agent("aixnn-aix-control-loader/1.0")
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("Too many redirects while downloading aix-control");
            }
            let target = attempt.url().as_str();
            if validate_download_url(target, allow_loopback_http).is_ok() {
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
        if let Err(err) = validate_download_url(&url, allow_loopback_http) {
            last_err = err;
            continue;
        }
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.json::<ReleaseManifest>().await {
                Ok(m) => {
                    manifest_opt = Some((url, m));
                    break;
                }
                Err(e) => last_err = format!("Invalid aix-control manifest JSON from `{url}`: {e}"),
            },
            Ok(resp) => {
                last_err = format!("Failed fetching `{url}`: HTTP {}", resp.status());
            }
            Err(e) => {
                last_err = format!("Failed reaching `{AIX_CONTROL_UPDATE_DOMAIN}` (`{url}`): {e}");
            }
        }
    }
    let (manifest_url, manifest) = manifest_opt.ok_or_else(|| {
        if last_err.is_empty() {
            format!("Unable to fetch aix-control release manifest from {AIX_CONTROL_UPDATE_DOMAIN}")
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

    validate_download_url(&target.url, allow_loopback_http)?;
    let resp = client
        .get(&target.url)
        .send()
        .await
        .map_err(|e| format!("aix-control download failed: {e}"))?
        .error_for_status()
        .map_err(|e| format!("aix-control download HTTP error: {e}"))?;
    if resp.content_length().is_some_and(|n| n > MAX_DOWNLOAD_BYTES as u64) {
        return Err("aix-control download exceeds 128 MiB limit".to_owned());
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Failed reading aix-control download body: {e}"))?;
    if bytes.len() > MAX_DOWNLOAD_BYTES {
        return Err("aix-control download body exceeds 128 MiB limit".to_owned());
    }

    verify_sha256_if_present(&bytes, target.sha256.as_deref())?;

    let bin_dir = app_data_dir.join("bin");
    fs::create_dir_all(&bin_dir)
        .map_err(|e| format!("Failed creating `{}`: {e}", bin_dir.display()))?;
    let stage = bin_dir.join(format!(".aix-control-stage-{}", std::process::id()));
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage)
        .map_err(|e| format!("Failed creating staging dir `{}`: {e}", stage.display()))?;

    let kind = detect_archive_kind(&target.url, target.archive.as_deref());
    let install_res: Result<PathBuf, String> = (|| {
        let staged_bin = match kind {
            "tar.gz" => {
                let gz = flate2::read::GzDecoder::new(Cursor::new(&bytes));
                let mut archive = tar::Archive::new(gz);
                archive
                    .unpack(&stage)
                    .map_err(|e| format!("Failed extracting aix-control tar.gz: {e}"))?;
                find_binary_recursive(&stage)
                    .ok_or_else(|| "tar.gz archive missing aix-control binary".to_owned())?
            }
            "zip" => {
                let zip_path = stage.join("aix-control.zip");
                fs::write(&zip_path, &bytes).map_err(|e| e.to_string())?;
                extract_zip_cross_platform(&zip_path, &stage)?;
                find_binary_recursive(&stage)
                    .ok_or_else(|| "zip archive missing aix-control binary".to_owned())?
            }
            _ => {
                let raw_path = stage.join(binary_name());
                fs::write(&raw_path, &bytes).map_err(|e| e.to_string())?;
                raw_path
            }
        };

        let target_bin = bin_dir.join(binary_name());
        let tmp_target = bin_dir.join(format!(".{}.tmp.{}", binary_name(), std::process::id()));
        fs::copy(&staged_bin, &tmp_target)
            .map_err(|e| format!("Failed copying aix-control binary: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_target, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("Failed setting executable mode on aix-control: {e}"))?;
        }
        #[cfg(windows)]
        {
            let backup = bin_dir.join("aix-control.exe.old");
            let _ = fs::remove_file(&backup);
            if target_bin.exists() {
                let _ = fs::rename(&target_bin, &backup);
            }
            fs::rename(&tmp_target, &target_bin).map_err(|e| {
                let _ = fs::rename(&backup, &target_bin);
                let _ = fs::remove_file(&tmp_target);
                format!("Failed installing aix-control binary: {e}")
            })?;
            let _ = fs::remove_file(&backup);
        }
        #[cfg(not(windows))]
        {
            fs::rename(&tmp_target, &target_bin).map_err(|e| {
                let _ = fs::remove_file(&tmp_target);
                format!("Failed atomically installing aix-control binary: {e}")
            })?;
        }
        Ok(target_bin)
    })();
    let _ = fs::remove_dir_all(&stage);

    let installed_path = install_res?;
    let detected_ver = probe_binary_version(&installed_path).or_else(|| Some(manifest.version));
    Ok((installed_path, detected_ver))
}

/// 按需从默认源（`https://dive.aixuc.com` 或环境变量覆盖源）下载并安装 `aix-control`。
pub async fn download_aix_control_binary(
    app_data_dir: &Path,
) -> Result<(PathBuf, Option<String>), String> {
    download_aix_control_binary_from_base(app_data_dir, None).await
}

struct SidecarProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl SidecarProcess {
    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct AixControlSidecarManager {
    enabled: bool,
    mode: AixControlMode,
    sidecar: Option<SidecarProcess>,
    mcp_http: Option<Child>,
    mcp_http_port: Option<u16>,
}

impl Default for AixControlSidecarManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AixControlSidecarManager {
    pub fn new() -> Self {
        Self {
            enabled: false,
            mode: AixControlMode::Cli,
            sidecar: None,
            mcp_http: None,
            mcp_http_port: None,
        }
    }

    pub fn from_config(cfg: &AixControlComponentConfig) -> Self {
        Self {
            enabled: cfg.enabled,
            mode: cfg.mode,
            sidecar: None,
            mcp_http: None,
            mcp_http_port: None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled_flag(&mut self, enabled: bool) {
        self.enabled = enabled;
        if !enabled {
            self.stop_all_processes();
        }
    }

    pub fn stop_all_processes(&mut self) {
        if let Some(mut s) = self.sidecar.take() {
            s.stop();
        }
        self.stop_mcp_http();
    }

    fn spawn_cli_sidecar(bin: &Path) -> Result<SidecarProcess, String> {
        if crate::child_process_guard::is_app_shutting_down() {
            return Err("Application is shutting down".to_owned());
        }
        let mut cmd = Command::new(bin);
        apply_hidden_window(&mut cmd);
        cmd.args([
            "sidecar",
            "--mode",
            "cli",
            "--exit-with-parent",
            "--parent-pid",
            &std::process::id().to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

        let mut child = cmd.spawn().map_err(|e| {
            format!(
                "Failed to spawn aix-control sidecar ({}): {e}",
                bin.display()
            )
        })?;
        crate::child_process_guard::bind_child_to_app_lifecycle(&mut child)?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "aix-control sidecar missing stdin pipe".to_owned())?;
        let stdout_raw = child
            .stdout
            .take()
            .ok_or_else(|| "aix-control sidecar missing stdout pipe".to_owned())?;
        let mut stdout = BufReader::new(stdout_raw);

        let mut ready_line = String::new();
        let n = stdout
            .read_line(&mut ready_line)
            .map_err(|e| format!("Failed reading aix-control sidecar ready handshake: {e}"))?;
        if n == 0 {
            let _ = child.kill();
            let _ = child.wait();
            return Err("aix-control sidecar exited before emitting sidecar.ready".to_owned());
        }
        let parsed: Value = serde_json::from_str(ready_line.trim())
            .map_err(|e| format!("Invalid aix-control sidecar.ready JSON: {e}"))?;
        if parsed["event"].as_str() != Some("sidecar.ready") {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "Unexpected aix-control sidecar handshake: {ready_line}"
            ));
        }

        Ok(SidecarProcess {
            child,
            stdin,
            stdout,
            next_id: 1,
        })
    }

/// 从 CLI 参数列表中剥离 `--api-key` 与 `--token` 并改写为内部环境变量引用，
/// 确保所有密钥在一次性进程启动时绝不出现在操作系统进程 `argv` 中。
pub(crate) fn redact_cli_secret_args(args: &[String]) -> (Vec<String>, Vec<(String, String)>) {
    let mut sanitized = Vec::with_capacity(args.len() + 2);
    let mut secrets: Vec<(String, String)> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let cur = &args[i];
        if cur == "--api-key" || cur == "--token" {
            let (flag_env, env_name) = if cur == "--api-key" {
                ("--api-key-env", "AIX_CONTROL_SET_API_KEY")
            } else {
                ("--token-env", "AIX_CONTROL_SET_MCP_TOKEN")
            };
            if let Some(val) = args.get(i + 1) {
                if !val.trim().is_empty() {
                    secrets.push((env_name.to_owned(), val.clone()));
                    sanitized.push(flag_env.to_owned());
                    sanitized.push(env_name.to_owned());
                }
                i += 2;
                continue;
            }
        } else if let Some(val) = cur.strip_prefix("--api-key=") {
            if !val.trim().is_empty() {
                secrets.push(("AIX_CONTROL_SET_API_KEY".to_owned(), val.to_owned()));
                sanitized.push("--api-key-env".to_owned());
                sanitized.push("AIX_CONTROL_SET_API_KEY".to_owned());
            }
            i += 1;
            continue;
        } else if let Some(val) = cur.strip_prefix("--token=") {
            if !val.trim().is_empty() {
                secrets.push(("AIX_CONTROL_SET_MCP_TOKEN".to_owned(), val.to_owned()));
                sanitized.push("--token-env".to_owned());
                sanitized.push("AIX_CONTROL_SET_MCP_TOKEN".to_owned());
            }
            i += 1;
            continue;
        }
        sanitized.push(cur.clone());
        i += 1;
    }
    (sanitized, secrets)
}

    fn run_oneshot_cli(bin: &Path, args: &[String]) -> Result<Value, String> {
        let (safe_args, secrets) = Self::redact_cli_secret_args(args);
        let mut cmd = Command::new(bin);
        apply_hidden_window(&mut cmd);
        for (k, v) in secrets {
            cmd.env(k, v);
        }
        let out = cmd
            .args(&safe_args)
            .output()
            .map_err(|e| format!("Failed executing aix-control CLI ({}): {e}", bin.display()))?;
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
            .map_err(|e| format!("Invalid aix-control JSON: {e}"))
    }

    /// 一次性拉起 `aix-control mcp --stdio` 透传单条 JSON-RPC（兼容尚未支持 sidecar 内联 MCP 的旧版本二进制）。
    fn run_oneshot_mcp_stdio(bin: &Path, request: &Value) -> Result<Value, String> {
        let mut cmd = Command::new(bin);
        apply_hidden_window(&mut cmd);
        let mut child = cmd
            .args(["mcp", "--stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed spawning aix-control mcp --stdio: {e}"))?;
        crate::child_process_guard::bind_child_to_app_lifecycle(&mut child)?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "aix-control mcp --stdio missing stdin".to_owned())?;
        let stdout_raw = child
            .stdout
            .take()
            .ok_or_else(|| "aix-control mcp --stdio missing stdout".to_owned())?;
        let payload = serde_json::to_string(request)
            .map_err(|e| format!("Failed serializing MCP JSON-RPC: {e}"))?;
        stdin
            .write_all(format!("{payload}\n").as_bytes())
            .and_then(|_| stdin.flush())
            .map_err(|e| format!("Failed writing MCP JSON-RPC to aix-control: {e}"))?;
        // 显式关闭 stdin 以便通知类无响应请求能及时退出
        drop(stdin);
        let mut reader = BufReader::new(stdout_raw);
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("Failed reading MCP JSON-RPC response: {e}"))?;
        let _ = child.wait();
        if n == 0 || line.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str::<Value>(line.trim())
            .map_err(|e| format!("Invalid MCP JSON-RPC response from aix-control: {e}"))
    }

    pub fn invoke_cli(
        &mut self,
        app_data_dir: &Path,
        args: &[String],
        use_sidecar: bool,
    ) -> Result<Value, String> {
        if !self.enabled {
            return Err(
                "aix-control component is disabled; enable it in device settings first".to_owned(),
            );
        }
        self.invoke_cli_unchecked(app_data_dir, args, use_sidecar)
    }

    /// 供内部维护流程（如 `update check|apply`）调用已安装的 `aix-control` CLI。
    fn invoke_cli_unchecked(
        &mut self,
        app_data_dir: &Path,
        args: &[String],
        use_sidecar: bool,
    ) -> Result<Value, String> {
        let (bin, _) = resolve_aix_control_binary(app_data_dir).ok_or_else(|| {
            "aix-control binary not found in app data, sibling, or PATH".to_owned()
        })?;
        let has_secret = args.iter().any(|a| {
            a == "--api-key"
                || a.starts_with("--api-key=")
                || a == "--token"
                || a.starts_with("--token=")
        });
        if !use_sidecar || has_secret {
            return Self::run_oneshot_cli(&bin, args);
        }

        let need_spawn = match self.sidecar.as_mut() {
            Some(proc_ref) => !proc_ref.is_alive(),
            None => true,
        };
        if need_spawn {
            self.sidecar = Some(Self::spawn_cli_sidecar(&bin)?);
        }

        let pipe_res = if let Some(proc_ref) = self.sidecar.as_mut() {
            let req_id = proc_ref.next_id;
            proc_ref.next_id = proc_ref.next_id.saturating_add(1);
            let line = serde_json::to_string(&json!({ "id": req_id, "argv": args }))
                .map_err(|e| format!("Failed serializing sidecar request: {e}"))?;
            proc_ref
                .stdin
                .write_all(format!("{line}\n").as_bytes())
                .and_then(|_| proc_ref.stdin.flush())
                .map_err(|e| format!("sidecar write failed: {e}"))
                .and_then(|_| {
                    let mut reply_line = String::new();
                    let n = proc_ref
                        .stdout
                        .read_line(&mut reply_line)
                        .map_err(|e| format!("sidecar read failed: {e}"))?;
                    if n == 0 {
                        return Err("sidecar closed stdout unexpectedly".to_owned());
                    }
                    let reply: Value = serde_json::from_str(reply_line.trim())
                        .map_err(|e| format!("invalid sidecar reply JSON: {e}"))?;
                    if reply["ok"].as_bool() == Some(true) {
                        Ok(reply.get("result").cloned().unwrap_or(Value::Null))
                    } else {
                        Err(reply["error"]
                            .as_str()
                            .unwrap_or("aix-control sidecar command failed")
                            .to_owned())
                    }
                })
        } else {
            Err("sidecar unavailable".to_owned())
        };

        match pipe_res {
            Ok(v) => Ok(v),
            Err(err)
                if err.contains("sidecar write failed")
                    || err.contains("sidecar read failed")
                    || err.contains("sidecar closed stdout") =>
            {
                if let Some(mut dead) = self.sidecar.take() {
                    dead.stop();
                }
                Self::run_oneshot_cli(&bin, args)
            }
            Err(err) => Err(err),
        }
    }

    /// 零硬编码将 MCP JSON-RPC 透传到 `aix-control`（优先复用常驻 sidecar 管道，旧版本自动回退 `mcp --stdio`）。
    pub fn forward_mcp_jsonrpc(
        &mut self,
        app_data_dir: &Path,
        request: &Value,
    ) -> Result<Value, String> {
        if !self.enabled {
            return Err(
                "aix-control component is disabled on this device".to_owned(),
            );
        }
        let (bin, _) = resolve_aix_control_binary(app_data_dir).ok_or_else(|| {
            "aix-control binary not found; enable the component to download it from dive.aixuc.com"
                .to_owned()
        })?;

        let need_spawn = match self.sidecar.as_mut() {
            Some(proc_ref) => !proc_ref.is_alive(),
            None => true,
        };
        if need_spawn {
            match Self::spawn_cli_sidecar(&bin) {
                Ok(proc_handle) => self.sidecar = Some(proc_handle),
                Err(_) => return Self::run_oneshot_mcp_stdio(&bin, request),
            }
        }

        let pipe_res = if let Some(proc_ref) = self.sidecar.as_mut() {
            let req_id = proc_ref.next_id;
            proc_ref.next_id = proc_ref.next_id.saturating_add(1);
            let line = serde_json::to_string(&json!({ "id": req_id, "mcp": request }))
                .map_err(|e| format!("Failed serializing sidecar MCP envelope: {e}"))?;
            proc_ref
                .stdin
                .write_all(format!("{line}\n").as_bytes())
                .and_then(|_| proc_ref.stdin.flush())
                .map_err(|e| format!("sidecar write failed: {e}"))
                .and_then(|_| {
                    let mut reply_line = String::new();
                    let n = proc_ref
                        .stdout
                        .read_line(&mut reply_line)
                        .map_err(|e| format!("sidecar read failed: {e}"))?;
                    if n == 0 {
                        return Err("sidecar closed stdout unexpectedly".to_owned());
                    }
                    let reply: Value = serde_json::from_str(reply_line.trim())
                        .map_err(|e| format!("invalid sidecar MCP reply JSON: {e}"))?;
                    if reply["ok"].as_bool() == Some(true) {
                        Ok(reply.get("result").cloned().unwrap_or(Value::Null))
                    } else {
                        Err(reply["error"]
                            .as_str()
                            .unwrap_or("aix-control sidecar MCP failed")
                            .to_owned())
                    }
                })
        } else {
            Err("sidecar unavailable".to_owned())
        };

        match pipe_res {
            Ok(v) => Ok(v),
            // 管道断线或旧版本 sidecar 不识别内联 `"mcp"` 字段时透明回退到 `mcp --stdio`
            Err(err)
                if err.contains("sidecar write failed")
                    || err.contains("sidecar read failed")
                    || err.contains("sidecar closed stdout")
                    || err.contains("Unsupported daemon method")
                    || err.contains("invalid_json") =>
            {
                if let Some(mut dead) = self.sidecar.take() {
                    dead.stop();
                }
                Self::run_oneshot_mcp_stdio(&bin, request)
            }
            Err(err) => Err(err),
        }
    }

    fn stop_mcp_http(&mut self) {
        if let Some(mut child) = self.mcp_http.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.mcp_http_port = None;
    }

    fn is_mcp_http_alive(&mut self) -> bool {
        matches!(self.mcp_http.as_mut().map(|c| c.try_wait()), Some(Ok(None)))
    }

    pub fn set_mode(
        &mut self,
        app_data_dir: &Path,
        mode: &str,
        port: Option<u16>,
        downloading: bool,
        last_error: Option<String>,
    ) -> Result<AixControlStatus, String> {
        let parsed = AixControlMode::parse_mode(mode)?;
        match parsed {
            AixControlMode::Cli => {
                self.stop_mcp_http();
                self.mode = AixControlMode::Cli;
                Ok(self.status(app_data_dir, downloading, last_error))
            }
            AixControlMode::McpHttp => {
                if !self.enabled {
                    return Err(
                        "Enable the aix-control component before switching to mcp-http mode"
                            .to_owned(),
                    );
                }
                if crate::child_process_guard::is_app_shutting_down() {
                    return Err("Application is shutting down".to_owned());
                }
                let (bin, _) = resolve_aix_control_binary(app_data_dir).ok_or_else(|| {
                    "aix-control binary not found in app data, sibling, or PATH".to_owned()
                })?;
                let target_port = port.unwrap_or(DEFAULT_AIX_CONTROL_MCP_PORT);
                if self.is_mcp_http_alive() && self.mcp_http_port == Some(target_port) {
                    self.mode = AixControlMode::McpHttp;
                    return Ok(self.status(app_data_dir, downloading, last_error));
                }
                self.stop_mcp_http();
                let mut cmd = Command::new(&bin);
                apply_hidden_window(&mut cmd);
                cmd.args([
                    "mcp",
                    "--http",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    &target_port.to_string(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
                let mut child = cmd.spawn().map_err(|e| {
                    format!(
                        "Failed to start aix-control mcp --http on port {target_port}: {e}"
                    )
                })?;
                crate::child_process_guard::bind_child_to_app_lifecycle(&mut child)?;
                self.mcp_http = Some(child);
                self.mcp_http_port = Some(target_port);
                self.mode = AixControlMode::McpHttp;
                Ok(self.status(app_data_dir, downloading, last_error))
            }
        }
    }

    pub fn status(
        &mut self,
        app_data_dir: &Path,
        downloading: bool,
        last_error: Option<String>,
    ) -> AixControlStatus {
        let resolved = resolve_aix_control_binary(app_data_dir);
        let sidecar_running = self
            .sidecar
            .as_mut()
            .is_some_and(SidecarProcess::is_alive);
        let mcp_http_running = self.is_mcp_http_alive();
        let version = resolved.as_ref().and_then(|(p, _)| probe_binary_version(p));
        let mcp_http_endpoint = self
            .mcp_http_port
            .filter(|_| mcp_http_running)
            .map(|p| format!("http://127.0.0.1:{p}/mcp"));
        let mcp_http_token = mcp_http_running.then(read_local_mcp_http_token).flatten();
        AixControlStatus {
            enabled: self.enabled,
            installed: resolved.is_some(),
            downloading,
            binary_path: resolved
                .as_ref()
                .map(|(p, _)| p.to_string_lossy().into_owned()),
            source: resolved.map(|(_, s)| s),
            version,
            update_domain: AIX_CONTROL_UPDATE_DOMAIN.to_owned(),
            mode: self.mode.as_str().to_owned(),
            default_mode: AixControlMode::Cli.as_str().to_owned(),
            supported_modes: SUPPORTED_MODES.iter().map(|s| (*s).to_owned()).collect(),
            sidecar_running,
            mcp_http_running,
            mcp_http_endpoint,
            mcp_http_token,
            last_error,
        }
    }
}

impl Drop for AixControlSidecarManager {
    fn drop(&mut self) {
        self.stop_all_processes();
    }
}

/// 供 Tauri `.manage(...)` 与 `DirectOfferAgent` / `AiShareGateway` 共享的线程安全包装。
#[derive(Clone)]
pub struct AixControlSidecarState {
    manager: Arc<tokio::sync::Mutex<AixControlSidecarManager>>,
    app_data_dir: Arc<StdMutex<PathBuf>>,
    enabled_flag: Arc<AtomicBool>,
    downloading: Arc<AtomicBool>,
    last_error: Arc<StdMutex<Option<String>>>,
}

impl Default for AixControlSidecarState {
    fn default() -> Self {
        Self::new()
    }
}

impl AixControlSidecarState {
    /// 同步停止受管 `aix-control` sidecar 与 `mcp-http` 子进程（用于应用退出路径）。
    pub fn stop_all_blocking(&self) {
        if let Ok(mut mgr) = self.manager.try_lock() {
            mgr.stop_all_processes();
            return;
        }
        let mgr_arc = Arc::clone(&self.manager);
        let _ = tauri::async_runtime::block_on(async move {
            if let Ok(mut mgr) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                mgr_arc.lock(),
            )
            .await
            {
                mgr.stop_all_processes();
            }
        });
    }

    pub fn new() -> Self {
        Self {
            manager: Arc::new(tokio::sync::Mutex::new(AixControlSidecarManager::new())),
            app_data_dir: Arc::new(StdMutex::new(std::env::temp_dir().join("aixnn-data"))),
            enabled_flag: Arc::new(AtomicBool::new(false)),
            downloading: Arc::new(AtomicBool::new(false)),
            last_error: Arc::new(StdMutex::new(None)),
        }
    }

    /// 从 `<app_data_dir>/aix-control-component.json` 加载组件开关（启动时绝不自动联网下载）。
    pub fn at_app_data_dir(app_data_dir: &Path) -> Self {
        let cfg = load_component_config(app_data_dir);
        let enabled = cfg.enabled;
        Self {
            manager: Arc::new(tokio::sync::Mutex::new(AixControlSidecarManager::from_config(
                &cfg,
            ))),
            app_data_dir: Arc::new(StdMutex::new(app_data_dir.to_path_buf())),
            enabled_flag: Arc::new(AtomicBool::new(enabled)),
            downloading: Arc::new(AtomicBool::new(false)),
            last_error: Arc::new(StdMutex::new(None)),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled_flag.load(Ordering::Acquire)
    }

    pub fn app_data_dir(&self) -> PathBuf {
        self.app_data_dir
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| std::env::temp_dir().join("aixnn-data"))
    }

    pub fn is_downloading(&self) -> bool {
        self.downloading.load(Ordering::Acquire)
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }

    fn set_last_error(&self, err: Option<String>) {
        if let Ok(mut g) = self.last_error.lock() {
            *g = err;
        }
    }

    /// 非阻塞快速读取组件摘要（供 `device-info-v1`、`AXMC1 Status` 与 `/mcp` GET 使用）。
    pub fn status_snapshot(&self) -> AixControlStatus {
        let data_dir = self.app_data_dir();
        let cfg = load_component_config(&data_dir);
        let resolved = resolve_aix_control_binary(&data_dir);
        let version = resolved
            .as_ref()
            .and_then(|(p, _)| probe_binary_version(p))
            .or(cfg.installed_version);
        AixControlStatus {
            enabled: self.is_enabled(),
            installed: resolved.is_some(),
            downloading: self.is_downloading(),
            binary_path: resolved
                .as_ref()
                .map(|(p, _)| p.to_string_lossy().into_owned()),
            source: resolved.map(|(_, s)| s),
            version,
            update_domain: AIX_CONTROL_UPDATE_DOMAIN.to_owned(),
            mode: cfg.mode.as_str().to_owned(),
            default_mode: AixControlMode::Cli.as_str().to_owned(),
            supported_modes: SUPPORTED_MODES.iter().map(|s| (*s).to_owned()).collect(),
            sidecar_running: false,
            mcp_http_running: false,
            mcp_http_endpoint: None,
            mcp_http_token: None,
            last_error: self.last_error(),
        }
    }

    /// 异步安全地将 MCP JSON-RPC 请求透传给受管 `aix-control`（在阻塞线程池执行管道 I/O）。
    pub async fn forward_mcp_jsonrpc(&self, request: Value) -> Result<Value, String> {
        if !self.is_enabled() {
            return Err("aix-control component is disabled on this device".to_owned());
        }
        let data_dir = self.app_data_dir();
        let mgr_arc = Arc::clone(&self.manager);
        tokio::task::spawn_blocking(move || {
            let mut mgr = mgr_arc.blocking_lock();
            mgr.forward_mcp_jsonrpc(&data_dir, &request)
        })
        .await
        .map_err(|e| format!("aix-control MCP passthrough task failed: {e}"))?
    }
}

fn resolve_app_data_dir(app: &AppHandle, state: &AixControlSidecarState) -> PathBuf {
    let dir = app
        .path()
        .app_data_dir()
        .unwrap_or_else(|_| state.app_data_dir());
    if let Ok(mut g) = state.app_data_dir.lock() {
        *g = dir.clone();
    }
    dir
}

/// 查询 `aix-control` 开关、安装路径、版本、下载态、更新域名（`dive.aixuc.com`）与运行态。
#[tauri::command]
pub async fn get_aix_control_status(
    app: AppHandle,
    state: State<'_, AixControlSidecarState>,
) -> Result<AixControlStatus, String> {
    let data_dir = resolve_app_data_dir(&app, &state);
    let downloading = state.is_downloading();
    let last_error = state.last_error();
    let mut mgr = state.manager.lock().await;
    Ok(mgr.status(&data_dir, downloading, last_error))
}

/// 开启或关闭 `aix-control` 设备组件。
/// - 开启且本地尚未安装时，不持有 manager 锁，按需从 `https://dive.aixuc.com` 下载并校验 SHA-256；
/// - 关闭时立即停止 sidecar 与常驻 HTTP MCP 子进程并持久化 `enabled = false`。
#[tauri::command]
pub async fn set_aix_control_enabled(
    app: AppHandle,
    state: State<'_, AixControlSidecarState>,
    enabled: bool,
) -> Result<AixControlStatus, String> {
    let data_dir = resolve_app_data_dir(&app, &state);
    if !enabled {
        state.enabled_flag.store(false, Ordering::Release);
        state.set_last_error(None);
        let mut cfg = load_component_config(&data_dir);
        cfg.enabled = false;
        let _ = save_component_config(&data_dir, &cfg);
        let mut mgr = state.manager.lock().await;
        mgr.set_enabled_flag(false);
        return Ok(mgr.status(&data_dir, state.is_downloading(), None));
    }

    let mut installed_version: Option<String> = None;
    let mut downloaded_now = false;
    if resolve_aix_control_binary(&data_dir).is_none() {
        if state
            .downloading
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err("aix-control download is already in progress".to_owned());
        }
        state.set_last_error(None);
        let dl_res = download_aix_control_binary(&data_dir).await;
        state.downloading.store(false, Ordering::Release);
        match dl_res {
            Ok((_path, ver)) => {
                installed_version = ver;
                downloaded_now = true;
            }
            Err(err) => {
                state.set_last_error(Some(err.clone()));
                return Err(err);
            }
        }
    }

    let mut cfg = load_component_config(&data_dir);
    cfg.enabled = true;
    cfg.update_domain = AIX_CONTROL_UPDATE_DOMAIN.to_owned();
    if downloaded_now {
        cfg.last_download_at = Some(chrono::Utc::now().to_rfc3339());
    }
    if installed_version.is_some() {
        cfg.installed_version = installed_version;
    }
    save_component_config(&data_dir, &cfg)?;

    state.enabled_flag.store(true, Ordering::Release);
    state.set_last_error(None);
    let mut mgr = state.manager.lock().await;
    mgr.set_enabled_flag(true);
    Ok(mgr.status(&data_dir, false, None))
}

/// 委托 `aix-control` 自身向 `dive.aixuc.com` 检查更新。
#[tauri::command]
pub async fn check_aix_control_update(
    app: AppHandle,
    state: State<'_, AixControlSidecarState>,
) -> Result<Value, String> {
    let data_dir = resolve_app_data_dir(&app, &state);
    let mgr_arc = Arc::clone(&state.manager);
    let res = tokio::task::spawn_blocking(move || {
        let mut mgr = mgr_arc.blocking_lock();
        mgr.invoke_cli_unchecked(
            &data_dir,
            &["update".to_owned(), "check".to_owned()],
            false,
        )
    })
    .await
    .map_err(|e| format!("aix-control update check worker failed: {e}"))?;
    if let Err(ref err) = res {
        state.set_last_error(Some(err.clone()));
    } else {
        state.set_last_error(None);
    }
    res
}

/// 委托 `aix-control` 自身从 `dive.aixuc.com` 下载并原子更新；
/// 更新前停止运行中的 sidecar / HTTP MCP（避开 Windows 文件占用），完成后按需恢复 `mcp-http`。
#[tauri::command]
pub async fn update_aix_control(
    app: AppHandle,
    state: State<'_, AixControlSidecarState>,
) -> Result<Value, String> {
    let data_dir = resolve_app_data_dir(&app, &state);
    if state
        .downloading
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("aix-control update/download is already in progress".to_owned());
    }
    state.set_last_error(None);
    let (prev_mode, prev_port) = {
        let mut mgr = state.manager.lock().await;
        let prev_mode = mgr.mode;
        let prev_port = mgr.mcp_http_port;
        mgr.stop_all_processes();
        (prev_mode, prev_port)
    };

    let mgr_arc = Arc::clone(&state.manager);
    let dd_clone = data_dir.clone();
    let update_res = tokio::task::spawn_blocking(move || {
        let mut mgr = mgr_arc.blocking_lock();
        let mut args = vec!["update".to_owned(), "apply".to_owned()];
        // 非环境变量覆盖源（如系统只读 PATH 或安装包同级目录）统一更新落盘至受管目录，避免权限不足失败
        if let Some((_, src)) = resolve_aix_control_binary(&dd_clone) {
            if src != "env_override" && src != "managed_runtime" {
                let managed = dd_clone.join("bin").join(binary_name());
                args.push("--target-path".to_owned());
                args.push(managed.to_string_lossy().into_owned());
            }
        }
        mgr.invoke_cli_unchecked(&dd_clone, &args, false)
    })
    .await
    .map_err(|e| format!("aix-control update apply worker failed: {e}"))
    .and_then(|r| r);
    state.downloading.store(false, Ordering::Release);

    match update_res {
        Ok(update_val) => {
            let new_ver = update_val
                .get("new_version")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let mut cfg = load_component_config(&data_dir);
            if new_ver.is_some() {
                cfg.installed_version = new_ver;
            }
            cfg.last_download_at = Some(chrono::Utc::now().to_rfc3339());
            let _ = save_component_config(&data_dir, &cfg);

            let mut mgr = state.manager.lock().await;
            if mgr.enabled && prev_mode == AixControlMode::McpHttp {
                let _ = mgr.set_mode(&data_dir, "mcp-http", prev_port, false, None);
            }
            let status = mgr.status(&data_dir, false, None);
            Ok(json!({ "update": update_val, "status": status }))
        }
        Err(err) => {
            state.set_last_error(Some(err.clone()));
            Err(err)
        }
    }
}

/// 默认经 `sidecar --mode cli --exit-with-parent` 调用 `aix-control` CLI 子命令。
#[tauri::command]
pub async fn run_aix_control_cli(
    app: AppHandle,
    state: State<'_, AixControlSidecarState>,
    args: Vec<String>,
    use_sidecar: Option<bool>,
) -> Result<Value, String> {
    let data_dir = resolve_app_data_dir(&app, &state);
    let mgr_arc = Arc::clone(&state.manager);
    let via_sidecar = use_sidecar.unwrap_or(true);
    tokio::task::spawn_blocking(move || {
        let mut mgr = mgr_arc.blocking_lock();
        mgr.invoke_cli(&data_dir, &args, via_sidecar)
    })
    .await
    .map_err(|e| format!("aix-control worker join failed: {e}"))?
}

/// 在默认 `cli`（Sidecar CLI，零常驻端口）与 `mcp-http`（本地回环常驻 HTTP MCP）间切换并持久化。
#[tauri::command]
pub async fn set_aix_control_mode(
    app: AppHandle,
    state: State<'_, AixControlSidecarState>,
    mode: String,
    port: Option<u16>,
) -> Result<AixControlStatus, String> {
    let data_dir = resolve_app_data_dir(&app, &state);
    let downloading = state.is_downloading();
    let last_error = state.last_error();
    let mut mgr = state.manager.lock().await;
    let status = mgr.set_mode(&data_dir, &mode, port, downloading, last_error)?;
    let mut cfg = load_component_config(&data_dir);
    cfg.mode = mgr.mode;
    if let Some(p) = port {
        cfg.mcp_http_port = p;
    }
    let _ = save_component_config(&data_dir, &cfg);
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn temp_dir(tag: &str) -> PathBuf {
        let unique = format!(
            "aixnn_ctl_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let dir = std::env::temp_dir().join(unique);
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn defaults_to_cli_mode_and_parses_supported_modes() {
        let mgr = AixControlSidecarManager::new();
        assert!(!mgr.is_enabled());
        assert_eq!(mgr.mode, AixControlMode::Cli);
        assert_eq!(
            AixControlMode::parse_mode("cli").ok(),
            Some(AixControlMode::Cli)
        );
        assert_eq!(
            AixControlMode::parse_mode("sidecar").ok(),
            Some(AixControlMode::Cli)
        );
        assert_eq!(
            AixControlMode::parse_mode("mcp-http").ok(),
            Some(AixControlMode::McpHttp)
        );
        assert!(AixControlMode::parse_mode("invalid").is_err());
    }

    #[test]
    fn config_defaults_disabled_and_persists_roundtrip() {
        let dir = temp_dir("cfg");
        let initial = load_component_config(&dir);
        assert!(!initial.enabled);
        assert_eq!(initial.update_domain, AIX_CONTROL_UPDATE_DOMAIN);

        let updated = AixControlComponentConfig {
            enabled: true,
            mode: AixControlMode::McpHttp,
            mcp_http_port: 19991,
            installed_version: Some("0.2.0".to_owned()),
            last_download_at: Some("2026-12-19T00:00:00Z".to_owned()),
            update_domain: AIX_CONTROL_UPDATE_DOMAIN.to_owned(),
        };
        save_component_config(&dir, &updated).unwrap();
        let reloaded = load_component_config(&dir);
        assert!(reloaded.enabled);
        assert_eq!(reloaded.mode, AixControlMode::McpHttp);
        assert_eq!(reloaded.mcp_http_port, 19991);
        assert_eq!(reloaded.installed_version.as_deref(), Some("0.2.0"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn forward_mcp_jsonrpc_fails_closed_when_disabled() {
        let dir = temp_dir("disabled_mcp");
        let mut mgr = AixControlSidecarManager::new();
        let err = mgr
            .forward_mcp_jsonrpc(&dir, &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .unwrap_err();
        assert!(err.contains("disabled"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn binary_resolution_prefers_env_then_app_data_then_sibling() {
        let dir = temp_dir("res");
        let bin_dir = dir.join("bin");
        let _ = fs::create_dir_all(&bin_dir);
        let env_file = dir.join("env-aix-control");
        let data_file = bin_dir.join(binary_name());
        let sib_file = dir.join("sib-aix-control");
        let _ = fs::write(&env_file, b"");
        let _ = fs::write(&data_file, b"");
        let _ = fs::write(&sib_file, b"");

        let r1 = resolve_aix_control_binary_with_sibling(
            &dir,
            Some(env_file.clone()),
            Some(sib_file.clone()),
        );
        assert_eq!(r1.map(|(_, s)| s), Some("env_override".to_owned()));

        let r2 = resolve_aix_control_binary_with_sibling(&dir, None, Some(sib_file.clone()));
        assert_eq!(r2.map(|(_, s)| s), Some("managed_runtime".to_owned()));

        let _ = fs::remove_file(&data_file);
        let r3 = resolve_aix_control_binary_with_sibling(&dir, None, Some(sib_file));
        assert_eq!(r3.map(|(_, s)| s), Some("bundled_sibling".to_owned()));

        let _ = fs::remove_dir_all(&dir);
    }

    fn build_tar_gz_bytes(filename: &str, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut out, flate2::Compression::default());
            let mut ar = tar::Builder::new(gz);
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            ar.append_data(&mut header, filename, Cursor::new(content))
                .unwrap();
            let gz = ar.into_inner().unwrap();
            let _ = gz.finish().unwrap();
        }
        out
    }

    fn spawn_mock_release_server(tar_bytes: Vec<u8>, sha256: String) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let key = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
        let manifest = serde_json::json!({
            "version": "0.3.1",
            "targets": {
                key: {
                    "url": format!("{base_url}/aix-control.tar.gz"),
                    "sha256": sha256,
                    "archive": "tar.gz"
                }
            }
        })
        .to_string();
        let handle = std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                if path == AIX_CONTROL_MANIFEST_PATH {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        manifest.len(),
                        manifest
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if path == "/aix-control.tar.gz" {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        tar_bytes.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(&tar_bytes);
                }
                let _ = stream.flush();
            }
        });
        (base_url, handle)
    }

    #[tokio::test]
    async fn on_demand_download_verifies_sha256_and_installs_atomically() {
        let script = b"#!/bin/sh\necho aix-control 0.3.1\n";
        let tar_bytes = build_tar_gz_bytes(binary_name(), script);
        let mut hasher = Sha256::new();
        hasher.update(&tar_bytes);
        let good_sha = hex_encode(&hasher.finalize());

        // 1. 合法 SHA-256 下载并成功安装
        let dir_ok = temp_dir("dl_ok");
        let (base_ok, h_ok) = spawn_mock_release_server(tar_bytes.clone(), good_sha);
        let (path, ver) = download_aix_control_binary_from_base(&dir_ok, Some(&base_ok))
            .await
            .unwrap();
        assert_eq!(path, dir_ok.join("bin").join(binary_name()));
        assert!(path.is_file());
        assert_eq!(fs::read(&path).unwrap(), script);
        assert!(ver.is_some());
        let _ = h_ok.join();
        let _ = fs::remove_dir_all(&dir_ok);

        // 2. 错误 SHA-256 必须 fail-closed 且不落盘目标文件
        let dir_bad = temp_dir("dl_bad");
        let (base_bad, h_bad) = spawn_mock_release_server(tar_bytes, "deadbeef".to_owned());
        let err = download_aix_control_binary_from_base(&dir_bad, Some(&base_bad))
            .await
            .unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "err={err}");
        assert!(!dir_bad.join("bin").join(binary_name()).exists());
        let _ = h_bad.join();
        let _ = fs::remove_dir_all(&dir_bad);
    }

    #[test]
    fn redact_cli_secret_args_moves_api_key_out_of_argv() {
        let raw = vec![
            "provider".to_owned(),
            "set".to_owned(),
            "--kind".to_owned(),
            "openai-compatible".to_owned(),
            "--api-key".to_owned(),
            "sk-secret-value-123".to_owned(),
            "--token".to_owned(),
            "mcp-tok-999".to_owned(),
        ];
        let (safe, secrets) = AixControlSidecarManager::redact_cli_secret_args(&raw);
        assert!(secrets.iter().any(|(k, v)| k == "AIX_CONTROL_SET_API_KEY" && v == "sk-secret-value-123"));
        assert!(secrets.iter().any(|(k, v)| k == "AIX_CONTROL_SET_MCP_TOKEN" && v == "mcp-tok-999"));
        assert!(!safe.iter().any(|a| a.contains("sk-secret-value-123") || a.contains("mcp-tok-999")));
        assert!(safe.windows(2).any(|w| w == ["--api-key-env", "AIX_CONTROL_SET_API_KEY"]));
        assert!(safe.windows(2).any(|w| w == ["--token-env", "AIX_CONTROL_SET_MCP_TOKEN"]));

        let eq_raw = vec![
            "provider".to_owned(),
            "probe".to_owned(),
            "--api-key=sk-inline-456".to_owned(),
            "--token=mcp-inline-888".to_owned(),
        ];
        let (eq_safe, eq_secrets) = AixControlSidecarManager::redact_cli_secret_args(&eq_raw);
        assert!(eq_secrets.iter().any(|(k, v)| k == "AIX_CONTROL_SET_API_KEY" && v == "sk-inline-456"));
        assert!(eq_secrets.iter().any(|(k, v)| k == "AIX_CONTROL_SET_MCP_TOKEN" && v == "mcp-inline-888"));
        assert!(!eq_safe.iter().any(|a| a.contains("sk-inline-456") || a.contains("mcp-inline-888")));
    }

    #[test]
    fn binary_resolution_discovers_aixdive_app_bundle() {
        let dir = temp_dir("aixdive_lookup");
        let app_bin = dir.join("Aixdive.app/Contents/MacOS/aix-control");
        fs::create_dir_all(app_bin.parent().unwrap()).unwrap();
        fs::write(&app_bin, b"bin").unwrap();
        let (found, source) =
            resolve_aix_control_binary_with_candidates(&dir, None, None, &[app_bin.clone()])
                .unwrap();
        assert_eq!(found, app_bin);
        assert_eq!(source, "aixdive_app");

        // 验证 Windows 独立安装目录形态（Aixdive/aix-control.exe）同样会被自动发现。
        let win_bin = dir.join("Aixdive/aix-control.exe");
        fs::create_dir_all(win_bin.parent().unwrap()).unwrap();
        fs::write(&win_bin, b"pe").unwrap();
        let (found_win, source_win) =
            resolve_aix_control_binary_with_candidates(&dir, None, None, &[win_bin.clone()])
                .unwrap();
        assert_eq!(found_win, win_bin);
        assert_eq!(source_win, "aixdive_app");
        let _ = fs::remove_dir_all(&dir);
    }
}
