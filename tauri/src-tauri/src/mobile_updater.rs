//! Mobile in-app update checking, verified APK download, and Android installer handoff.
//!
//! Why this runs in Rust instead of the WebView:
//! 1. `tauri-plugin-updater` is compiled for desktop targets only in `Cargo.toml`.
//! 2. `tauri.conf.json` enforces `connect-src ipc: http://ipc.localhost;`, blocking direct
//!    frontend `fetch()` requests to `https://aixnn.com/releases/*.json`.
//! 3. Outbound HTTPS must go through `crate::tls::http_client_builder()` so Android and iOS
//!    share the preconfigured WebPKI + `ring` TLS stack without depending on JNI verifiers.

use futures_util::StreamExt;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tauri::{Emitter, Manager};

pub const MOBILE_RELEASE_ORIGIN: &str = "https://aixnn.com";
pub const GITHUB_MANIFEST_URL: &str = "https://aixnn.com/releases/github.json";
pub const LATEST_MANIFEST_URL: &str = "https://aixnn.com/releases/latest.json";
/// Hard upper bound matching `site/ops/sync_github_release.py` (1 GiB).
pub const MAX_APK_SIZE_BYTES: u64 = 1024 * 1024 * 1024;
pub const MOBILE_UPDATE_PROGRESS_EVENT: &str = "aixnn-mobile-update-progress";
const PROGRESS_EMIT_INTERVAL_BYTES: usize = 65_536;

/// Result returned to the frontend when checking for a mobile app update.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileUpdateCheckResult {
    pub available: bool,
    pub current_version: String,
    pub version: Option<String>,
    pub notes: Option<String>,
    pub download_url: Option<String>,
    pub size_bytes: Option<u64>,
    pub sha256: Option<String>,
    pub can_direct_install: bool,
}

/// Progress event payload mirroring Tauri's `DownloadEvent` shape for the shared UI store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "event", content = "data")]
pub enum MobileUpdateProgressEvent {
    Started {
        #[serde(rename = "contentLength")]
        content_length: Option<u64>,
    },
    Progress {
        #[serde(rename = "chunkLength")]
        chunk_length: usize,
    },
    Finished,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ValidatedAndroidPackage {
    version: String,
    download_url: String,
    size_bytes: u64,
    sha256: String,
}

/// Parses a strict `MAJOR.MINOR.PATCH` version string with numeric components only.
fn parse_strict_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let mut parts = raw.split('.');
    let major = parse_nonempty_digits(parts.next()?)?;
    let minor = parse_nonempty_digits(parts.next()?)?;
    let patch = parse_nonempty_digits(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn parse_nonempty_digits(part: &str) -> Option<u64> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Reject leading zeroes on multi-digit components to avoid ambiguous version strings.
    if part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse::<u64>().ok()
}

/// Parses the installed version, tolerating optional `-prerelease` and `+build` suffixes.
fn parse_current_version(raw: &str) -> Option<((u64, u64, u64), bool)> {
    let no_build = raw.split('+').next()?;
    let (core, is_prerelease) = match no_build.split_once('-') {
        Some((core, pre)) if !pre.is_empty() => (core, true),
        Some(_) => return None,
        None => (no_build, false),
    };
    Some((parse_strict_semver(core)?, is_prerelease))
}

/// Returns `Ok(true)` when strict stable `candidate` is newer than `current`.
pub fn is_newer_version(current: &str, candidate: &str) -> Result<bool, String> {
    let (cur_core, cur_prerelease) = parse_current_version(current)
        .ok_or_else(|| format!("invalid semver current version: {current}"))?;
    let cand_core = parse_strict_semver(candidate)
        .ok_or_else(|| format!("invalid semver candidate version: {candidate}"))?;
    if cand_core > cur_core {
        Ok(true)
    } else if cand_core == cur_core && cur_prerelease {
        // Stable release supersedes a prerelease of the same MAJOR.MINOR.PATCH.
        Ok(true)
    } else {
        Ok(false)
    }
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn expected_android_filename(version: &str) -> String {
    format!("AixNN_{version}_arm64.apk")
}

/// Validates `github.json["android"]` strictly so only pinned official ARM64 APKs are offered.
fn validate_android_package(entry: &Value) -> Result<ValidatedAndroidPackage, String> {
    let version = entry
        .get("version")
        .and_then(Value::as_str)
        .ok_or_else(|| "invalid manifest: missing android version".to_owned())?;
    if parse_strict_semver(version).is_none() {
        return Err(format!("invalid semver in android manifest: {version}"));
    }

    let filename = expected_android_filename(version);
    let relative_url = format!("/downloads/{filename}");
    let full_url = format!("{MOBILE_RELEASE_ORIGIN}{relative_url}");
    let raw_url = entry
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| "invalid manifest: missing android url".to_owned())?;
    if raw_url != relative_url && raw_url != full_url {
        return Err("invalid manifest: unexpected android download url".to_owned());
    }

    let size_bytes = entry
        .get("sizeBytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| "invalid manifest: missing android sizeBytes".to_owned())?;
    if size_bytes == 0 || size_bytes > MAX_APK_SIZE_BYTES {
        return Err("invalid manifest: android sizeBytes out of range".to_owned());
    }

    let sha256 = entry
        .get("sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| "invalid manifest: missing android sha256".to_owned())?;
    if !is_valid_sha256_hex(sha256) {
        return Err("invalid manifest: invalid android sha256".to_owned());
    }

    Ok(ValidatedAndroidPackage {
        version: version.to_owned(),
        download_url: full_url,
        size_bytes,
        sha256: sha256.to_owned(),
    })
}

/// Re-validates download arguments at the IPC boundary so a compromised frontend cannot
/// redirect Rust to fetch arbitrary hosts, traverse paths, or bypass SHA-256 verification.
pub fn validate_android_download_request(
    url: &str,
    sha256: &str,
    size_bytes: u64,
) -> Result<(String, String), String> {
    let prefix = format!("{MOBILE_RELEASE_ORIGIN}/downloads/AixNN_");
    let suffix = "_arm64.apk";
    let rest = url
        .strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix(suffix))
        .ok_or_else(|| "invalid android update download url".to_owned())?;
    // Strictly require MAJOR.MINOR.PATCH so no '/', '..', '?', or '#' can appear.
    if parse_strict_semver(rest).is_none() {
        return Err("invalid semver in android update download url".to_owned());
    }
    if !is_valid_sha256_hex(sha256) {
        return Err("invalid android update sha256".to_owned());
    }
    if size_bytes == 0 || size_bytes > MAX_APK_SIZE_BYTES {
        return Err("invalid android update size".to_owned());
    }
    let filename = expected_android_filename(rest);
    Ok((filename, sha256.to_owned()))
}

fn validate_ios_url(raw: &str) -> bool {
    raw.starts_with("https://aixnn.com/") || raw.starts_with("https://apps.apple.com/")
}

fn extract_matching_notes(latest_json: Option<&Value>, version: &str) -> Option<String> {
    let latest = latest_json?;
    if latest.get("version").and_then(Value::as_str) != Some(version) {
        return None;
    }
    latest
        .get("notes")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Pure manifest resolution logic shared by runtime commands and unit tests.
pub fn resolve_mobile_update_from_payloads(
    platform: &str,
    current_version: &str,
    github_json: Option<&Value>,
    latest_json: Option<&Value>,
) -> Result<MobileUpdateCheckResult, String> {
    match platform {
        "android" => {
            let entry = github_json
                .and_then(|v| v.get("android"))
                .filter(|v| !v.is_null())
                .ok_or_else(|| {
                    "the platform android was not found in the response platforms object".to_owned()
                })?;
            let pkg = validate_android_package(entry)?;
            let available = is_newer_version(current_version, &pkg.version)?;
            if !available {
                return Ok(MobileUpdateCheckResult {
                    available: false,
                    current_version: current_version.to_owned(),
                    version: None,
                    notes: None,
                    download_url: None,
                    size_bytes: None,
                    sha256: None,
                    can_direct_install: false,
                });
            }
            let notes = extract_matching_notes(latest_json, &pkg.version);
            Ok(MobileUpdateCheckResult {
                available: true,
                current_version: current_version.to_owned(),
                version: Some(pkg.version),
                notes,
                download_url: Some(pkg.download_url),
                size_bytes: Some(pkg.size_bytes),
                sha256: Some(pkg.sha256),
                can_direct_install: true,
            })
        }
        "ios" => {
            if let Some(entry) = github_json
                .and_then(|v| v.get("ios"))
                .filter(|v| !v.is_null())
            {
                let version = entry
                    .get("version")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "invalid manifest: missing ios version".to_owned())?;
                if parse_strict_semver(version).is_none() {
                    return Err(format!("invalid semver in ios manifest: {version}"));
                }
                let download_url = match entry.get("url").and_then(Value::as_str) {
                    Some(raw) => {
                        if !validate_ios_url(raw) {
                            return Err("invalid manifest: unexpected ios download url".to_owned());
                        }
                        Some(raw.to_owned())
                    }
                    None => None,
                };
                let available = is_newer_version(current_version, version)?;
                if !available {
                    return Ok(MobileUpdateCheckResult {
                        available: false,
                        current_version: current_version.to_owned(),
                        version: None,
                        notes: None,
                        download_url: None,
                        size_bytes: None,
                        sha256: None,
                        can_direct_install: false,
                    });
                }
                let notes = extract_matching_notes(latest_json, version);
                return Ok(MobileUpdateCheckResult {
                    available: true,
                    current_version: current_version.to_owned(),
                    version: Some(version.to_owned()),
                    notes,
                    download_url,
                    size_bytes: entry.get("sizeBytes").and_then(Value::as_u64),
                    sha256: None,
                    can_direct_install: false,
                });
            }

            // No dedicated iOS entry yet: inspect latest.json so up-to-date installs report
            // "current", while behind installs cleanly report platform unavailable.
            let latest_version = latest_json
                .and_then(|v| v.get("version"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    "the platform ios was not found in the response platforms object".to_owned()
                })?;
            if is_newer_version(current_version, latest_version)? {
                Err("the platform ios was not found in the response platforms object".to_owned())
            } else {
                Ok(MobileUpdateCheckResult {
                    available: false,
                    current_version: current_version.to_owned(),
                    version: None,
                    notes: None,
                    download_url: None,
                    size_bytes: None,
                    sha256: None,
                    can_direct_install: false,
                })
            }
        }
        _ => Err("unsupported OS for mobile update".to_owned()),
    }
}

/// Checks whether a cached APK file matches both the exact expected byte length and SHA-256 hex.
pub fn verify_apk_file_integrity(
    path: &Path,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<bool, String> {
    if !is_valid_sha256_hex(expected_sha256) {
        return Err("invalid expected sha256".to_owned());
    }
    let metadata = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(format!("failed to stat cached apk: {err}")),
    };
    if !metadata.is_file() || metadata.len() != expected_size {
        return Ok(false);
    }
    let mut file = File::open(path).map_err(|err| format!("failed to open cached apk: {err}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file
            .read(&mut buf)
            .map_err(|err| format!("failed to read cached apk: {err}"))?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > expected_size {
            return Ok(false);
        }
        hasher.update(&buf[..read]);
    }
    Ok(total == expected_size && hex_lower(&hasher.finalize()) == expected_sha256)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn current_mobile_platform() -> &'static str {
    #[cfg(target_os = "android")]
    {
        "android"
    }
    #[cfg(target_os = "ios")]
    {
        "ios"
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        "desktop"
    }
}

async fn fetch_json(url: &str, user_agent: &str, timeout: Duration) -> Result<Value, String> {
    let client = crate::tls::http_client_builder()
        .timeout(timeout)
        .user_agent(user_agent)
        .build()
        .map_err(|err| format!("failed to build HTTP client: {err}"))?;
    let response = client
        .get(url)
        .header("Cache-Control", "no-cache")
        .send()
        .await
        .map_err(|err| format!("error sending request: {err}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "error fetching release manifest: HTTP {}",
            response.status().as_u16()
        ));
    }
    response
        .json::<Value>()
        .await
        .map_err(|err| format!("invalid json release manifest: {err}"))
}

fn emit_progress(app: &tauri::AppHandle, event: MobileUpdateProgressEvent) {
    let _ = app.emit(MOBILE_UPDATE_PROGRESS_EVENT, event);
}

fn mobile_updates_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let cache = app
        .path()
        .app_cache_dir()
        .map_err(|err| format!("failed to resolve cache directory: {err}"))?;
    Ok(cache.join("updates"))
}

fn cleanup_stale_update_files(dir: &Path, keep_filename: &str) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == keep_filename {
            continue;
        }
        if name.ends_with(".apk") || name.ends_with(".part") {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Checks `https://aixnn.com/releases/github.json` (and best-effort `latest.json`) for updates.
#[tauri::command]
pub async fn check_mobile_update(app: tauri::AppHandle) -> Result<MobileUpdateCheckResult, String> {
    let platform = current_mobile_platform();
    let current_version = app.package_info().version.to_string();
    let user_agent = format!("AixNN/{current_version}");

    let github_json = fetch_json(GITHUB_MANIFEST_URL, &user_agent, Duration::from_secs(15)).await?;

    // Fetch latest.json best-effort only when release notes may be shown (Android newer)
    // or when iOS lacks a dedicated github.json["ios"] entry.
    let need_latest = match platform {
        "android" => github_json
            .get("android")
            .and_then(|v| v.get("version"))
            .and_then(Value::as_str)
            .and_then(|v| is_newer_version(&current_version, v).ok())
            .unwrap_or(false),
        "ios" => github_json
            .get("ios")
            .map(Value::is_null)
            .unwrap_or(true),
        _ => false,
    };
    let latest_json = if need_latest {
        fetch_json(LATEST_MANIFEST_URL, &user_agent, Duration::from_secs(8))
            .await
            .ok()
    } else {
        None
    };

    resolve_mobile_update_from_payloads(
        platform,
        &current_version,
        Some(&github_json),
        latest_json.as_ref(),
    )
}

/// Downloads and verifies the official ARM64 APK into `<app_cache_dir>/updates/`, then hands
/// the canonical path to the Android system package installer.
#[tauri::command]
pub async fn download_and_install_mobile_update(
    app: tauri::AppHandle,
    url: String,
    sha256: String,
    size_bytes: u64,
) -> Result<String, String> {
    let (filename, expected_sha256) =
        validate_android_download_request(&url, &sha256, size_bytes)?;
    let updates_dir = mobile_updates_dir(&app)?;
    fs::create_dir_all(&updates_dir)
        .map_err(|err| format!("failed to create updates directory: {err}"))?;

    let final_path = updates_dir.join(&filename);
    // Reuse a previously downloaded APK only if both exact size and SHA-256 still verify.
    if verify_apk_file_integrity(&final_path, size_bytes, &expected_sha256)? {
        emit_progress(
            &app,
            MobileUpdateProgressEvent::Started {
                content_length: Some(size_bytes),
            },
        );
        emit_progress(
            &app,
            MobileUpdateProgressEvent::Progress {
                chunk_length: size_bytes.min(usize::MAX as u64) as usize,
            },
        );
        emit_progress(&app, MobileUpdateProgressEvent::Finished);
        let final_path_str = final_path
            .to_str()
            .ok_or_else(|| "apk path is not valid utf-8".to_owned())?
            .to_owned();
        #[cfg(target_os = "android")]
        crate::android_remote_control::install_apk(&final_path_str);
        return Ok(final_path_str);
    }

    cleanup_stale_update_files(&updates_dir, &filename);
    let part_path = updates_dir.join(format!("{filename}.part"));
    let _ = fs::remove_file(&part_path);

    let current_version = app.package_info().version.to_string();
    let client = crate::tls::http_client_builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(180))
        .user_agent(format!("AixNN/{current_version}"))
        .build()
        .map_err(|err| format!("failed to build download client: {err}"))?;

    let response = client
        .get(&url)
        .send()
        .await
        .map_err(|err| format!("error sending download request: {err}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "download failed with HTTP {}",
            response.status().as_u16()
        ));
    }

    let content_length = response.content_length().or(Some(size_bytes));
    emit_progress(&app, MobileUpdateProgressEvent::Started { content_length });

    let mut file =
        File::create(&part_path).map_err(|err| format!("failed to create temp apk file: {err}"))?;
    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut pending_emit: usize = 0;
    let mut stream = response.bytes_stream();

    while let Some(chunk_result) = stream.next().await {
        let chunk = match chunk_result {
            Ok(bytes) => bytes,
            Err(err) => {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Err(format!("download stream failed: {err}"));
            }
        };
        let next_total = downloaded.saturating_add(chunk.len() as u64);
        if next_total > size_bytes {
            drop(file);
            let _ = fs::remove_file(&part_path);
            return Err("download package exceeded expected size".to_owned());
        }
        if let Err(err) = file.write_all(&chunk) {
            drop(file);
            let _ = fs::remove_file(&part_path);
            return Err(format!("failed to write apk chunk: {err}"));
        }
        hasher.update(&chunk);
        downloaded = next_total;
        pending_emit = pending_emit.saturating_add(chunk.len());
        if pending_emit >= PROGRESS_EMIT_INTERVAL_BYTES {
            emit_progress(
                &app,
                MobileUpdateProgressEvent::Progress {
                    chunk_length: pending_emit,
                },
            );
            pending_emit = 0;
        }
    }
    if pending_emit > 0 {
        emit_progress(
            &app,
            MobileUpdateProgressEvent::Progress {
                chunk_length: pending_emit,
            },
        );
    }

    if let Err(err) = file.flush() {
        drop(file);
        let _ = fs::remove_file(&part_path);
        return Err(format!("failed to flush apk file: {err}"));
    }
    drop(file);

    if downloaded != size_bytes {
        let _ = fs::remove_file(&part_path);
        return Err("download package size mismatch".to_owned());
    }

    let actual_sha256 = hex_lower(&hasher.finalize());
    if actual_sha256 != expected_sha256 {
        let _ = fs::remove_file(&part_path);
        // Include "signature verification failed" so the UI maps hash mismatch to code "signature".
        return Err("signature verification failed: APK SHA-256 mismatch".to_owned());
    }

    fs::rename(&part_path, &final_path).map_err(|err| {
        let _ = fs::remove_file(&part_path);
        format!("failed to finalize verified apk: {err}")
    })?;

    emit_progress(&app, MobileUpdateProgressEvent::Finished);
    let final_path_str = final_path
        .to_str()
        .ok_or_else(|| "apk path is not valid utf-8".to_owned())?
        .to_owned();
    #[cfg(target_os = "android")]
    crate::android_remote_control::install_apk(&final_path_str);
    Ok(final_path_str)
}

/// Re-opens the Android package installer for a previously verified APK inside `<cache>/updates/`.
#[tauri::command]
pub fn open_mobile_update_installer(app: tauri::AppHandle, path: String) -> Result<(), String> {
    let updates_dir = mobile_updates_dir(&app)?;
    let canonical_dir = updates_dir
        .canonicalize()
        .map_err(|err| format!("updates directory unavailable: {err}"))?;
    let canonical_file = Path::new(&path)
        .canonicalize()
        .map_err(|err| format!("apk file unavailable: {err}"))?;
    if !canonical_file.starts_with(&canonical_dir)
        || canonical_file == canonical_dir
        || !canonical_file.is_file()
        || canonical_file.extension().and_then(|e| e.to_str()) != Some("apk")
    {
        return Err("not allowed: apk path is outside updates directory".to_owned());
    }
    #[cfg(target_os = "android")]
    {
        let canonical_str = canonical_file
            .to_str()
            .ok_or_else(|| "apk path is not valid utf-8".to_owned())?;
        crate::android_remote_control::install_apk(canonical_str);
        Ok(())
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = canonical_file;
        Err("installer handoff is only available on Android".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    const VALID_SHA: &str = "32b57b4a40212631cb794eadd2cfee6f87c7afb48f9a4cac4b331ca7dd2624e7";

    #[test]
    fn semver_comparison_handles_normal_and_prerelease_versions() {
        assert_eq!(is_newer_version("0.1.5", "0.1.6"), Ok(true));
        assert_eq!(is_newer_version("0.1.5", "0.2.0"), Ok(true));
        assert_eq!(is_newer_version("0.1.5", "1.0.0"), Ok(true));
        assert_eq!(is_newer_version("0.1.5", "0.1.5"), Ok(false));
        assert_eq!(is_newer_version("0.2.0", "0.1.9"), Ok(false));
        assert_eq!(is_newer_version("0.1.5-rc.1", "0.1.5"), Ok(true));
        assert_eq!(is_newer_version("0.1.5+build.4", "0.1.5"), Ok(false));
        assert!(is_newer_version("0.1.5", "0.1.5-beta.1").is_err());
        assert!(is_newer_version("0.1.5", "01.1.5").is_err());
        assert!(is_newer_version("bad", "0.1.6").is_err());
    }

    #[test]
    fn validates_android_download_request_strictly() {
        let ok = validate_android_download_request(
            "https://aixnn.com/downloads/AixNN_0.2.0_arm64.apk",
            VALID_SHA,
            1024,
        );
        assert_eq!(
            ok,
            Ok(("AixNN_0.2.0_arm64.apk".to_owned(), VALID_SHA.to_owned()))
        );
        assert!(validate_android_download_request(
            "http://aixnn.com/downloads/AixNN_0.2.0_arm64.apk",
            VALID_SHA,
            1024
        )
        .is_err());
        assert!(validate_android_download_request(
            "https://evil.example/downloads/AixNN_0.2.0_arm64.apk",
            VALID_SHA,
            1024
        )
        .is_err());
        assert!(validate_android_download_request(
            "https://aixnn.com/downloads/AixNN_0.2.0_arm64.apk?x=1",
            VALID_SHA,
            1024
        )
        .is_err());
        assert!(validate_android_download_request(
            "https://aixnn.com/downloads/AixNN_../0.2.0_arm64.apk",
            VALID_SHA,
            1024
        )
        .is_err());
        assert!(validate_android_download_request(
            "https://aixnn.com/downloads/AixNN_0.2.0_arm64.apk",
            &VALID_SHA.to_uppercase(),
            1024
        )
        .is_err());
        assert!(validate_android_download_request(
            "https://aixnn.com/downloads/AixNN_0.2.0_arm64.apk",
            VALID_SHA,
            0
        )
        .is_err());
        assert!(validate_android_download_request(
            "https://aixnn.com/downloads/AixNN_0.2.0_arm64.apk",
            VALID_SHA,
            MAX_APK_SIZE_BYTES + 1
        )
        .is_err());
    }

    #[test]
    fn resolves_android_update_and_attaches_matching_notes() {
        let github = json!({
            "android": {
                "version": "0.1.6",
                "url": "/downloads/AixNN_0.1.6_arm64.apk",
                "sizeBytes": 51_000_000u64,
                "sha256": VALID_SHA,
            }
        });
        let latest = json!({
            "version": "0.1.6",
            "notes": "Bug fixes and mobile updater."
        });
        let res = resolve_mobile_update_from_payloads("android", "0.1.5", Some(&github), Some(&latest))
            .unwrap();
        assert!(res.available);
        assert!(res.can_direct_install);
        assert_eq!(res.version.as_deref(), Some("0.1.6"));
        assert_eq!(
            res.download_url.as_deref(),
            Some("https://aixnn.com/downloads/AixNN_0.1.6_arm64.apk")
        );
        assert_eq!(res.notes.as_deref(), Some("Bug fixes and mobile updater."));
        assert_eq!(res.size_bytes, Some(51_000_000));
        assert_eq!(res.sha256.as_deref(), Some(VALID_SHA));

        // Notes from a mismatched version must not be attached.
        let mismatched = json!({ "version": "0.1.5", "notes": "Old notes" });
        let res_no_notes =
            resolve_mobile_update_from_payloads("android", "0.1.5", Some(&github), Some(&mismatched))
                .unwrap();
        assert!(res_no_notes.notes.is_none());

        // Current version reports available: false.
        let current =
            resolve_mobile_update_from_payloads("android", "0.1.6", Some(&github), Some(&latest))
                .unwrap();
        assert!(!current.available);
        assert!(!current.can_direct_install);

        // Missing android entry maps to platform-not-found error.
        let missing = resolve_mobile_update_from_payloads("android", "0.1.5", Some(&json!({})), None);
        assert!(missing.unwrap_err().contains("platform android was not found"));

        // Tampered url in manifest is rejected.
        let bad_url = json!({
            "android": {
                "version": "0.1.6",
                "url": "https://evil.example/AixNN_0.1.6_arm64.apk",
                "sizeBytes": 51_000_000u64,
                "sha256": VALID_SHA,
            }
        });
        assert!(resolve_mobile_update_from_payloads("android", "0.1.5", Some(&bad_url), None).is_err());
    }

    #[test]
    fn resolves_ios_and_unsupported_platforms() {
        let ios_github = json!({
            "ios": {
                "version": "0.2.0",
                "url": "https://apps.apple.com/app/id123456"
            }
        });
        let res = resolve_mobile_update_from_payloads("ios", "0.1.5", Some(&ios_github), None).unwrap();
        assert!(res.available);
        assert!(!res.can_direct_install);
        assert_eq!(res.download_url.as_deref(), Some("https://apps.apple.com/app/id123456"));

        let bad_ios = json!({ "ios": { "version": "0.2.0", "url": "https://evil.example/app" } });
        assert!(resolve_mobile_update_from_payloads("ios", "0.1.5", Some(&bad_ios), None).is_err());

        // Without github["ios"], matching latest.json reports up to date; newer reports unavailable.
        let same_latest = json!({ "version": "0.1.5" });
        let current =
            resolve_mobile_update_from_payloads("ios", "0.1.5", Some(&json!({})), Some(&same_latest))
                .unwrap();
        assert!(!current.available);

        let newer_latest = json!({ "version": "0.1.6" });
        let err = resolve_mobile_update_from_payloads("ios", "0.1.5", Some(&json!({})), Some(&newer_latest))
            .unwrap_err();
        assert!(err.contains("platform ios was not found"));

        assert!(resolve_mobile_update_from_payloads("desktop", "0.1.5", Some(&json!({})), None).is_err());
    }

    #[test]
    fn verifies_apk_file_integrity_on_disk() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("aixnn-mobile-updater-test-{unique}.apk"));
        let payload = b"aixnn-fake-apk-bytes";
        fs::write(&path, payload).unwrap();
        let expected_sha = hex_lower(&Sha256::digest(payload));

        assert_eq!(
            verify_apk_file_integrity(&path, payload.len() as u64, &expected_sha),
            Ok(true)
        );
        assert_eq!(
            verify_apk_file_integrity(&path, payload.len() as u64 + 1, &expected_sha),
            Ok(false)
        );
        assert_eq!(
            verify_apk_file_integrity(&path, payload.len() as u64, VALID_SHA),
            Ok(false)
        );
        let _ = fs::remove_file(&path);
        assert_eq!(
            verify_apk_file_integrity(&path, payload.len() as u64, &expected_sha),
            Ok(false)
        );
    }

    #[test]
    fn progress_event_serializes_like_tauri_download_event() {
        assert_eq!(
            serde_json::to_value(MobileUpdateProgressEvent::Started {
                content_length: Some(1024),
            })
            .unwrap(),
            json!({"event": "Started", "data": {"contentLength": 1024}})
        );
        assert_eq!(
            serde_json::to_value(MobileUpdateProgressEvent::Progress { chunk_length: 256 })
                .unwrap(),
            json!({"event": "Progress", "data": {"chunkLength": 256}})
        );
        assert_eq!(
            serde_json::to_value(MobileUpdateProgressEvent::Finished).unwrap(),
            json!({"event": "Finished"})
        );
    }
}
