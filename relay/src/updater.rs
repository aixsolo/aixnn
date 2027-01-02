//! Signed self-updater for standalone `aixnn-opaque-relay` nodes.
//!
//! Security & reliability guarantees:
//! - Manifest and binary download URLs are pinned to the configured control-plane host
//!   over HTTPS (loopback HTTP allowed exclusively for local tests).
//! - Every downloaded binary is verified against BOTH the manifest SHA-256 hex digest
//!   AND the embedded Minisign Ed25519 signature (matching `tauri.conf.json` pubkey)
//!   before replacing the executable.
//! - The candidate binary must pass `--check-config` with the current process env before
//!   atomic rename; the previous executable is kept as `.prev` so `relay-launcher.sh`
//!   automatically rolls back if the new binary crashes on startup.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use minisign_verify::{PublicKey, Signature};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration as StdDuration,
};
use tokio::sync::{mpsc, watch};

pub const RELAY_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_UPDATER_PUBKEY_B64: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDdBMkE3OEVDRjM1MEFDMApSV1RBQ2pYUGpxZWlCOGN1dUdBK0gvN0Y1VXhhNWMrNHZzQ2JMNFRqRTVLMklpZTdscVRqaTBHUwo=";
pub const SELF_UPDATE_RESTART_EXIT_CODE: i32 = 75;

const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_BINARY_BYTES: usize = 64 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: StdDuration = StdDuration::from_secs(120);
const PREFLIGHT_TIMEOUT: StdDuration = StdDuration::from_secs(10);

pub fn runtime_platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

#[derive(Debug, Deserialize)]
pub struct RelayReleaseManifest {
    pub version: String,
    #[serde(default)]
    pub artifacts: HashMap<String, RelayReleaseArtifact>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayReleaseArtifact {
    pub url: String,
    pub sha256: String,
    pub size_bytes: Option<u64>,
    pub signature: String,
}

fn decode_base64_utf8(value: &str, label: &str) -> Result<String, String> {
    let clean: String = value.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let decoded = STANDARD
        .decode(clean)
        .map_err(|_| format!("{label} is not valid Base64"))?;
    String::from_utf8(decoded).map_err(|_| format!("{label} is not valid UTF-8"))
}

/// Verifies `payload` against a Base64-wrapped Minisign signature and public key
/// (identical wire format to `tauri/src-tauri/src/bin/verify_updater_signature.rs`).
pub fn verify_minisign_payload(
    payload: &[u8],
    wrapped_sig_b64: &str,
    wrapped_pubkey_b64: &str,
) -> Result<(), String> {
    let pubkey_doc = decode_base64_utf8(wrapped_pubkey_b64, "updater public key")?;
    let public_key =
        PublicKey::decode(&pubkey_doc).map_err(|e| format!("invalid updater public key: {e}"))?;
    let sig_doc = decode_base64_utf8(wrapped_sig_b64, "updater signature")?;
    let signature =
        Signature::decode(&sig_doc).map_err(|e| format!("invalid updater signature: {e}"))?;
    public_key
        .verify(payload, &signature, true)
        .map_err(|e| format!("signature verification failed: {e}"))
}

/// Pins update manifest and binary URLs to the trusted control plane host over HTTPS
/// (with HTTP permitted strictly for loopback tests).
pub fn validate_trusted_url(
    raw_url: &str,
    trusted_control_plane_url: &str,
) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(raw_url.trim())
        .map_err(|e| format!("invalid update URL: {e}"))?;
    let cp = reqwest::Url::parse(trusted_control_plane_url.trim())
        .map_err(|e| format!("invalid control plane URL: {e}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("update URL must not embed credentials".into());
    }
    let url_host = url
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .ok_or_else(|| "update URL missing host".to_owned())?;
    let cp_host = cp
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .ok_or_else(|| "control plane URL missing host".to_owned())?;
    if url_host != cp_host {
        return Err("update URL host must match configured control plane host".into());
    }
    let bare_host = url_host.trim_start_matches('[').trim_end_matches(']');
    match url.scheme() {
        "https" => Ok(url),
        "http" if matches!(bare_host, "127.0.0.1" | "localhost" | "::1") => Ok(url),
        _ => Err("update URL must use https://".into()),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn send_status(
    tx: &mpsc::Sender<String>,
    state_name: &str,
    target_version: Option<&str>,
    message: Option<&str>,
) {
    let payload = json!({
        "type": "relay_update_status",
        "state": state_name,
        "target_version": target_version,
        "message": message.map(|m| m.chars().take(240).collect::<String>()),
    })
    .to_string();
    let _ = tx.try_send(payload);
}

struct InProgressReset(Arc<AtomicBool>);
impl Drop for InProgressReset {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn perform_self_update(
    http: reqwest::Client,
    control_plane_url: String,
    state_dir: Option<PathBuf>,
    updater_pubkey_b64: String,
    manifest_url: String,
    target_version: Option<String>,
    force: bool,
    in_progress: Arc<AtomicBool>,
    status_tx: mpsc::Sender<String>,
    restart_tx: watch::Sender<bool>,
) {
    if in_progress
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let _reset = InProgressReset(in_progress);
    let requested_ver = target_version.as_deref();

    let result = run_self_update_inner(
        &http,
        &control_plane_url,
        state_dir.as_deref(),
        &updater_pubkey_b64,
        &manifest_url,
        requested_ver,
        force,
        &status_tx,
    )
    .await;

    match result {
        Ok(UpdateOutcome::UpToDate(ver)) => {
            send_status(
                &status_tx,
                "up_to_date",
                Some(&ver),
                Some("Relay is already running the latest version"),
            );
        }
        Ok(UpdateOutcome::RestartPending(ver)) => {
            send_status(
                &status_tx,
                "restarting",
                Some(&ver),
                Some("Verified update staged; restarting relay process"),
            );
            // 留出短窗口让 events-ws 将重启状态发回控制面再触发优雅退出。
            tokio::time::sleep(StdDuration::from_millis(250)).await;
            let _ = restart_tx.send(true);
        }
        Err(err) => {
            send_status(&status_tx, "failed", requested_ver, Some(&err));
        }
    }
}

enum UpdateOutcome {
    UpToDate(String),
    RestartPending(String),
}

#[allow(clippy::too_many_arguments)]
async fn run_self_update_inner(
    http: &reqwest::Client,
    control_plane_url: &str,
    state_dir: Option<&Path>,
    updater_pubkey_b64: &str,
    manifest_url: &str,
    target_version: Option<&str>,
    force: bool,
    status_tx: &mpsc::Sender<String>,
) -> Result<UpdateOutcome, String> {
    let Some(state_root) = state_dir else {
        return Err("AIXNN_RELAY_STATE_DIR is not configured; self-update disabled".into());
    };
    let manifest_parsed = validate_trusted_url(manifest_url, control_plane_url)?;

    let manifest_bytes = tokio::time::timeout(DOWNLOAD_TIMEOUT, async {
        let resp = http
            .get(manifest_parsed)
            .send()
            .await
            .map_err(|e| format!("failed fetching manifest: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("manifest request returned HTTP {}", resp.status()));
        }
        if resp.content_length().is_some_and(|len| len > MAX_MANIFEST_BYTES as u64) {
            return Err("manifest exceeds maximum size".into());
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading manifest body: {e}"))?;
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err("manifest exceeds maximum size".into());
        }
        Ok::<_, String>(bytes)
    })
    .await
    .map_err(|_| "timed out downloading manifest".to_owned())??;

    let manifest: RelayReleaseManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("invalid relay release manifest JSON: {e}"))?;
    if manifest.version.trim().is_empty() || manifest.version.len() > 64 {
        return Err("manifest version is invalid".into());
    }
    if let Some(expected) = target_version {
        if manifest.version != expected {
            return Err(format!(
                "manifest version {} does not match requested {}",
                manifest.version, expected
            ));
        }
    }
    if !force && manifest.version == RELAY_VERSION {
        return Ok(UpdateOutcome::UpToDate(manifest.version));
    }

    let platform = runtime_platform();
    let artifact = manifest
        .artifacts
        .get(&platform)
        .ok_or_else(|| format!("manifest has no relay binary for platform {platform}"))?;
    let artifact_url = validate_trusted_url(&artifact.url, control_plane_url)?;

    send_status(status_tx, "downloading", Some(&manifest.version), None);

    let binary_bytes = tokio::time::timeout(DOWNLOAD_TIMEOUT, async {
        let resp = http
            .get(artifact_url)
            .send()
            .await
            .map_err(|e| format!("failed downloading relay binary: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("binary download returned HTTP {}", resp.status()));
        }
        if resp.content_length().is_some_and(|len| len > MAX_BINARY_BYTES as u64) {
            return Err("relay binary exceeds maximum 64 MiB limit".into());
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("failed reading relay binary: {e}"))?;
        if bytes.is_empty() || bytes.len() > MAX_BINARY_BYTES {
            return Err("relay binary size out of bounds".into());
        }
        Ok::<_, String>(bytes)
    })
    .await
    .map_err(|_| "timed out downloading relay binary".to_owned())??;

    send_status(status_tx, "verifying", Some(&manifest.version), None);

    if let Some(expected_size) = artifact.size_bytes {
        if expected_size != binary_bytes.len() as u64 {
            return Err("downloaded relay binary size mismatch".into());
        }
    }
    let actual_sha = sha256_hex(&binary_bytes);
    if !actual_sha.eq_ignore_ascii_case(artifact.sha256.trim()) {
        return Err("downloaded relay binary SHA-256 mismatch".into());
    }
    verify_minisign_payload(&binary_bytes, &artifact.signature, updater_pubkey_b64)?;

    let bin_dir = state_root.join("bin");
    tokio::fs::create_dir_all(&bin_dir)
        .await
        .map_err(|e| format!("failed creating state bin dir: {e}"))?;
    let next_path = bin_dir.join("aixnn-opaque-relay.next");
    let active_path = bin_dir.join("aixnn-opaque-relay");
    let prev_path = bin_dir.join("aixnn-opaque-relay.prev");

    tokio::fs::write(&next_path, &binary_bytes)
        .await
        .map_err(|e| format!("failed writing staged binary: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&next_path, std::fs::Permissions::from_mode(0o755))
            .await
            .map_err(|e| {
                let _ = std::fs::remove_file(&next_path);
                format!("failed setting executable permission: {e}")
            })?;
    }

    // 换入前先用当前环境变量执行 --check-config，拦截缺失依赖库或跨架构 ELF 问题。
    let preflight = tokio::time::timeout(
        PREFLIGHT_TIMEOUT,
        tokio::process::Command::new(&next_path)
            .arg("--check-config")
            .output(),
    )
    .await;
    match preflight {
        Ok(Ok(out)) if out.status.success() => {}
        Ok(Ok(out)) => {
            let _ = tokio::fs::remove_file(&next_path).await;
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            return Err(format!("candidate binary failed --check-config: {stderr}"));
        }
        Ok(Err(e)) => {
            let _ = tokio::fs::remove_file(&next_path).await;
            return Err(format!("failed executing candidate --check-config: {e}"));
        }
        Err(_) => {
            let _ = tokio::fs::remove_file(&next_path).await;
            return Err("candidate --check-config timed out".into());
        }
    }

    // 保留上一份可用二进制为 .prev，若新版本拉起崩溃可由 launcher 自动回滚。
    if tokio::fs::try_exists(&active_path).await.unwrap_or(false) {
        let _ = tokio::fs::copy(&active_path, &prev_path).await;
    }
    if let Err(e) = tokio::fs::rename(&next_path, &active_path).await {
        let _ = tokio::fs::remove_file(&next_path).await;
        return Err(format!("failed activating updated relay binary: {e}"));
    }

    Ok(UpdateOutcome::RestartPending(manifest.version))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PUBKEY_DOC: &str = "untrusted comment: minisign public key E7620F1842B4E81F\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    const TEST_SIG_DOC: &str = "untrusted comment: signature from minisign secret key\nRWQf6LRCGA9i59SLOFxz6NxvASXDJeRtuZykwQepbDEGt87ig1BNpWaVWuNrm73YiIiJbq71Wi+dP9eKL8OC351vwIasSSbXxwA=\ntrusted comment: timestamp:1555779966\tfile:test\nQtKMXWyYcwdpZAlPF7tE2ENJkRd1ujvKjlj1m9RtHTBnZPa5WKU5uWRs5GoP5M/VqE81QFuMKI5k/SfNQUaOAA==";

    #[test]
    fn verifies_minisign_payload_and_rejects_tampering() {
        let pubkey_b64 = STANDARD.encode(TEST_PUBKEY_DOC);
        let sig_b64 = STANDARD.encode(TEST_SIG_DOC);
        assert!(verify_minisign_payload(b"test", &sig_b64, &pubkey_b64).is_ok());
        assert!(verify_minisign_payload(b"tampered", &sig_b64, &pubkey_b64).is_err());
        assert!(verify_minisign_payload(b"test", &sig_b64, &STANDARD.encode("bad")).is_err());
    }

    #[test]
    fn enforces_ssrf_safe_trusted_update_urls() {
        assert!(validate_trusted_url(
            "https://aixnn.com/downloads/relay/manifest.json",
            "https://aixnn.com"
        )
        .is_ok());
        assert!(validate_trusted_url(
            "https://evil.example.com/manifest.json",
            "https://aixnn.com"
        )
        .is_err());
        assert!(validate_trusted_url(
            "http://aixnn.com/downloads/relay/manifest.json",
            "https://aixnn.com"
        )
        .is_err());
        assert!(validate_trusted_url(
            "http://127.0.0.1:8080/downloads/relay/manifest.json",
            "http://127.0.0.1:8080"
        )
        .is_ok());
    }

    #[tokio::test]
    async fn self_update_rejects_bad_signature_and_handles_up_to_date() {
        use axum::{routing::get, Json, Router};
        use std::net::SocketAddr;
        use tokio::sync::oneshot;

        let platform = runtime_platform();
        let bad_payload = b"#!/bin/sh\necho bad\n".to_vec();
        let bad_sha = sha256_hex(&bad_payload);
        let pubkey_b64 = STANDARD.encode(TEST_PUBKEY_DOC);
        let sig_b64 = STANDARD.encode(TEST_SIG_DOC);

        let state_dir = std::env::temp_dir().join(format!("aixnn-relay-upd-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&state_dir).unwrap();

        let (port_tx, port_rx) = oneshot::channel::<SocketAddr>();
        let plat_clone = platform.clone();
        let payload_clone = bad_payload.clone();
        let sig_clone = sig_b64.clone();
        let sha_clone = bad_sha.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _ = port_tx.send(addr);

        let app = Router::new()
            .route(
                "/same/manifest.json",
                get(move || async move {
                    Json(json!({
                        "version": RELAY_VERSION,
                        "artifacts": {}
                    }))
                }),
            )
            .route(
                "/bad/manifest.json",
                get(move || {
                    let p = plat_clone.clone();
                    let s = sha_clone.clone();
                    let sig = sig_clone.clone();
                    async move {
                        Json(json!({
                            "version": "9.9.9",
                            "artifacts": {
                                p: {
                                    "url": format!("http://{addr}/bad/bin"),
                                    "sha256": s,
                                    "sizeBytes": payload_clone.len(),
                                    "signature": sig
                                }
                            }
                        }))
                    }
                }),
            )
            .route(
                "/bad/bin",
                get(move || async move { bad_payload }),
            );

        let srv = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let bound = port_rx.await.unwrap();
        let http = reqwest::Client::new();
        let (status_tx, mut status_rx) = mpsc::channel(8);
        let (restart_tx, restart_rx) = watch::channel(false);
        let busy = Arc::new(AtomicBool::new(false));

        // 同版本未带 force 时直接返回 up_to_date，不触发重启。
        perform_self_update(
            http.clone(),
            format!("http://{bound}"),
            Some(state_dir.clone()),
            pubkey_b64.clone(),
            format!("http://{bound}/same/manifest.json"),
            None,
            false,
            busy.clone(),
            status_tx.clone(),
            restart_tx.clone(),
        )
        .await;
        let msg1: serde_json::Value =
            serde_json::from_str(&status_rx.recv().await.unwrap()).unwrap();
        assert_eq!(msg1["state"], "up_to_date");
        assert!(!*restart_rx.borrow());

        // 即使 SHA-256 一致，签名不匹配时也必须拒绝并停留在 failed，不覆盖任何文件。
        perform_self_update(
            http,
            format!("http://{bound}"),
            Some(state_dir.clone()),
            pubkey_b64,
            format!("http://{bound}/bad/manifest.json"),
            Some("9.9.9".into()),
            false,
            busy,
            status_tx,
            restart_tx,
        )
        .await;
        let mut states = Vec::new();
        while let Ok(raw) = status_rx.try_recv() {
            let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
            states.push(parsed["state"].as_str().unwrap().to_owned());
        }
        assert!(states.ends_with(&["failed".to_owned()]), "states={states:?}");
        assert!(!*restart_rx.borrow());
        assert!(!state_dir.join("bin/aixnn-opaque-relay").exists());

        srv.abort();
        let _ = std::fs::remove_dir_all(state_dir);
    }
}
