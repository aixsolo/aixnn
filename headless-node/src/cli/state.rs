//! Private headless state storage for `aixnn-cli`.
//!
//! Unlike the desktop app, a headless SSH or systemd server has no D-Bus
//! Secret Service / OS keychain. All sensitive credentials (`session.json`,
//! `device.json`, `proxy.json`) are stored inside a `0700` state directory
//! as `0600` files written atomically via temp file + fsync + rename.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

const SESSION_FILE: &str = "session.json";
const DEVICE_FILE: &str = "device.json";
const PROXY_FILE: &str = "proxy.json";
// Atomic heartbeat status read by the active guardian watchdog and `aixnn-cli status`.
const HEALTH_FILE: &str = "health.json";
pub const HOST_KEY_FILE: &str = "embedded-sshd-host-ed25519.key";

#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SavedSession {
    pub base_url: String,
    pub access_token: String,
    pub account_id: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[zeroize(skip)]
    pub expires_at: DateTime<Utc>,
}

impl SavedSession {
    pub fn is_valid(&self) -> bool {
        self.expires_at > Utc::now() && !self.access_token.is_empty() && !self.account_id.is_empty()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub install_proof: String,
    pub display_name: String,
    pub base_url: String,
    #[serde(default)]
    pub owner_account_id: Option<String>,
    #[serde(default)]
    pub registered: bool,
    #[serde(default)]
    pub claimed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyDescriptor {
    pub version: u8,
    pub port: u16,
    pub token: String,
}

/// Live runtime health snapshot updated atomically by `aixnn-cli serve` so an
/// external container watchdog can detect stuck signaling or dead relay sockets
/// even when the OS process stays alive across sandbox hibernation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonHealth {
    pub pid: u32,
    pub updated_at_epoch: i64,
    pub signaling_connected: bool,
    #[serde(default)]
    pub ssh_disabled: bool,
    pub relay_configured: bool,
    pub relay_ok: bool,
    #[serde(default)]
    pub last_publish_ok_epoch: Option<i64>,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default)]
    pub last_error: Option<String>,
}

impl DaemonHealth {
    /// Signaling may still be connected while an HTTP renewal is failing.
    pub fn is_online(&self) -> bool {
        self.signaling_connected
            && self.consecutive_failures == 0
            && self.last_publish_ok_epoch.is_some()
            && (!self.relay_configured || self.relay_ok)
    }
}

#[derive(Clone, Debug)]
pub struct CliStateStore {
    dir: PathBuf,
}

impl CliStateStore {
    /// Resolves the state directory in priority order:
    /// explicit `--state-dir` -> `AIXNN_CLI_STATE_DIR` -> writable persistent workspace
    /// (`AIXNN_WORKSPACE_ROOT`, Linux `/workspace/aixnn-cli`, `/workspaces/.aixnn-cli`)
    /// -> `$XDG_CONFIG_HOME/aixnn-cli` -> `$HOME/.config/aixnn-cli`.
    pub fn resolve(explicit: Option<&Path>) -> Result<Self, String> {
        let env_state = std::env::var_os("AIXNN_CLI_STATE_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let env_ws = std::env::var_os("AIXNN_WORKSPACE_ROOT")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let xdg = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);

        #[cfg(target_os = "linux")]
        let muse_workspace = home.as_ref().map(|dir| dir.join("workspace"));
        #[cfg(target_os = "linux")]
        let candidates = [
            (Path::new("/workspace"), "aixnn-cli"),
            (Path::new("/workspaces"), ".aixnn-cli"),
        ];
        #[cfg(target_os = "linux")]
        let candidates: Vec<_> = muse_workspace
            .as_deref()
            .filter(|dir| dir.is_dir() && super::daemon::is_muse_runtime())
            .map(|dir| (dir, "aixnn"))
            .into_iter()
            .chain(candidates)
            .collect();
        #[cfg(not(target_os = "linux"))]
        let candidates: Vec<(&Path, &str)> = vec![];

        let dir = resolve_state_dir_with_workspaces(
            explicit,
            env_state.as_deref(),
            env_ws.as_deref(),
            &candidates,
            xdg.as_deref(),
            home.as_deref(),
        )?;
        Self::open(dir)
    }

    pub fn open(dir: PathBuf) -> Result<Self, String> {
        ensure_private_dir(&dir)?;
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn load_session(&self) -> Result<Option<SavedSession>, String> {
        load_json(&self.dir.join(SESSION_FILE))
    }

    pub fn save_session(&self, session: &SavedSession) -> Result<(), String> {
        save_private_json(&self.dir.join(SESSION_FILE), session)
    }

    pub fn delete_session(&self) -> Result<(), String> {
        remove_if_exists(&self.dir.join(SESSION_FILE))
    }

    pub fn load_device(&self) -> Result<Option<DeviceIdentity>, String> {
        load_json(&self.dir.join(DEVICE_FILE))
    }

    pub fn save_device(&self, device: &DeviceIdentity) -> Result<(), String> {
        save_private_json(&self.dir.join(DEVICE_FILE), device)
    }

    /// Generates or loads the canonical 12-digit numeric device ID and 64-char hex
    /// install proof matching backend validation (`backend/src/main.rs` &
    /// `installation_identity.rs`).
    ///
    /// - Legacy 6-11 digit numeric IDs are left-padded with `'0'` in place so the
    ///   existing `install_proof` remains valid.
    /// - Non-numeric legacy IDs (e.g. `AX-...`) are rotated to a brand-new
    ///   12-digit numeric ID with a fresh proof and unclaimed enrollment state.
    /// - Switching control planes or accounts also rotates the device identity.
    pub fn load_or_create_device(
        &self,
        base_url: &str,
        expected_account_id: Option<&str>,
        display_name: Option<&str>,
    ) -> Result<DeviceIdentity, String> {
        let mut preserved_alias = None;
        if let Some(mut existing) = self.load_device()? {
            let same_server = existing.base_url == base_url;
            let same_account = match (expected_account_id, existing.owner_account_id.as_deref()) {
                (Some(expected), Some(owner)) => expected == owner,
                _ => true,
            };
            if same_server && same_account {
                if let Some(normalized) = normalize_or_pad_device_id(&existing.device_id) {
                    let mut dirty = false;
                    if normalized != existing.device_id {
                        existing.device_id = normalized;
                        dirty = true;
                    }
                    if let Some(name) = display_name.filter(|s| !s.trim().is_empty()) {
                        if existing.display_name != name.trim() {
                            existing.display_name = name.trim().to_owned();
                            dirty = true;
                        }
                    }
                    if dirty {
                        self.save_device(&existing)?;
                    }
                    return Ok(existing);
                }
                // Non-numeric legacy IDs (such as `AX-...`) cannot be zero-padded;
                // preserve the display alias while regenerating a fresh 12-digit identity.
                preserved_alias = Some(existing.display_name.clone());
            }
        }
        self.create_fresh_device_identity(
            base_url,
            display_name.or(preserved_alias.as_deref()),
            None,
        )
    }

    /// Explicitly resets the local CLI device identity to a new, distinct 12-digit
    /// numeric device ID and fresh install proof, clearing previous registration state.
    pub fn reset_device_identity(
        &self,
        base_url: &str,
        display_name: Option<&str>,
    ) -> Result<DeviceIdentity, String> {
        let existing = self.load_device()?;
        let previous_id = existing.as_ref().map(|d| d.device_id.as_str());
        let fallback_alias = existing.as_ref().map(|d| d.display_name.as_str());
        self.create_fresh_device_identity(base_url, display_name.or(fallback_alias), previous_id)
    }

    fn create_fresh_device_identity(
        &self,
        base_url: &str,
        display_name: Option<&str>,
        avoid_device_id: Option<&str>,
    ) -> Result<DeviceIdentity, String> {
        let device_id = loop {
            let candidate = random_device_id()?;
            if avoid_device_id != Some(candidate.as_str()) {
                break candidate;
            }
        };
        let install_proof = random_hex(32)?;
        let alias = display_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(default_hostname);
        let identity = DeviceIdentity {
            device_id,
            install_proof,
            display_name: alias,
            base_url: base_url.to_owned(),
            owner_account_id: None,
            registered: false,
            claimed: false,
        };
        self.save_device(&identity)?;
        Ok(identity)
    }

    pub fn load_proxy(&self) -> Result<Option<ProxyDescriptor>, String> {
        load_json(&self.dir.join(PROXY_FILE))
    }

    pub fn save_proxy(&self, descriptor: &ProxyDescriptor) -> Result<(), String> {
        save_private_json(&self.dir.join(PROXY_FILE), descriptor)
    }

    pub fn delete_proxy(&self) -> Result<(), String> {
        remove_if_exists(&self.dir.join(PROXY_FILE))
    }

    pub fn health_path(&self) -> PathBuf {
        self.dir.join(HEALTH_FILE)
    }

    pub fn load_health(&self) -> Result<Option<DaemonHealth>, String> {
        load_json(&self.health_path())
    }

    pub fn save_health(&self, health: &DaemonHealth) -> Result<(), String> {
        save_private_json(&self.health_path(), health)
    }

    pub fn delete_health(&self) -> Result<(), String> {
        remove_if_exists(&self.health_path())
    }
}

pub fn default_hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .and_then(|out| String::from_utf8(out.stdout).ok())
        })
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s.len() <= 120)
        .unwrap_or_else(|| "aixnn-cli-server".to_owned())
}

// Normalizes canonical 12-digit IDs and zero-pads legacy 6-11 digit numeric IDs on the left.
// Returns None for non-numeric legacy IDs (e.g. `AX-...`) so callers regenerate a 12-digit ID.
fn normalize_or_pad_device_id(id: &str) -> Option<String> {
    if !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match id.len() {
        12 => Some(id.to_owned()),
        6..=11 => Some(format!("{id:0>12}")),
        _ => None,
    }
}

// 12 digits without leading zero, matching desktop `installation_identity.rs` and `device_enrollment.rs`.
fn random_device_id() -> Result<String, String> {
    const RANGE: u64 = 900_000_000_000;
    const LIMIT: u64 = u64::MAX - (u64::MAX % RANGE);
    loop {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).map_err(|_| "OS entropy unavailable")?;
        let value = u64::from_le_bytes(bytes);
        if value < LIMIT {
            return Ok((100_000_000_000 + value % RANGE).to_string());
        }
    }
}

pub fn random_hex(num_bytes: usize) -> Result<String, String> {
    let mut bytes = vec![0u8; num_bytes];
    getrandom::fill(&mut bytes).map_err(|_| "OS entropy unavailable")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Prompts for a password on stdin while suppressing terminal ECHO on Unix TTYs.
/// An RAII guard restores terminal flags even if reading fails.
pub fn prompt_password(prompt: &str) -> Result<String, String> {
    use std::io::BufRead;

    print!("{prompt}");
    std::io::stdout().flush().map_err(|e| e.to_string())?;

    #[cfg(unix)]
    struct EchoGuard {
        fd: i32,
        orig: libc::termios,
        active: bool,
    }
    #[cfg(unix)]
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            if self.active {
                unsafe {
                    libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
                }
            }
        }
    }

    #[cfg(unix)]
    let _guard = {
        use std::os::fd::AsRawFd;
        let fd = std::io::stdin().as_raw_fd();
        let mut term: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::isatty(fd) } == 1 && unsafe { libc::tcgetattr(fd, &mut term) } == 0 {
            let orig = term;
            term.c_lflag &= !libc::ECHO;
            let active = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &term) } == 0;
            Some(EchoGuard { fd, orig, active })
        } else {
            None
        }
    };

    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("Failed reading password: {e}"))?;
    #[cfg(unix)]
    if _guard.is_some() {
        println!();
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| {
            format!(
                "Failed to create CLI state directory {}: {e}",
                dir.display()
            )
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("Failed to inspect {}: {e}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "State path {} must be a real directory",
                dir.display()
            ));
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Failed to secure {}: {e}", dir.display()))?;
    }
    Ok(())
}

fn load_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| format!("Failed to parse {}: {e}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("Failed to read {}: {e}", path.display(), e = err)),
    }
}

pub(super) fn save_private_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| format!("Serialize error: {e}"))?;
    let parent = path.parent().ok_or("Invalid state file path")?;
    ensure_private_dir(parent)?;
    let tmp = parent.join(format!(
        ".tmp-{}-{}",
        uuid::Uuid::new_v4(),
        path.file_name().and_then(|s| s.to_str()).unwrap_or("state")
    ));
    let write_res = (|| -> Result<(), String> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file: File = opts
            .open(&tmp)
            .map_err(|e| format!("Failed to open {}: {e}", tmp.display()))?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("Failed to write {}: {e}", tmp.display()))?;
        fs::rename(&tmp, path).map_err(|e| format!("Failed to save {}: {e}", path.display()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

fn remove_if_exists(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("Failed to remove {}: {err}", path.display())),
    }
}

fn is_writable_dir(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `c_path` is NUL-terminated for a valid directory path.
        unsafe { libc::access(c_path.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

// Pure path resolution helper so persistent workspace precedence can be unit-tested cleanly
// across platforms without mutating process globals or touching root `/workspace`.
fn resolve_state_dir_with_workspaces(
    explicit: Option<&Path>,
    env_state_dir: Option<&Path>,
    env_workspace_root: Option<&Path>,
    workspace_candidates: &[(&Path, &str)],
    xdg_config_home: Option<&Path>,
    home_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    if let Some(env_dir) = env_state_dir {
        return Ok(env_dir.to_path_buf());
    }
    if let Some(ws_root) = env_workspace_root.filter(|p| is_writable_dir(p)) {
        return Ok(ws_root.join("aixnn-cli").join("state"));
    }
    for (root, child) in workspace_candidates {
        if is_writable_dir(root) {
            return Ok(root.join(child).join("state"));
        }
    }
    if let Some(xdg) = xdg_config_home {
        return Ok(xdg.join("aixnn-cli"));
    }
    if let Some(home) = home_dir {
        return Ok(home.join(".config").join("aixnn-cli"));
    }
    Err("Unable to determine state directory; pass --state-dir".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_store_persists_session_and_device_with_private_permissions() {
        let dir =
            std::env::temp_dir().join(format!("aixnn-cli-state-test-{}", uuid::Uuid::new_v4()));
        let store = CliStateStore::open(dir.clone()).unwrap();

        let session = SavedSession {
            base_url: "https://aixnn.com/".into(),
            access_token: "tok_test_123".into(),
            account_id: uuid::Uuid::new_v4().to_string(),
            email: Some("cli@example.com".into()),
            scope: Some("cli:full".into()),
            expires_at: Utc::now() + chrono::Duration::hours(1),
        };
        store.save_session(&session).unwrap();
        let reloaded = store.load_session().unwrap().unwrap();
        assert_eq!(reloaded.access_token, session.access_token);
        assert!(reloaded.is_valid());

        let device = store
            .load_or_create_device("https://aixnn.com/", Some("acct-1"), Some("prod-box"))
            .unwrap();
        assert_eq!(device.device_id.len(), 12);
        assert!(device.device_id.bytes().all(|b| b.is_ascii_digit()));
        assert!(!device.device_id.starts_with('0'));
        assert_eq!(device.install_proof.len(), 64);

        // Explicit reset issues a new distinct 12-digit ID and clears registration flags.
        let reset = store
            .reset_device_identity("https://aixnn.com/", None)
            .unwrap();
        assert_eq!(reset.device_id.len(), 12);
        assert_ne!(reset.device_id, device.device_id);
        assert_eq!(reset.display_name, "prod-box");
        assert!(!reset.registered);
        assert!(!reset.claimed);

        // Legacy 9-digit numeric ID is left-padded with '0' while preserving install_proof.
        let mut legacy_num = reset.clone();
        legacy_num.device_id = "878223943".into();
        legacy_num.registered = true;
        store.save_device(&legacy_num).unwrap();
        let padded = store
            .load_or_create_device("https://aixnn.com/", Some("acct-1"), None)
            .unwrap();
        assert_eq!(padded.device_id, "000878223943");
        assert_eq!(padded.install_proof, legacy_num.install_proof);
        assert!(padded.registered);

        // Legacy non-numeric `AX-` ID is regenerated into a 12-digit numeric ID with fresh proof.
        let mut legacy_ax = padded.clone();
        legacy_ax.device_id = "AX-535aa756b658c213c54f5ea3".into();
        legacy_ax.registered = true;
        legacy_ax.claimed = true;
        store.save_device(&legacy_ax).unwrap();
        let regenerated = store
            .load_or_create_device("https://aixnn.com/", Some("acct-1"), None)
            .unwrap();
        assert_eq!(regenerated.device_id.len(), 12);
        assert!(regenerated.device_id.bytes().all(|b| b.is_ascii_digit()));
        assert!(!regenerated.device_id.starts_with('0'));
        assert_ne!(regenerated.install_proof, legacy_ax.install_proof);
        assert!(!regenerated.registered);
        assert!(!regenerated.claimed);

        // Switching servers or accounts must rotate the device identity instead of colliding.
        let mut owned_device = regenerated.clone();
        owned_device.owner_account_id = Some("acct-1".into());
        store.save_device(&owned_device).unwrap();
        let rotated = store
            .load_or_create_device("https://aixnn.com/", Some("acct-2"), None)
            .unwrap();
        assert_ne!(rotated.device_id, owned_device.device_id);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let sess_mode = fs::metadata(dir.join(SESSION_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(sess_mode, 0o600);
        }

        store.delete_session().unwrap();
        assert!(store.load_session().unwrap().is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn resolves_persistent_workspace_state_dirs_with_correct_precedence() {
        let base = std::env::temp_dir().join(format!("aixnn-cli-ws-test-{}", uuid::Uuid::new_v4()));
        let ws_one = base.join("workspace");
        let ws_many = base.join("workspaces");
        let env_ws = base.join("custom-ws");
        let xdg = base.join("xdg");
        let home = base.join("home");
        fs::create_dir_all(&ws_one).unwrap();
        fs::create_dir_all(&ws_many).unwrap();
        fs::create_dir_all(&env_ws).unwrap();

        let candidates = [
            (ws_one.as_path(), "aixnn-cli"),
            (ws_many.as_path(), ".aixnn-cli"),
        ];

        // 1. Explicit --state-dir overrides everything.
        assert_eq!(
            resolve_state_dir_with_workspaces(
                Some(Path::new("/explicit/state")),
                Some(Path::new("/env/state")),
                Some(&env_ws),
                &candidates,
                Some(&xdg),
                Some(&home),
            )
            .unwrap(),
            PathBuf::from("/explicit/state")
        );

        // 2. AIXNN_CLI_STATE_DIR overrides workspace roots.
        assert_eq!(
            resolve_state_dir_with_workspaces(
                None,
                Some(Path::new("/env/state")),
                Some(&env_ws),
                &candidates,
                Some(&xdg),
                Some(&home),
            )
            .unwrap(),
            PathBuf::from("/env/state")
        );

        // 3. Writable AIXNN_WORKSPACE_ROOT resolves to <root>/aixnn-cli/state.
        assert_eq!(
            resolve_state_dir_with_workspaces(
                None,
                None,
                Some(&env_ws),
                &candidates,
                Some(&xdg),
                Some(&home),
            )
            .unwrap(),
            env_ws.join("aixnn-cli").join("state")
        );

        // 4. Writable /workspace-style root resolves to <dir>/aixnn-cli/state.
        assert_eq!(
            resolve_state_dir_with_workspaces(
                None,
                None,
                None,
                &candidates,
                Some(&xdg),
                Some(&home),
            )
            .unwrap(),
            ws_one.join("aixnn-cli").join("state")
        );

        // 5. Fallback to /workspaces-style root -> <dir>/.aixnn-cli/state.
        fs::remove_dir_all(&ws_one).unwrap();
        assert_eq!(
            resolve_state_dir_with_workspaces(
                None,
                None,
                None,
                &candidates,
                Some(&xdg),
                Some(&home),
            )
            .unwrap(),
            ws_many.join(".aixnn-cli").join("state")
        );

        // 6. Fallback to XDG -> HOME when no workspace root is present.
        fs::remove_dir_all(&ws_many).unwrap();
        assert_eq!(
            resolve_state_dir_with_workspaces(
                None,
                None,
                None,
                &candidates,
                Some(&xdg),
                Some(&home),
            )
            .unwrap(),
            xdg.join("aixnn-cli")
        );
        assert_eq!(
            resolve_state_dir_with_workspaces(None, None, None, &candidates, None, Some(&home))
                .unwrap(),
            home.join(".config").join("aixnn-cli")
        );

        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn health_file_roundtrips_and_deletes_cleanly() {
        let base = std::env::temp_dir().join(format!("aixnn-health-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let store = CliStateStore::open(base.clone()).unwrap();
        let sample = DaemonHealth {
            pid: 4242,
            updated_at_epoch: 1_765_000_000,
            signaling_connected: true,
            ssh_disabled: false,
            relay_configured: true,
            relay_ok: true,
            last_publish_ok_epoch: Some(1_765_000_000),
            consecutive_failures: 0,
            last_error: None,
        };
        store.save_health(&sample).unwrap();
        assert_eq!(store.load_health().unwrap().as_ref(), Some(&sample));
        store.delete_health().unwrap();
        assert!(store.load_health().unwrap().is_none());
        let _ = fs::remove_dir_all(base);
    }
}
