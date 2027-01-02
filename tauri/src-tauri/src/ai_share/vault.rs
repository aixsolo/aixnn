//! Local AES/ChaCha20-Poly1305 encrypted credential vault for imported AI accounts.
//!
//! Security boundary:
//! - Imported OAuth tokens and API keys NEVER leave the local machine and are NEVER
//!   serialized into `local-policy-state.json` or sent to the control plane.
//! - The 32-byte master key is stored in the OS credential vault (`credential_vault::Entry`)
//!   with a private `0600` keyfile fallback inside `<app_data_dir>/ai-share/vault.key`
//!   for headless or restricted environments where OS keyring access is unavailable.
//! - Every stored credential record uses a random 12-byte nonce and authenticates
//!   `<tool_id>:<account_id>` as AAD so records cannot be transplanted across tools.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

const VAULT_FILE_NAME: &str = "ai-share-vault.json";
const FALLBACK_KEY_FILE: &str = "vault.key";
const KEYRING_ACCOUNT: &str = "ai-share-vault-v1";
const ENVELOPE_PREFIX: &str = "AIXNN_VAULT_V1:";

/// Sensitive upstream credentials held only inside the encrypted vault and Rust memory.
/// Custom `Debug` intentionally redacts all secret values so logs/errors never leak tokens.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct StoredCredentialSecret {
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub api_key: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub base_url: Option<String>,
    pub account_id: Option<String>,
    pub project_id: Option<String>,
    pub domain: Option<String>,
    pub scope: Option<String>,
    pub organization_id: Option<String>,
    #[serde(default)]
    pub extra: HashMap<String, String>,
}

impl std::fmt::Debug for StoredCredentialSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Deliberately omit secret string contents to prevent accidental token leakage in logs.
        f.debug_struct("StoredCredentialSecret")
            .field("has_access_token", &self.access_token.is_some())
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("has_api_key", &self.api_key.is_some())
            .field("base_url", &self.base_url)
            .field("domain", &self.domain)
            .finish()
    }
}

/// Encrypted vault record stored on disk. Only non-secret metadata sits in plaintext;
/// all token material resides in `encrypted_secret`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultAccountRecord {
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
    pub encrypted_secret: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct VaultFileEnvelope {
    version: u32,
    records: Vec<VaultAccountRecord>,
}

/// Manages encrypted storage of imported local AI credentials on disk.
pub struct AiCredentialVault {
    dir: PathBuf,
    vault_path: PathBuf,
    key_file_path: PathBuf,
    use_keyring: bool,
}

impl AiCredentialVault {
    /// Creates a vault rooted at `<app_data_dir>/ai-share` and enforces owner-only permissions.
    pub fn at_dir(dir: PathBuf) -> Result<Self, String> {
        ensure_private_dir(&dir)?;
        Ok(Self {
            vault_path: dir.join(VAULT_FILE_NAME),
            key_file_path: dir.join(FALLBACK_KEY_FILE),
            dir,
            use_keyring: true,
        })
    }

    #[cfg(test)]
    pub(crate) fn at_dir_for_tests(dir: PathBuf) -> Result<Self, String> {
        ensure_private_dir(&dir)?;
        Ok(Self {
            vault_path: dir.join(VAULT_FILE_NAME),
            key_file_path: dir.join(FALLBACK_KEY_FILE),
            dir,
            use_keyring: false,
        })
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn can_start_silently(&self) -> bool {
        if self.list_records().is_ok_and(|records| records.is_empty()) {
            return true;
        }
        let service = format!("{}.ai-share", crate::build_identity::IDENTIFIER);
        crate::mac_startup::silent(|| {
            crate::credential_vault::Entry::new(&service, KEYRING_ACCOUNT)
                .and_then(|entry| entry.get_password())
                .is_ok_and(|encoded| decode_key(&encoded).is_some())
        }).unwrap_or(false)
    }

    /// Loads or provisions the 32-byte ChaCha20Poly1305 master key.
    fn master_key(&self) -> Result<[u8; 32], String> {
        // Prefer the OS credential vault so key material stays out of ordinary user files,
        // falling back to a 0600 file in app_data_dir if the keyring backend is unavailable.
        if self.use_keyring {
            let service = format!("{}.ai-share", crate::build_identity::IDENTIFIER);
            if let Ok(entry) = crate::credential_vault::Entry::new(&service, KEYRING_ACCOUNT) {
                match entry.get_password() {
                    Ok(encoded) => {
                        if let Some(key) = decode_key(&encoded) {
                            return Ok(key);
                        }
                    }
                    Err(crate::credential_vault::Error::NoEntry) => {
                        let key = generate_random_key()?;
                        if entry.set_password(&B64.encode(key)).is_ok() {
                            return Ok(key);
                        }
                    }
                    Err(_) => {}
                }
            }
        }
        if self.key_file_path.is_file() {
            let raw = fs::read_to_string(&self.key_file_path)
                .map_err(|e| format!("Failed to read AI vault key: {e}"))?;
            if let Some(key) = decode_key(raw.trim()) {
                return Ok(key);
            }
        }
        let key = generate_random_key()?;
        write_private_bytes(&self.key_file_path, B64.encode(key).as_bytes())?;
        Ok(key)
    }

    fn load_envelope(&self) -> Result<VaultFileEnvelope, String> {
        if !self.vault_path.is_file() {
            return Ok(VaultFileEnvelope {
                version: 1,
                records: Vec::new(),
            });
        }
        let raw = fs::read_to_string(&self.vault_path)
            .map_err(|e| format!("Failed to read AI vault file: {e}"))?;
        if raw.trim().is_empty() {
            return Ok(VaultFileEnvelope {
                version: 1,
                records: Vec::new(),
            });
        }
        serde_json::from_str(&raw).map_err(|e| format!("Corrupt AI vault file: {e}"))
    }

    fn save_envelope(&self, env: &VaultFileEnvelope) -> Result<(), String> {
        ensure_private_dir(&self.dir)?;
        let bytes = serde_json::to_vec_pretty(env)
            .map_err(|e| format!("Failed to serialize AI vault: {e}"))?;
        write_private_bytes(&self.vault_path, &bytes)
    }

    /// Encrypts `secret` bound to `(tool_id, id)` AAD.
    pub fn encrypt_secret(
        &self,
        tool_id: &str,
        id: &str,
        secret: &StoredCredentialSecret,
    ) -> Result<String, String> {
        let key = self.master_key()?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| "Invalid AI vault cipher key".to_string())?;
        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes).map_err(|_| "RNG unavailable for AI vault".to_string())?;
        let plaintext = serde_json::to_vec(secret)
            .map_err(|e| format!("Failed to serialize credential secret: {e}"))?;
        let aad = format!("{tool_id}:{id}");
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "Failed to encrypt AI credential".to_string())?;
        let mut combined = Vec::with_capacity(12 + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(format!("{ENVELOPE_PREFIX}{}", B64.encode(combined)))
    }

    /// Decrypts `encrypted` verifying `(tool_id, id)` AAD.
    pub fn decrypt_secret(
        &self,
        tool_id: &str,
        id: &str,
        encrypted: &str,
    ) -> Result<StoredCredentialSecret, String> {
        let payload_b64 = encrypted
            .strip_prefix(ENVELOPE_PREFIX)
            .ok_or_else(|| "Unsupported AI vault envelope".to_string())?;
        let raw = B64
            .decode(payload_b64.trim())
            .map_err(|_| "Invalid base64 in AI vault envelope".to_string())?;
        if raw.len() < 13 {
            return Err("Truncated AI vault ciphertext".into());
        }
        let (nonce_bytes, ciphertext) = raw.split_at(12);
        let key = self.master_key()?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| "Invalid AI vault cipher key".to_string())?;
        let aad = format!("{tool_id}:{id}");
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "Failed to decrypt AI credential (key mismatch or tampered)".to_string())?;
        serde_json::from_slice(&plaintext)
            .map_err(|e| format!("Corrupt decrypted AI credential payload: {e}"))
    }

    /// Lists all imported account records (metadata + encrypted blob).
    pub fn list_records(&self) -> Result<Vec<VaultAccountRecord>, String> {
        Ok(self.load_envelope()?.records)
    }

    /// Lists records belonging to a specific tool.
    pub fn records_for_tool(&self, tool_id: &str) -> Result<Vec<VaultAccountRecord>, String> {
        Ok(self
            .load_envelope()?
            .records
            .into_iter()
            .filter(|r| r.tool_id == tool_id)
            .collect())
    }

    /// Inserts or updates a credential record by `(tool_id, fingerprint)` and marks it active.
    pub fn upsert_account(
        &self,
        mut record: VaultAccountRecord,
        secret: &StoredCredentialSecret,
    ) -> Result<VaultAccountRecord, String> {
        let mut env = self.load_envelope()?;
        if record.id.is_empty() {
            record.id = deterministic_record_id(&record.tool_id, &record.fingerprint);
        }
        record.encrypted_secret = self.encrypt_secret(&record.tool_id, &record.id, secret)?;
        record.active = true;
        // Ensure exactly one active account per tool so upstream routing stays deterministic.
        for existing in &mut env.records {
            if existing.tool_id == record.tool_id {
                existing.active = false;
            }
        }
        if let Some(pos) = env
            .records
            .iter()
            .position(|r| r.tool_id == record.tool_id && r.fingerprint == record.fingerprint)
        {
            record.id = env.records[pos].id.clone();
            record.encrypted_secret = self.encrypt_secret(&record.tool_id, &record.id, secret)?;
            env.records[pos] = record.clone();
        } else {
            env.records.push(record.clone());
        }
        self.save_envelope(&env)?;
        Ok(record)
    }

    /// Updates status/timestamps on an existing record (e.g., after connectivity test).
    pub fn update_status(
        &self,
        tool_id: &str,
        account_id: &str,
        checked_at: String,
        status: String,
    ) -> Result<(), String> {
        let mut env = self.load_envelope()?;
        if let Some(rec) = env
            .records
            .iter_mut()
            .find(|r| r.tool_id == tool_id && r.id == account_id)
        {
            rec.last_checked_at = Some(checked_at);
            rec.last_status = Some(status);
            self.save_envelope(&env)?;
        }
        Ok(())
    }

    /// Removes a specific imported record (or all records for `tool_id` when `record_id` is None).
    pub fn remove_account(&self, tool_id: &str, record_id: Option<&str>) -> Result<bool, String> {
        let mut env = self.load_envelope()?;
        let before = env.records.len();
        env.records.retain(|r| {
            if r.tool_id != tool_id {
                return true;
            }
            match record_id {
                Some(id) => r.id != id,
                None => false,
            }
        });
        let changed = env.records.len() != before;
        if changed {
            if !env
                .records
                .iter()
                .any(|r| r.tool_id == tool_id && r.active)
            {
                if let Some(first) = env.records.iter_mut().find(|r| r.tool_id == tool_id) {
                    first.active = true;
                }
            }
            self.save_envelope(&env)?;
        }
        Ok(changed)
    }

    /// Returns the active record and its decrypted secret for a tool.
    pub fn active_credential(
        &self,
        tool_id: &str,
    ) -> Result<Option<(VaultAccountRecord, StoredCredentialSecret)>, String> {
        let env = self.load_envelope()?;
        let Some(rec) = env
            .records
            .iter()
            .find(|r| r.tool_id == tool_id && r.active)
            .or_else(|| env.records.iter().find(|r| r.tool_id == tool_id))
            .cloned()
        else {
            return Ok(None);
        };
        let secret = self.decrypt_secret(&rec.tool_id, &rec.id, &rec.encrypted_secret)?;
        Ok(Some((rec, secret)))
    }
}

fn deterministic_record_id(tool_id: &str, fingerprint: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tool_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(fingerprint.as_bytes());
    let digest = hasher.finalize();
    format!(
        "{tool_id}-{}",
        digest.iter().take(8).map(|b| format!("{b:02x}")).collect::<String>()
    )
}

fn decode_key(raw: &str) -> Option<[u8; 32]> {
    let bytes = B64.decode(raw.trim()).ok()?;
    bytes.try_into().ok()
}

fn generate_random_key() -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|_| "RNG unavailable for AI vault key".to_string())?;
    Ok(key)
}

/// Ensures directory exists and has `0700` owner-only permissions on Unix.
pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("Failed to create AI share dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Failed to secure AI share dir: {e}"))?;
    }
    Ok(())
}

/// Atomically writes `bytes` to `path` with `0600` permissions on Unix.
pub(crate) fn write_private_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("tmp-{pid}-{nanos}"));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("Failed to stage private AI file: {e}"))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("Failed to write private AI file: {e}")
        })?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("Failed to commit private AI file: {e}")
    })
}

/// Produces a redacted preview string (`sk-a...1234`) safe for UI display.
pub fn redact_token_preview(token: Option<&str>) -> String {
    let Some(raw) = token.map(str::trim).filter(|s| !s.is_empty()) else {
        return "—".to_string();
    };
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 8 {
        return "••••".to_string();
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars.iter().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
    format!("{head}…{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_roundtrip_and_aad_tamper_protection() {
        let dir = std::env::temp_dir().join(format!("aixnn-vault-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let vault = AiCredentialVault::at_dir_for_tests(dir.clone()).unwrap();

        let secret = StoredCredentialSecret {
            access_token: Some("secret-access-token-12345".into()),
            refresh_token: Some("secret-refresh-67890".into()),
            ..Default::default()
        };
        assert!(!format!("{secret:?}").contains("secret-access-token-12345"));

        let rec = VaultAccountRecord {
            id: String::new(),
            tool_id: "claude".into(),
            label: "alice@example.com".into(),
            email: Some("alice@example.com".into()),
            account_id: Some("acct-1".into()),
            plan_type: Some("pro".into()),
            auth_kind: "oauth".into(),
            fingerprint: "fp-1".into(),
            token_preview: redact_token_preview(secret.access_token.as_deref()),
            expires_at: Some(1_900_000_000),
            can_refresh: true,
            imported_at: "2026-12-13T00:00:00Z".into(),
            last_checked_at: None,
            last_status: None,
            active: true,
            encrypted_secret: String::new(),
        };
        let saved = vault.upsert_account(rec, &secret).unwrap();
        let (loaded_rec, loaded_sec) = vault.active_credential("claude").unwrap().unwrap();
        assert_eq!(loaded_rec.id, saved.id);
        assert_eq!(loaded_sec.access_token.as_deref(), Some("secret-access-token-12345"));
        // Cross-tool decryption must fail due to AAD binding.
        assert!(vault
            .decrypt_secret("codex", &saved.id, &saved.encrypted_secret)
            .is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
