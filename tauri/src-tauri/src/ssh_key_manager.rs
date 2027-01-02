//! SSH identity inventory and OS-backed private-key custody.
//!
//! The durable policy file contains only `SshKeyMetadata`.  On macOS, private
//! OpenSSH material lives in a generic-password Keychain item.  We never pass
//! it to a control plane, audit event, MCP config, IDE config, or frontend.
//! Platforms without an available native vault fail closed; they never fall
//! back to a file-backed key or pretend that one is protected.
use crate::domain::{Capability, LocalControlPlane};
use chrono::{DateTime, Utc};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const LEGACY_KEYCHAIN_SERVICE: &str = "com.aixlink.ssh.ed25519";

fn keychain_service() -> String {
    crate::build_identity::ssh_key_service()
}

fn may_read_legacy_keychain() -> bool {
    crate::build_identity::is_production()
}
const SSH_ED25519: &[u8] = b"ssh-ed25519";

fn public_blob(key: &VerifyingKey) -> Vec<u8> {
    let mut blob = Vec::with_capacity(4 + SSH_ED25519.len() + 4 + key.as_bytes().len());
    blob.extend_from_slice(&(SSH_ED25519.len() as u32).to_be_bytes());
    blob.extend_from_slice(SSH_ED25519);
    blob.extend_from_slice(&(key.as_bytes().len() as u32).to_be_bytes());
    blob.extend_from_slice(key.as_bytes());
    blob
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeychainCredentialPreflight {
    CurrentCredentialAvailable,
    LegacyCredentialRequiresLocalMigration,
    NoCredential,
}

/// A non-secret Keychain account name. The version is persisted so future
/// account naming changes never guess which OS credential belongs to a key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeychainAccountLocator {
    pub version: u32,
    pub account: String,
}

impl KeychainAccountLocator {
    pub(crate) fn legacy(key_id: &str) -> Self {
        Self {
            version: 0,
            account: key_id.to_owned(),
        }
    }

    pub(crate) fn current(key_id: &str) -> Self {
        Self {
            version: 1,
            account: format!("v1:{key_id}"),
        }
    }

    pub(crate) fn rotated(key_id: &str) -> Self {
        Self {
            version: 1,
            account: format!(
                "v1:{key_id}:{}",
                Utc::now().timestamp_nanos_opt().unwrap_or_default()
            ),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyMetadata {
    pub id: String,
    pub label: String,
    /// This locator names an OS Keychain item only. It is not credential
    /// material and is safe to keep in the durable metadata inventory.
    #[serde(default)]
    pub keychain_account: KeychainAccountLocator,
    pub public_key: String,
    pub fingerprint: String,
    pub scope: Vec<Capability>,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub rotated_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateKeyRequest {
    pub key_id: String,
    pub label: String,
    pub scope: Vec<Capability>,
    pub expires_at: Option<DateTime<Utc>>,
    pub locally_confirmed: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct KeyActionRequest {
    pub key_id: String,
    pub locally_confirmed: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuthorizedKeysPreview {
    pub key_id: String,
    pub fingerprint: String,
    pub entry: String,
    pub remote_write_performed: bool,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeyManagerError {
    #[error("SSH key management requires macOS Keychain in this build")]
    Unsupported,
    #[error("local approval is required")]
    ApprovalRequired,
    #[error("invalid SSH key metadata")]
    InvalidMetadata,
    #[error("SSH key not found")]
    NotFound,
    #[error("SSH key is revoked or expired")]
    Inactive,
    #[error("Keychain operation failed")]
    Keychain,
    #[error("credential access requires local confirmation or re-login")]
    CredentialUnavailableRequiresRelogin,
    #[error("OpenSSH key generation failed")]
    Generation,
    #[error("local policy operation failed: {0}")]
    Policy(String),
}

fn valid_token(value: &str, min: usize, max: usize) -> bool {
    value.len() >= min
        && value.len() <= max
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}
fn validate_request(request: &CreateKeyRequest) -> Result<(), KeyManagerError> {
    if !valid_token(&request.key_id, 1, 80)
        || request.label.is_empty()
        || request.label.len() > 80
        || request.label.contains(['\n', '\r'])
        || request.scope.is_empty()
        || request.scope.iter().any(|capability| {
            !matches!(
                capability,
                Capability::SshTerminal
                    | Capability::SftpRead
                    | Capability::SftpWrite
                    | Capability::PortForward
            )
        })
        || request.expires_at.is_some_and(|time| time <= Utc::now())
    {
        return Err(KeyManagerError::InvalidMetadata);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
mod macos_keychain {
    use super::{
        keychain_service, may_read_legacy_keychain, public_blob, KeyManagerError,
        LEGACY_KEYCHAIN_SERVICE,
    };
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use ed25519_dalek::SigningKey;
    use security_framework::{
        item::{ItemClass, ItemSearchOptions},
        passwords,
        random::SecRandom,
    };
    use zeroize::Zeroize;

    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
    fn keychain_error(error: security_framework::base::Error) -> KeyManagerError {
        if error.code() == ERR_SEC_ITEM_NOT_FOUND {
            KeyManagerError::CredentialUnavailableRequiresRelogin
        } else {
            KeyManagerError::Keychain
        }
    }

    pub(super) fn item_state(id: &str, service: &str) -> Result<Option<()>, KeyManagerError> {
        let mut query = ItemSearchOptions::new();
        query
            .class(ItemClass::generic_password())
            .service(service)
            .account(id)
            // Attributes prove existence without copying the generic password.
            .load_attributes(true)
            .limit(1);
        match query.search() {
            Ok(items) if items.is_empty() => Ok(None),
            Ok(_) => Ok(Some(())),
            Err(error) if error.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
            Err(error) => Err(keychain_error(error)),
        }
    }

    pub(super) fn write_secret(account: &str, secret: &[u8]) -> Result<(), KeyManagerError> {
        passwords::set_generic_password(&keychain_service(), account, secret)
            .map_err(|_| KeyManagerError::Keychain)
    }

    pub(super) fn delete_secret(account: &str) -> Result<(), KeyManagerError> {
        passwords::delete_generic_password(&keychain_service(), account).map_err(keychain_error)
    }

    /// Generates the Ed25519 seed in memory using Apple's CSPRNG, then stores
    /// the seed directly through Security.framework. The seed never enters a
    /// command argument, temporary file, log, serialized state, or WebView.
    pub(super) fn generate(account: &str, label: &str) -> Result<String, KeyManagerError> {
        let mut seed = [0u8; 32];
        SecRandom::default()
            .copy_bytes(&mut seed)
            .map_err(|_| KeyManagerError::Generation)?;
        let signing = SigningKey::from_bytes(&seed);
        let public = signing.verifying_key();
        let encoded = STANDARD.encode(public_blob(&public));
        let result = write_secret(account, &seed);
        seed.zeroize();
        result?;
        Ok(format!("ssh-ed25519 {encoded} aixnn:{label}"))
    }

    pub(super) fn preflight(
        id: &str,
    ) -> Result<super::KeychainCredentialPreflight, KeyManagerError> {
        let current_account = super::KeychainAccountLocator::current(id);
        if item_state(&current_account.account, &keychain_service())?.is_some() {
            return Ok(super::KeychainCredentialPreflight::CurrentCredentialAvailable);
        }
        if may_read_legacy_keychain() && item_state(id, LEGACY_KEYCHAIN_SERVICE)?.is_some() {
            return Ok(super::KeychainCredentialPreflight::LegacyCredentialRequiresLocalMigration);
        }
        Ok(super::KeychainCredentialPreflight::NoCredential)
    }
}

#[cfg(not(target_os = "macos"))]
mod native_vault {
    use super::{
        keychain_service, may_read_legacy_keychain, public_blob, KeyManagerError,
        KeychainAccountLocator, KeychainCredentialPreflight, LEGACY_KEYCHAIN_SERVICE,
    };
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use ed25519_dalek::SigningKey;
    use getrandom::fill;
    use crate::credential_vault::{Entry, Error as KeyringError};
    use zeroize::Zeroize;

    fn entry(account: &str, service: &str) -> Result<Entry, KeyManagerError> {
        Entry::new(service, account).map_err(|_| KeyManagerError::Keychain)
    }

    fn exists(account: &str, service: &str) -> Result<bool, KeyManagerError> {
        match entry(account, service)?.get_attributes() {
            Ok(_) => Ok(true),
            Err(KeyringError::NoEntry) => Ok(false),
            Err(_) => Err(KeyManagerError::CredentialUnavailableRequiresRelogin),
        }
    }

    pub(super) fn preflight(id: &str) -> Result<KeychainCredentialPreflight, KeyManagerError> {
        let current = KeychainAccountLocator::current(id);
        if exists(&current.account, &keychain_service())? {
            return Ok(KeychainCredentialPreflight::CurrentCredentialAvailable);
        }
        if may_read_legacy_keychain() && exists(id, LEGACY_KEYCHAIN_SERVICE)? {
            return Ok(KeychainCredentialPreflight::LegacyCredentialRequiresLocalMigration);
        }
        Ok(KeychainCredentialPreflight::NoCredential)
    }

    pub(super) fn write_secret(account: &str, seed: &[u8]) -> Result<(), KeyManagerError> {
        let encoded = STANDARD.encode(seed);
        entry(account, &keychain_service())?
            .set_password(&encoded)
            .map_err(|_| KeyManagerError::Keychain)
    }

    pub(super) fn delete_secret(account: &str) -> Result<(), KeyManagerError> {
        match entry(account, &keychain_service())?.delete_credential() {
            Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
            Err(_) => Err(KeyManagerError::Keychain),
        }
    }

    pub(super) fn generate(account: &str, label: &str) -> Result<String, KeyManagerError> {
        let mut seed = [0u8; 32];
        fill(&mut seed).map_err(|_| KeyManagerError::Generation)?;
        let signing = SigningKey::from_bytes(&seed);
        let public = signing.verifying_key();
        let encoded = STANDARD.encode(public_blob(&public));
        let result = write_secret(account, &seed);
        seed.zeroize();
        result?;
        Ok(format!("ssh-ed25519 {encoded} aixnn:{label}"))
    }
}

/// Checks only the two fixed product Keychain services without requesting a
/// secret value. Legacy material is never copied, deleted, or used to create a
/// replacement identity; a caller must collect a separate local migration
/// confirmation before acting on the legacy result.
#[cfg(target_os = "macos")]
pub fn preflight_keychain_credential(
    key_id: &str,
) -> Result<KeychainCredentialPreflight, KeyManagerError> {
    if !valid_token(key_id, 1, 80) {
        return Err(KeyManagerError::InvalidMetadata);
    }
    macos_keychain::preflight(key_id)
}

#[cfg(not(target_os = "macos"))]
pub fn preflight_keychain_credential(
    key_id: &str,
) -> Result<KeychainCredentialPreflight, KeyManagerError> {
    if !valid_token(key_id, 1, 80) {
        return Err(KeyManagerError::InvalidMetadata);
    }
    native_vault::preflight(key_id)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SshKeyLifecycleOperation {
    Create,
    Rotate,
    Delete,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SshKeyLifecycleStage {
    Prepared,
    PolicyCommitted,
}

/// Private on-disk recovery data. It deliberately contains only versioned
/// Keychain account locators and public identity metadata—never a seed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SshKeyLifecycleRecord {
    pub operation: SshKeyLifecycleOperation,
    pub stage: SshKeyLifecycleStage,
    pub old_key: Option<SshKeyMetadata>,
    pub new_key: Option<SshKeyMetadata>,
    /// Staged non-secret account locator, present before a generated public key
    /// is available so the journal can be made durable before Keychain changes.
    pub staged_account: Option<KeychainAccountLocator>,
}

pub(crate) enum KeyMutation {
    Create(SshKeyMetadata),
    Revoke(SshKeyMetadata),
    Rotate {
        key: SshKeyMetadata,
        old_key: SshKeyMetadata,
    },
    Delete {
        key: SshKeyMetadata,
    },
}

impl KeyMutation {
    pub(crate) fn metadata(&self) -> Option<SshKeyMetadata> {
        match self {
            Self::Create(key) | Self::Revoke(key) | Self::Rotate { key, .. } => Some(key.clone()),
            Self::Delete { .. } => None,
        }
    }

    pub(crate) fn lifecycle_record(&self) -> Option<SshKeyLifecycleRecord> {
        match self {
            Self::Create(key) => Some(SshKeyLifecycleRecord {
                operation: SshKeyLifecycleOperation::Create,
                stage: SshKeyLifecycleStage::Prepared,
                old_key: None,
                new_key: Some(key.clone()),
                staged_account: Some(key.keychain_account.clone()),
            }),
            Self::Rotate { key, old_key } => Some(SshKeyLifecycleRecord {
                operation: SshKeyLifecycleOperation::Rotate,
                stage: SshKeyLifecycleStage::Prepared,
                old_key: Some(old_key.clone()),
                new_key: Some(key.clone()),
                staged_account: Some(key.keychain_account.clone()),
            }),
            Self::Delete { key } => Some(SshKeyLifecycleRecord {
                operation: SshKeyLifecycleOperation::Delete,
                stage: SshKeyLifecycleStage::Prepared,
                old_key: Some(key.clone()),
                new_key: None,
                staged_account: None,
            }),
            Self::Revoke(_) => None,
        }
    }

    pub(crate) fn policy_committed_record(&self) -> Option<SshKeyLifecycleRecord> {
        self.lifecycle_record().map(|mut record| {
            record.stage = SshKeyLifecycleStage::PolicyCommitted;
            record
        })
    }

    pub(crate) fn operation(&self) -> Option<SshKeyLifecycleOperation> {
        match self {
            Self::Create(_) => Some(SshKeyLifecycleOperation::Create),
            Self::Rotate { .. } => Some(SshKeyLifecycleOperation::Rotate),
            Self::Delete { .. } => Some(SshKeyLifecycleOperation::Delete),
            Self::Revoke(_) => None,
        }
    }
}

#[cfg(target_os = "macos")]
fn delete_locator(locator: &KeychainAccountLocator) -> Result<(), KeyManagerError> {
    match macos_keychain::delete_secret(&locator.account) {
        // A crash may occur after journaling but before the staged Keychain
        // insert; absence is therefore already the desired cleanup outcome.
        Err(KeyManagerError::CredentialUnavailableRequiresRelogin) => Ok(()),
        result => result,
    }
}

#[cfg(not(target_os = "macos"))]
fn delete_locator(locator: &KeychainAccountLocator) -> Result<(), KeyManagerError> {
    native_vault::delete_secret(&locator.account)
}

/// Completes only cleanup that follows a durable policy commit. The Keychain
/// operation is idempotent: a missing item is already the desired result.
pub(crate) fn finalize_lifecycle(record: &SshKeyLifecycleRecord) -> Result<(), KeyManagerError> {
    if record.stage != SshKeyLifecycleStage::PolicyCommitted {
        return Err(KeyManagerError::Policy(
            "lifecycle policy commit is missing".into(),
        ));
    }
    match record.operation {
        SshKeyLifecycleOperation::Create => Ok(()),
        SshKeyLifecycleOperation::Rotate | SshKeyLifecycleOperation::Delete => delete_locator(
            &record
                .old_key
                .as_ref()
                .ok_or_else(|| KeyManagerError::Policy("cleanup source is missing".into()))?
                .keychain_account,
        ),
    }
}

/// Discards a staged Keychain account when durable policy did not commit. This
/// never removes the previous locator, so a failed rotation/delete stays usable.
pub(crate) fn discard_uncommitted_lifecycle(
    record: &SshKeyLifecycleRecord,
) -> Result<(), KeyManagerError> {
    match record.operation {
        SshKeyLifecycleOperation::Create | SshKeyLifecycleOperation::Rotate => delete_locator(
            record
                .staged_account
                .as_ref()
                .ok_or_else(|| KeyManagerError::Policy("staged account is missing".into()))?,
        ),
        SshKeyLifecycleOperation::Delete => Ok(()),
    }
}

pub(crate) fn create_lifecycle_preflight(
    control: &LocalControlPlane,
    request: &CreateKeyRequest,
) -> Result<SshKeyLifecycleRecord, KeyManagerError> {
    if !request.locally_confirmed {
        return Err(KeyManagerError::ApprovalRequired);
    }
    validate_request(request)?;
    if control.ssh_key(&request.key_id).is_some() {
        return Err(KeyManagerError::InvalidMetadata);
    }
    let locator = KeychainAccountLocator::current(&request.key_id);
    Ok(SshKeyLifecycleRecord {
        operation: SshKeyLifecycleOperation::Create,
        stage: SshKeyLifecycleStage::Prepared,
        old_key: None,
        new_key: None,
        staged_account: Some(locator),
    })
}

pub(crate) fn rotate_lifecycle_preflight(
    control: &LocalControlPlane,
    request: &KeyActionRequest,
) -> Result<SshKeyLifecycleRecord, KeyManagerError> {
    if !request.locally_confirmed {
        return Err(KeyManagerError::ApprovalRequired);
    }
    if !valid_token(&request.key_id, 1, 80) {
        return Err(KeyManagerError::InvalidMetadata);
    }
    let old_key = control
        .ssh_key(&request.key_id)
        .ok_or(KeyManagerError::NotFound)?;
    let locator = KeychainAccountLocator::rotated(&old_key.id);
    Ok(SshKeyLifecycleRecord {
        operation: SshKeyLifecycleOperation::Rotate,
        stage: SshKeyLifecycleStage::Prepared,
        old_key: Some(old_key),
        new_key: None,
        staged_account: Some(locator),
    })
}

pub(crate) fn delete_lifecycle_preflight(
    control: &LocalControlPlane,
    request: &KeyActionRequest,
) -> Result<SshKeyLifecycleRecord, KeyManagerError> {
    if !request.locally_confirmed {
        return Err(KeyManagerError::ApprovalRequired);
    }
    if !valid_token(&request.key_id, 1, 80) {
        return Err(KeyManagerError::InvalidMetadata);
    }
    Ok(SshKeyLifecycleRecord {
        operation: SshKeyLifecycleOperation::Delete,
        stage: SshKeyLifecycleStage::Prepared,
        old_key: Some(
            control
                .ssh_key(&request.key_id)
                .ok_or(KeyManagerError::NotFound)?,
        ),
        new_key: None,
        staged_account: None,
    })
}

pub(crate) fn create_pending(
    control: &mut LocalControlPlane,
    request: CreateKeyRequest,
) -> Result<KeyMutation, KeyManagerError> {
    if !request.locally_confirmed {
        return Err(KeyManagerError::ApprovalRequired);
    }
    validate_request(&request)?;
    if control.ssh_key(&request.key_id).is_some() {
        return Err(KeyManagerError::InvalidMetadata);
    }
    let locator = KeychainAccountLocator::current(&request.key_id);
    create_staged(control, request, locator)
}

pub(crate) fn create_staged(
    control: &mut LocalControlPlane,
    request: CreateKeyRequest,
    locator: KeychainAccountLocator,
) -> Result<KeyMutation, KeyManagerError> {
    #[cfg(not(target_os = "macos"))]
    {
        let public_key = native_vault::generate(&locator.account, &request.label)?;
        let key_fingerprint = fingerprint(&public_key)?;
        let key = SshKeyMetadata {
            id: request.key_id,
            label: request.label,
            keychain_account: locator,
            fingerprint: key_fingerprint,
            public_key,
            scope: request.scope,
            created_at: Utc::now(),
            expires_at: request.expires_at,
            rotated_at: None,
            revoked_at: None,
        };
        if let Err(error) = control.insert_ssh_key(key.clone()) {
            let _ = delete_locator(&key.keychain_account);
            return Err(KeyManagerError::Policy(error.to_string()));
        }
        Ok(KeyMutation::Create(key))
    }
    #[cfg(target_os = "macos")]
    {
        let public_key = macos_keychain::generate(&locator.account, &request.label)?;
        let key_fingerprint = match fingerprint(&public_key) {
            Ok(value) => value,
            Err(error) => {
                let _ = delete_locator(&locator);
                return Err(error);
            }
        };
        let key = SshKeyMetadata {
            id: request.key_id,
            label: request.label,
            keychain_account: locator,
            fingerprint: key_fingerprint,
            public_key,
            scope: request.scope,
            created_at: Utc::now(),
            expires_at: request.expires_at,
            rotated_at: None,
            revoked_at: None,
        };
        if let Err(error) = control.insert_ssh_key(key.clone()) {
            // Do not leave an unreferenced credential when local policy rejects
            // the metadata (for example, a concurrent duplicate request).
            let _ = delete_locator(&key.keychain_account);
            return Err(KeyManagerError::Policy(error.to_string()));
        }
        Ok(KeyMutation::Create(key))
    }
}

pub(crate) fn revoke_pending(
    control: &mut LocalControlPlane,
    request: KeyActionRequest,
) -> Result<KeyMutation, KeyManagerError> {
    if !request.locally_confirmed {
        return Err(KeyManagerError::ApprovalRequired);
    }
    let mut key = control
        .ssh_key(&request.key_id)
        .ok_or(KeyManagerError::NotFound)?;
    if key.revoked_at.is_none() {
        key.revoked_at = Some(Utc::now());
        control
            .replace_ssh_key(key.clone(), "SSH key revoked")
            .map_err(|e| KeyManagerError::Policy(e.to_string()))?;
    }
    Ok(KeyMutation::Revoke(key))
}

/// Stages a replacement under a new versioned Keychain account. The prior
/// account remains untouched until durable policy commit and is never copied,
/// serialized, or returned to the caller.
pub(crate) fn rotate_pending(
    control: &mut LocalControlPlane,
    request: KeyActionRequest,
) -> Result<KeyMutation, KeyManagerError> {
    if !request.locally_confirmed {
        return Err(KeyManagerError::ApprovalRequired);
    }
    if !valid_token(&request.key_id, 1, 80) {
        return Err(KeyManagerError::InvalidMetadata);
    }
    let old = control
        .ssh_key(&request.key_id)
        .ok_or(KeyManagerError::NotFound)?;
    let locator = KeychainAccountLocator::rotated(&old.id);
    rotate_staged(control, request, locator)
}

pub(crate) fn rotate_staged(
    control: &mut LocalControlPlane,
    request: KeyActionRequest,
    locator: KeychainAccountLocator,
) -> Result<KeyMutation, KeyManagerError> {
    #[cfg(not(target_os = "macos"))]
    {
        let old = control
            .ssh_key(&request.key_id)
            .ok_or(KeyManagerError::NotFound)?;
        let public_key = native_vault::generate(&locator.account, &old.label)?;
        let replacement = SshKeyMetadata {
            id: old.id.clone(),
            label: old.label.clone(),
            keychain_account: locator,
            fingerprint: fingerprint(&public_key)?,
            public_key,
            scope: old.scope.clone(),
            created_at: old.created_at,
            expires_at: old.expires_at,
            rotated_at: Some(Utc::now()),
            revoked_at: None,
        };
        if let Err(error) = control.replace_ssh_key(replacement.clone(), "SSH key rotated") {
            let _ = delete_locator(&replacement.keychain_account);
            return Err(KeyManagerError::Policy(error.to_string()));
        }
        Ok(KeyMutation::Rotate {
            key: replacement,
            old_key: old,
        })
    }
    #[cfg(target_os = "macos")]
    {
        let old = control
            .ssh_key(&request.key_id)
            .ok_or(KeyManagerError::NotFound)?;
        let public_key = macos_keychain::generate(&locator.account, &old.label)?;
        let replacement_fingerprint = match fingerprint(&public_key) {
            Ok(value) => value,
            Err(error) => {
                let _ = delete_locator(&locator);
                return Err(error);
            }
        };
        let replacement = SshKeyMetadata {
            id: old.id.clone(),
            label: old.label.clone(),
            keychain_account: locator,
            fingerprint: replacement_fingerprint,
            public_key,
            scope: old.scope.clone(),
            created_at: old.created_at,
            expires_at: old.expires_at,
            rotated_at: Some(Utc::now()),
            revoked_at: None,
        };
        if let Err(error) = control.replace_ssh_key(replacement.clone(), "SSH key rotated") {
            let _ = delete_locator(&replacement.keychain_account);
            return Err(KeyManagerError::Policy(error.to_string()));
        }
        Ok(KeyMutation::Rotate {
            key: replacement,
            old_key: old,
        })
    }
}

/// Removes metadata first; Keychain cleanup happens only after the policy
/// commit is durably recorded in the lifecycle journal.
pub(crate) fn delete_pending(
    control: &mut LocalControlPlane,
    request: KeyActionRequest,
) -> Result<KeyMutation, KeyManagerError> {
    if !request.locally_confirmed {
        return Err(KeyManagerError::ApprovalRequired);
    }
    if !valid_token(&request.key_id, 1, 80) {
        return Err(KeyManagerError::InvalidMetadata);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let key = control
            .ssh_key(&request.key_id)
            .ok_or(KeyManagerError::NotFound)?;
        control
            .remove_ssh_key(&request.key_id)
            .map_err(|error| KeyManagerError::Policy(error.to_string()))?;
        Ok(KeyMutation::Delete { key })
    }
    #[cfg(target_os = "macos")]
    {
        let key = control
            .ssh_key(&request.key_id)
            .ok_or(KeyManagerError::NotFound)?;
        control
            .remove_ssh_key(&request.key_id)
            .map_err(|error| KeyManagerError::Policy(error.to_string()))?;
        Ok(KeyMutation::Delete { key })
    }
}

#[cfg(test)]
pub fn create(
    control: &mut LocalControlPlane,
    request: CreateKeyRequest,
) -> Result<SshKeyMetadata, KeyManagerError> {
    let mutation = create_pending(control, request)?;
    let key = mutation
        .metadata()
        .expect("create mutations always include SSH key metadata");
    Ok(key)
}

#[cfg(test)]
pub fn rotate(
    control: &mut LocalControlPlane,
    request: KeyActionRequest,
) -> Result<SshKeyMetadata, KeyManagerError> {
    let mutation = rotate_pending(control, request)?;
    let key = mutation
        .metadata()
        .expect("rotate mutations always include SSH key metadata");
    Ok(key)
}

#[cfg(test)]
pub fn delete(
    control: &mut LocalControlPlane,
    request: KeyActionRequest,
) -> Result<(), KeyManagerError> {
    let _ = delete_pending(control, request)?;
    Ok(())
}

pub fn preview_authorized_key(
    control: &LocalControlPlane,
    request: KeyActionRequest,
) -> Result<AuthorizedKeysPreview, KeyManagerError> {
    if !request.locally_confirmed {
        return Err(KeyManagerError::ApprovalRequired);
    }
    let key = control
        .ssh_key(&request.key_id)
        .ok_or(KeyManagerError::NotFound)?;
    if key.revoked_at.is_some() || key.expires_at.is_some_and(|time| time <= Utc::now()) {
        return Err(KeyManagerError::Inactive);
    }
    // `restrict` turns off forwarding, PTY, agent and X11 by default. The
    // extension is intentionally only a preview; remote deployment is a
    // separately consented operation and never happens in this module.
    Ok(AuthorizedKeysPreview {
        key_id: key.id.clone(),
        fingerprint: key.fingerprint.clone(),
        entry: format!("restrict {}", key.public_key),
        remote_write_performed: false,
    })
}

pub fn fingerprint(public_key: &str) -> Result<String, KeyManagerError> {
    let data = public_key
        .split_whitespace()
        .nth(1)
        .ok_or(KeyManagerError::InvalidMetadata)?;
    let bytes = decode_base64(data).ok_or(KeyManagerError::InvalidMetadata)?;
    Ok(format!("SHA256:{:x}", Sha256::digest(bytes)))
}
fn decode_base64(value: &str) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0;
    for byte in value.bytes() {
        let v = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(v);
        bits += 6;
        while bits >= 8 {
            bits -= 8;
            output.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Role;

    #[cfg(target_os = "macos")]
    struct KeychainCleanup(Vec<String>);

    #[cfg(target_os = "macos")]
    impl Drop for KeychainCleanup {
        fn drop(&mut self) {
            for account in &self.0 {
                let _ = macos_keychain::delete_secret(account);
            }
        }
    }

    #[test]
    fn keychain_preflight_uses_distinct_current_and_legacy_services() {
        assert_eq!(
            keychain_service(),
            format!("{}.ssh.ed25519", crate::build_identity::IDENTIFIER)
        );
        assert_eq!(LEGACY_KEYCHAIN_SERVICE, "com.aixlink.ssh.ed25519");
        assert_ne!(keychain_service(), LEGACY_KEYCHAIN_SERVICE);
        assert_eq!(
            may_read_legacy_keychain(),
            crate::build_identity::is_production()
        );
    }
    #[test]
    fn public_key_fingerprint_is_stable() {
        assert_eq!(
            fingerprint("ssh-ed25519 YWJj comment").unwrap(),
            "SHA256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
    #[test]
    fn key_creation_stores_only_public_metadata_in_policy() {
        let mut control = LocalControlPlane::new("device", "proof");
        let request = CreateKeyRequest {
            key_id: "test-create-lifecycle".into(),
            label: "Primary".into(),
            scope: vec![Capability::SshTerminal],
            expires_at: None,
            locally_confirmed: true,
        };
        #[cfg(not(target_os = "macos"))]
        assert_eq!(
            create(&mut control, request),
            Err(KeyManagerError::Unsupported)
        );
        #[cfg(target_os = "macos")]
        {
            let current_account = KeychainAccountLocator::current(&request.key_id);
            let _cleanup = KeychainCleanup(vec![current_account.account.clone()]);
            let _ = macos_keychain::delete_secret(&current_account.account);
            let key = create(&mut control, request).unwrap();
            assert!(key.public_key.starts_with("ssh-ed25519 "));
            assert!(matches!(
                preflight_keychain_credential(&key.id),
                Ok(KeychainCredentialPreflight::CurrentCredentialAvailable)
            ));
            let durable = serde_json::to_string(&control.persistent_snapshot()).unwrap();
            assert!(!durable.contains("PRIVATE KEY"));
            delete(
                &mut control,
                KeyActionRequest {
                    key_id: key.id,
                    locally_confirmed: true,
                },
            )
            .unwrap();
        }
    }

    #[test]
    fn key_rotation_replaces_public_metadata_without_exporting_private_material() {
        let mut control = LocalControlPlane::new("device", "proof");
        #[cfg(not(target_os = "macos"))]
        assert_eq!(
            rotate(
                &mut control,
                KeyActionRequest {
                    key_id: "key.1".into(),
                    locally_confirmed: true,
                },
            ),
            Err(KeyManagerError::Unsupported)
        );
        #[cfg(target_os = "macos")]
        {
            let current_account = KeychainAccountLocator::current("test-rotate-lifecycle");
            let mut cleanup = KeychainCleanup(vec![current_account.account.clone()]);
            let _ = macos_keychain::delete_secret(&current_account.account);
            let original = create(
                &mut control,
                CreateKeyRequest {
                    key_id: "test-rotate-lifecycle".into(),
                    label: "Primary".into(),
                    scope: vec![Capability::SshTerminal],
                    expires_at: None,
                    locally_confirmed: true,
                },
            )
            .unwrap();
            let replacement = rotate(
                &mut control,
                KeyActionRequest {
                    key_id: original.id.clone(),
                    locally_confirmed: true,
                },
            )
            .unwrap();
            cleanup.0.push(replacement.keychain_account.account.clone());
            assert_ne!(replacement.public_key, original.public_key);
            assert!(replacement.rotated_at.is_some());
            assert!(control.ssh_key(&original.id).unwrap().rotated_at.is_some());
            delete(
                &mut control,
                KeyActionRequest {
                    key_id: original.id,
                    locally_confirmed: true,
                },
            )
            .unwrap();
        }
    }

    #[test]
    fn preview_needs_approval_and_never_writes_remote() {
        let mut control = LocalControlPlane::new("device", "proof");
        let owner = control.create_account("owner", Role::Member);
        control.claim_device(&owner.id, true, None).unwrap();
        let key = SshKeyMetadata {
            id: "key.1".into(),
            label: "Primary".into(),
            keychain_account: KeychainAccountLocator::legacy("key.1"),
            public_key: "ssh-ed25519 YWJj aixnn:key.1".into(),
            fingerprint: fingerprint("ssh-ed25519 YWJj aixnn:key.1").unwrap(),
            scope: vec![Capability::SftpRead],
            created_at: Utc::now(),
            expires_at: None,
            rotated_at: None,
            revoked_at: None,
        };
        control.insert_ssh_key(key).unwrap();
        assert_eq!(
            preview_authorized_key(
                &control,
                KeyActionRequest {
                    key_id: "key.1".into(),
                    locally_confirmed: false
                }
            )
            .unwrap_err(),
            KeyManagerError::ApprovalRequired
        );
        let preview = preview_authorized_key(
            &control,
            KeyActionRequest {
                key_id: "key.1".into(),
                locally_confirmed: true,
            },
        )
        .unwrap();
        assert!(preview.entry.starts_with("restrict ssh-ed25519"));
        assert!(!preview.remote_write_performed);
        let durable = serde_json::to_string(&control.persistent_snapshot()).unwrap();
        assert!(durable.contains("ssh-ed25519 YWJj"));
        assert!(!durable.contains("PRIVATE KEY"));
    }
}
