//! Durable, non-secret local policy metadata.
//!
//! This is intentionally a small file store rather than a general preference
//! cache. It persists only the domain's public metadata and tamper-evident
//! audit chain. Installation proofs, passwords, bearer/session tokens and
//! private keys are deliberately absent from the schema.
// Reserved legacy identity/migration APIs remain dormant until an independent
// installation attestation provider is available. Do not invoke them at startup.
#[allow(dead_code)]
mod brand;
#[allow(dead_code)]
mod migration;

use crate::{
    domain::{LocalControlPlane, PersistentControlPlane, PersistentStateError},
    ssh_key_manager,
};
use brand::BrandIdentity;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const SCHEMA_VERSION: u32 = 3;
const FILE_NAME: &str = "local-policy-state.json";
const LOCK_FILE_NAME: &str = "local-policy-state.lock";
const SSH_KEY_LIFECYCLE_FILE_NAME: &str = "ssh-key-lifecycle.json";
const SSH_KEY_LIFECYCLE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub(crate) enum LocalStateError {
    #[error("local state directory cannot be created")]
    Directory,
    #[error("local state is not owner-private")]
    InsecurePermissions,
    #[error("local state is corrupt or has been modified")]
    Corrupt,
    #[error("local state schema version is unsupported")]
    UnsupportedSchema,
    #[error("local state cannot be read or written")]
    Io,
    #[error("local policy state has not been initialized")]
    NotInitialized,
    #[error("local state may be committed but directory durability is uncertain")]
    CommitUncertain,
    #[error("local state changed since this process loaded it")]
    VersionConflict,
    #[error("the known legacy local-state location is unavailable")]
    // Retained for the dormant, fail-closed legacy migration interface.
    #[allow(dead_code)]
    LegacyLocationUnavailable,
    #[error("a verified installation identity is unavailable; re-login is required")]
    // Retained for the dormant, fail-closed legacy migration interface.
    #[allow(dead_code)]
    IdentityUnavailable,
    #[error("legacy state integrity cannot be independently verified; re-login is required")]
    // Retained for the dormant, fail-closed legacy migration interface.
    #[allow(dead_code)]
    IntegrityUnverifiable,
    #[error("legacy local state failed migration validation")]
    // Retained for the dormant, fail-closed legacy migration interface.
    #[allow(dead_code)]
    LegacyStateRejected,
    #[error("a current aixnn state already exists; migration will not merge it")]
    // Retained for the dormant, fail-closed legacy migration interface.
    #[allow(dead_code)]
    MigrationConflict,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    schema_version: u32,
    #[serde(default)]
    revision: u64,
    payload: PersistentControlPlane,
    checksum: String,
}

#[derive(Serialize, Deserialize)]
struct SshKeyLifecycleEnvelope {
    schema_version: u32,
    payload: ssh_key_manager::SshKeyLifecycleRecord,
    checksum: String,
}

/// Schema 0 was the initial unreleased envelope. It deliberately accepts only
/// the same non-secret payload and is immediately rewritten as the current schema.
#[derive(Deserialize)]
struct LegacyEnvelope {
    schema_version: u32,
    state: PersistentControlPlane,
}

pub(crate) struct LocalStateStore {
    path: PathBuf,
    lock_path: PathBuf,
    ssh_key_lifecycle_path: PathBuf,
}

impl LocalStateStore {
    pub(crate) fn at_app_data_dir(app_data_dir: PathBuf) -> Result<Self, LocalStateError> {
        fs::create_dir_all(&app_data_dir).map_err(|_| LocalStateError::Directory)?;
        set_directory_private(&app_data_dir)?;
        Ok(Self {
            path: app_data_dir.join(FILE_NAME),
            lock_path: app_data_dir.join(LOCK_FILE_NAME),
            ssh_key_lifecycle_path: app_data_dir.join(SSH_KEY_LIFECYCLE_FILE_NAME),
        })
    }

    pub(crate) fn load_or_initialize(
        &self,
        device_id: impl Into<String>,
        install_proof: impl Into<String>,
    ) -> Result<LocalControlPlane, LocalStateError> {
        let device_id = device_id.into();
        let install_proof = install_proof.into();
        self.with_exclusive_policy_lock(|| {
            self.load_or_initialize_locked(&device_id, &install_proof)
        })
    }

    pub(crate) fn existing_device_id(&self) -> Result<String, LocalStateError> {
        self.with_exclusive_policy_lock(|| self.persisted_device_id_locked())
    }

    /// Migrates a legacy 6-11 digit numeric device ID to its 12-digit zero-padded
    /// equivalent under the exclusive policy lock while keeping the existing owner,
    /// access grants, settings, and audit chain intact.
    pub(crate) fn migrate_numeric_device_id(
        &self,
        old_device_id: &str,
        new_device_id: &str,
        install_proof: &str,
    ) -> Result<LocalControlPlane, LocalStateError> {
        self.with_exclusive_policy_lock(|| {
            if self.persisted_device_id_locked()? != old_device_id {
                return Err(LocalStateError::VersionConflict);
            }
            let mut control = self.load_or_initialize_locked(old_device_id, install_proof)?;
            control.rename_device_id(old_device_id, new_device_id);
            self.save_locked(&control)?;
            Ok(control)
        })
    }

    /// A missing vault proof cannot authorize the old device. Keep its entire
    /// policy and pending SSH-key journal privately for manual recovery, then
    /// replace the active policy with an unclaimed identity under one lock.
    pub(crate) fn archive_and_reenroll(
        &self,
        old_device_id: &str,
        new_device_id: &str,
        new_proof: &str,
    ) -> Result<LocalControlPlane, LocalStateError> {
        self.with_exclusive_policy_lock(|| {
            if self.persisted_device_id_locked()? != old_device_id {
                return Err(LocalStateError::VersionConflict);
            }
            ensure_private_file(&self.path)?;
            let parent = self.path.parent().ok_or(LocalStateError::Directory)?;
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| LocalStateError::Io)?
                .as_nanos();
            let archive = parent.join(format!(
                "re-enrollment-backup-{stamp}-{}",
                std::process::id()
            ));
            fs::create_dir(&archive).map_err(|_| LocalStateError::Io)?;
            set_directory_private(&archive)?;
            let archived_policy = archive.join(FILE_NAME);
            copy_private_file(&self.path, &archived_policy)?;
            // The proof is gone, so this old envelope is untrusted. Its
            // checksum, audit chain, schema and authorization fields cannot
            // be used to construct the replacement identity.
            let archived_lifecycle = archive.join(SSH_KEY_LIFECYCLE_FILE_NAME);
            let has_lifecycle = match self.ssh_key_lifecycle_path.symlink_metadata() {
                Ok(_) => true,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                Err(_) => return Err(LocalStateError::Io),
            };
            if has_lifecycle {
                // Preserve opaque bytes; a corrupt old journal also must not
                // be interpreted against the new policy or block recovery.
                copy_private_file(&self.ssh_key_lifecycle_path, &archived_lifecycle)?;
                sync_directory(&archive)?;
                fs::remove_file(&self.ssh_key_lifecycle_path).map_err(|_| LocalStateError::Io)?;
            }
            sync_directory(&archive)?;
            sync_directory(parent)?;
            let fresh = LocalControlPlane::new(new_device_id, new_proof);
            let revision = 1;
            let payload = fresh.persistent_snapshot();
            let envelope = Envelope {
                schema_version: SCHEMA_VERSION,
                revision,
                checksum: state_checksum(revision, &payload)?,
                payload,
            };
            let encoded =
                serde_json::to_vec_pretty(&envelope).map_err(|_| LocalStateError::Corrupt)?;
            if let Err(error) = atomic_private_write(&self.path, &encoded) {
                // If the old policy is still active, restore its pending journal.
                // If the new policy was committed but sync was uncertain, leave
                // the old journal in the archive so it cannot affect new keys.
                if has_lifecycle
                    && self.persisted_device_id_locked().ok().as_deref() == Some(old_device_id)
                {
                    let _ = copy_private_file(&archived_lifecycle, &self.ssh_key_lifecycle_path);
                }
                return Err(error);
            }
            fresh.set_durable_revision(revision);
            Ok(fresh)
        })
    }

    /// Loads, validates, and keeps the current durable policy exclusively
    /// locked while `operation` runs. This is used by long-lived local servers
    /// so revocation and a tool execution have one clear ordering.
    // Compatibility API for proof-authenticated policy consumers; the current
    // MCP launcher uses the existing-policy transaction methods instead.
    #[allow(dead_code)]
    pub(crate) fn with_current_policy<T>(
        &self,
        device_id: &str,
        install_proof: &str,
        operation: impl FnOnce(&mut LocalControlPlane) -> T,
    ) -> Result<T, LocalStateError> {
        self.with_exclusive_policy_lock(|| {
            let mut control = self.load_or_initialize_locked(device_id, install_proof)?;
            let result = operation(&mut control);
            self.save_locked(&control)?;
            Ok(result)
        })
    }

    /// Reads and validates a durable policy while keeping revocation writes out
    /// until the supplied policy decision is complete.
    // Compatibility API for proof-authenticated policy consumers; the current
    // MCP launcher uses the existing-policy transaction methods instead.
    #[allow(dead_code)]
    pub(crate) fn with_current_policy_read<T>(
        &self,
        device_id: &str,
        install_proof: &str,
        operation: impl FnOnce(&LocalControlPlane) -> T,
    ) -> Result<T, LocalStateError> {
        self.with_exclusive_policy_lock(|| {
            let control = self.load_or_initialize_locked(device_id, install_proof)?;
            Ok(operation(&control))
        })
    }

    /// Loads the already-initialized local policy without requiring the
    /// installation proof. This is used by local processes such as the MCP
    /// launcher: the proof is intentionally never persisted, so a process
    /// must authenticate through the private state file and revalidate the
    /// durable policy rather than inventing an identity or a proof.
    pub(crate) fn with_existing_policy<T>(
        &self,
        operation: impl FnOnce(&mut LocalControlPlane) -> T,
    ) -> Result<T, LocalStateError> {
        self.with_exclusive_policy_lock(|| {
            let device_id = self.persisted_device_id_locked()?;
            let mut control = self.load_or_initialize_locked(&device_id, "")?;
            let result = operation(&mut control);
            self.save_locked(&control)?;
            Ok(result)
        })
    }

    pub(crate) fn with_existing_policy_read<T>(
        &self,
        operation: impl FnOnce(&LocalControlPlane) -> T,
    ) -> Result<T, LocalStateError> {
        self.with_exclusive_policy_lock(|| {
            let device_id = self.persisted_device_id_locked()?;
            let control = self.load_or_initialize_locked(&device_id, "")?;
            Ok(operation(&control))
        })
    }

    fn persisted_device_id_locked(&self) -> Result<String, LocalStateError> {
        if !self.path.exists() {
            return Err(LocalStateError::NotInitialized);
        }
        ensure_private_file(&self.path)?;
        let bytes = fs::read(&self.path).map_err(|_| LocalStateError::Io)?;
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| LocalStateError::Corrupt)?;
        let schema = value
            .get("schema_version")
            .and_then(serde_json::Value::as_u64)
            .ok_or(LocalStateError::Corrupt)?;
        let payload = if schema == 0 {
            value.get("state")
        } else {
            value.get("payload")
        }
        .ok_or(LocalStateError::Corrupt)?;
        payload
            .get("device")
            .and_then(|device| device.get("id"))
            .and_then(serde_json::Value::as_str)
            .filter(|id| !id.is_empty())
            .map(ToOwned::to_owned)
            .ok_or(LocalStateError::Corrupt)
    }

    fn load_or_initialize_locked(
        &self,
        device_id: &str,
        install_proof: &str,
    ) -> Result<LocalControlPlane, LocalStateError> {
        if !self.path.exists() {
            return Ok(LocalControlPlane::new(device_id, install_proof));
        }
        ensure_private_file(&self.path)?;
        let bytes = fs::read(&self.path).map_err(|_| LocalStateError::Io)?;
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| LocalStateError::Corrupt)?;
        let schema = value
            .get("schema_version")
            .and_then(serde_json::Value::as_u64)
            .ok_or(LocalStateError::Corrupt)?;
        let (control, revision) = match schema {
            3 => {
                let envelope: Envelope =
                    serde_json::from_value(value).map_err(|_| LocalStateError::Corrupt)?;
                if envelope.checksum != state_checksum(envelope.revision, &envelope.payload)? {
                    return Err(LocalStateError::Corrupt);
                }
                (
                    LocalControlPlane::from_persistent(envelope.payload, install_proof),
                    envelope.revision,
                )
            }
            1 | 2 => {
                let envelope: Envelope =
                    serde_json::from_value(value).map_err(|_| LocalStateError::Corrupt)?;
                if envelope.checksum != checksum(&envelope.payload)? {
                    return Err(LocalStateError::Corrupt);
                }
                (
                    LocalControlPlane::from_persistent(envelope.payload, install_proof),
                    0,
                )
            }
            0 => {
                let legacy: LegacyEnvelope =
                    serde_json::from_value(value).map_err(|_| LocalStateError::Corrupt)?;
                if legacy.schema_version != 0 {
                    return Err(LocalStateError::Corrupt);
                }
                (
                    LocalControlPlane::from_persistent(legacy.state, install_proof),
                    0,
                )
            }
            _ => return Err(LocalStateError::UnsupportedSchema),
        };
        let control = control.map_err(map_domain_error)?;
        if control.device.id.0 != device_id {
            // The application identity is fixed at installation. Do not load a
            // policy file copied from another endpoint into this process.
            return Err(LocalStateError::Corrupt);
        }
        control.set_durable_revision(revision);
        if schema < SCHEMA_VERSION as u64 {
            self.save_locked(&control)?;
        }
        Ok(control)
    }

    /// Validates a legacy state only after an installation identity provider has
    /// established the local endpoint identity. This method never initializes a
    /// device, grant, key, or target state.
    // No production attestation provider is installed; preserve this guarded
    // compatibility entry point without silently attempting migration.
    #[allow(dead_code)]
    pub(crate) fn migrate_discovered_aixlink_state(
        &self,
        identity_provider: &impl migration::InstallationIdentityProvider,
    ) -> Result<migration::MigrationOutcome, LocalStateError> {
        migration::migrate_discovered(self, identity_provider)
    }

    pub(crate) fn save(&self, control: &LocalControlPlane) -> Result<(), LocalStateError> {
        self.with_exclusive_policy_lock(|| self.save_locked(control))
    }

    fn save_locked(&self, control: &LocalControlPlane) -> Result<(), LocalStateError> {
        let current_revision = self.current_revision_locked()?;
        if current_revision != control.durable_revision() {
            return Err(LocalStateError::VersionConflict);
        }
        let revision = current_revision
            .checked_add(1)
            .ok_or(LocalStateError::VersionConflict)?;
        let payload = control.persistent_snapshot();
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            revision,
            checksum: state_checksum(revision, &payload)?,
            payload,
        };
        let encoded = serde_json::to_vec_pretty(&envelope).map_err(|_| LocalStateError::Corrupt)?;
        atomic_private_write(&self.path, &encoded)?;
        control.set_durable_revision(revision);
        Ok(())
    }

    fn current_revision_locked(&self) -> Result<u64, LocalStateError> {
        if !self.path.exists() {
            return Ok(0);
        }
        ensure_private_file(&self.path)?;
        let bytes = fs::read(&self.path).map_err(|_| LocalStateError::Io)?;
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| LocalStateError::Corrupt)?;
        let schema = value
            .get("schema_version")
            .and_then(serde_json::Value::as_u64)
            .ok_or(LocalStateError::Corrupt)?;
        match schema {
            3 => {
                let envelope: Envelope =
                    serde_json::from_value(value).map_err(|_| LocalStateError::Corrupt)?;
                if envelope.checksum != state_checksum(envelope.revision, &envelope.payload)? {
                    return Err(LocalStateError::Corrupt);
                }
                Ok(envelope.revision)
            }
            1 | 2 => {
                let envelope: Envelope =
                    serde_json::from_value(value).map_err(|_| LocalStateError::Corrupt)?;
                if envelope.checksum != checksum(&envelope.payload)? {
                    return Err(LocalStateError::Corrupt);
                }
                Ok(0)
            }
            0 => {
                let legacy: LegacyEnvelope =
                    serde_json::from_value(value).map_err(|_| LocalStateError::Corrupt)?;
                (legacy.schema_version == 0)
                    .then_some(0)
                    .ok_or(LocalStateError::Corrupt)
            }
            _ => Err(LocalStateError::UnsupportedSchema),
        }
    }

    fn with_exclusive_policy_lock<T>(
        &self,
        operation: impl FnOnce() -> Result<T, LocalStateError>,
    ) -> Result<T, LocalStateError> {
        let lock = self.open_policy_lock_file()?;
        lock.lock_exclusive().map_err(|_| LocalStateError::Io)?;
        operation()
    }

    fn open_policy_lock_file(&self) -> Result<File, LocalStateError> {
        let existed = self.lock_path.exists();
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options
            .open(&self.lock_path)
            .map_err(|_| LocalStateError::Io)?;
        if !existed {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&self.lock_path, fs::Permissions::from_mode(0o600))
                    .map_err(|_| LocalStateError::Io)?;
            }
        }
        ensure_private_file(&self.lock_path)?;
        Ok(lock)
    }

    pub(crate) fn prepare_ssh_key_lifecycle(
        &self,
        record: &ssh_key_manager::SshKeyLifecycleRecord,
    ) -> Result<(), LocalStateError> {
        self.write_ssh_key_lifecycle(record)
    }

    pub(crate) fn load_ssh_key_lifecycle(
        &self,
    ) -> Result<Option<ssh_key_manager::SshKeyLifecycleRecord>, LocalStateError> {
        if !self.ssh_key_lifecycle_path.exists() {
            return Ok(None);
        }
        ensure_private_file(&self.ssh_key_lifecycle_path)?;
        let encoded = fs::read(&self.ssh_key_lifecycle_path).map_err(|_| LocalStateError::Io)?;
        let envelope: SshKeyLifecycleEnvelope =
            serde_json::from_slice(&encoded).map_err(|_| LocalStateError::Corrupt)?;
        if envelope.schema_version != SSH_KEY_LIFECYCLE_SCHEMA_VERSION
            || envelope.checksum != checksum(&envelope.payload)?
        {
            return Err(LocalStateError::Corrupt);
        }
        Ok(Some(envelope.payload))
    }

    pub(crate) fn mark_ssh_key_policy_committed(
        &self,
        record: &ssh_key_manager::SshKeyLifecycleRecord,
    ) -> Result<(), LocalStateError> {
        self.write_ssh_key_lifecycle(record)
    }

    pub(crate) fn clear_ssh_key_lifecycle(&self) -> Result<(), LocalStateError> {
        if !self.ssh_key_lifecycle_path.exists() {
            return Ok(());
        }
        ensure_private_file(&self.ssh_key_lifecycle_path)?;
        fs::remove_file(&self.ssh_key_lifecycle_path).map_err(|_| LocalStateError::Io)?;
        sync_directory(
            self.ssh_key_lifecycle_path
                .parent()
                .ok_or(LocalStateError::Directory)?,
        )
    }

    /// Reconciles the journal against the already-verified durable policy.
    /// This resolves a post-rename directory-sync uncertainty without guessing:
    /// cleanup occurs only if the state file contains the intended metadata.
    pub(crate) fn reconcile_ssh_key_lifecycle(
        &self,
        control: &LocalControlPlane,
    ) -> Result<(), LocalStateError> {
        let Some(record) = self.load_ssh_key_lifecycle()? else {
            return Ok(());
        };
        if lifecycle_policy_is_committed(&record, control) {
            let committed = ssh_key_manager::SshKeyLifecycleRecord {
                stage: ssh_key_manager::SshKeyLifecycleStage::PolicyCommitted,
                ..record
            };
            ssh_key_manager::finalize_lifecycle(&committed).map_err(|_| LocalStateError::Io)?;
        } else {
            ssh_key_manager::discard_uncommitted_lifecycle(&record)
                .map_err(|_| LocalStateError::Io)?;
        }
        self.clear_ssh_key_lifecycle()
    }

    fn write_ssh_key_lifecycle(
        &self,
        record: &ssh_key_manager::SshKeyLifecycleRecord,
    ) -> Result<(), LocalStateError> {
        let envelope = SshKeyLifecycleEnvelope {
            schema_version: SSH_KEY_LIFECYCLE_SCHEMA_VERSION,
            checksum: checksum(record)?,
            payload: record.clone(),
        };
        let encoded = serde_json::to_vec_pretty(&envelope).map_err(|_| LocalStateError::Corrupt)?;
        atomic_private_write(&self.ssh_key_lifecycle_path, &encoded)
    }
}

fn lifecycle_policy_is_committed(
    record: &ssh_key_manager::SshKeyLifecycleRecord,
    control: &LocalControlPlane,
) -> bool {
    match record.operation {
        ssh_key_manager::SshKeyLifecycleOperation::Create
        | ssh_key_manager::SshKeyLifecycleOperation::Rotate => record
            .new_key
            .as_ref()
            .is_some_and(|key| control.ssh_key(&key.id).as_ref() == Some(key)),
        ssh_key_manager::SshKeyLifecycleOperation::Delete => record
            .old_key
            .as_ref()
            .is_some_and(|key| control.ssh_key(&key.id).is_none()),
    }
}

fn map_domain_error(error: PersistentStateError) -> LocalStateError {
    match error {
        PersistentStateError::AuditTampered
        | PersistentStateError::DuplicateIdentifiers
        | PersistentStateError::InvalidCounters => LocalStateError::Corrupt,
    }
}

fn checksum(payload: &impl Serialize) -> Result<String, LocalStateError> {
    let bytes = serde_json::to_vec(payload).map_err(|_| LocalStateError::Corrupt)?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn state_checksum(
    revision: u64,
    payload: &PersistentControlPlane,
) -> Result<String, LocalStateError> {
    checksum(&(revision, payload))
}

fn atomic_private_write(path: &Path, bytes: &[u8]) -> Result<(), LocalStateError> {
    let parent = path.parent().ok_or(LocalStateError::Directory)?;
    fs::create_dir_all(parent).map_err(|_| LocalStateError::Directory)?;
    set_directory_private(parent)?;
    let temporary = parent.join(format!(".{}.{}.tmp", FILE_NAME, std::process::id()));
    let mut file = private_file(&temporary)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))
            .map_err(|_| LocalStateError::Io)?;
    }
    file.write_all(bytes).map_err(|_| LocalStateError::Io)?;
    file.sync_all().map_err(|_| LocalStateError::Io)?;
    drop(file);
    fs::rename(&temporary, path).map_err(|_| LocalStateError::Io)?;
    sync_directory(parent).map_err(|error| match error {
        LocalStateError::Io => LocalStateError::CommitUncertain,
        other => other,
    })?;
    Ok(())
}

fn private_file(path: &Path) -> Result<File, LocalStateError> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|_| LocalStateError::Io)
}

fn copy_private_file(source: &Path, destination: &Path) -> Result<(), LocalStateError> {
    ensure_private_file(source)?;
    let mut input = File::open(source).map_err(|_| LocalStateError::Io)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut output = options.open(destination).map_err(|_| LocalStateError::Io)?;
    std::io::copy(&mut input, &mut output).map_err(|_| LocalStateError::Io)?;
    output.sync_all().map_err(|_| LocalStateError::Io)
}

fn set_directory_private(path: &Path) -> Result<(), LocalStateError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| LocalStateError::Directory)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn ensure_private_file(path: &Path) -> Result<(), LocalStateError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| LocalStateError::Io)?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(LocalStateError::InsecurePermissions);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(LocalStateError::InsecurePermissions);
        }
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), LocalStateError> {
    #[cfg(unix)]
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| LocalStateError::Io)?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{AccountId, Capability, Role};
    use std::{
        sync::{
            atomic::{AtomicU64, Ordering},
            Arc, Barrier,
        },
        thread,
        time::{SystemTime, UNIX_EPOCH},
    };

    static NEXT_TEST_STORE: AtomicU64 = AtomicU64::new(0);

    fn test_store() -> (PathBuf, LocalStateStore) {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT_TEST_STORE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aixlink-local-state-{}-{suffix}-{sequence}",
            std::process::id()
        ));
        let store = LocalStateStore::at_app_data_dir(path.clone()).unwrap();
        (path, store)
    }
    #[test]
    fn round_trip_keeps_policy_but_never_serializes_install_proof() {
        let (path, store) = test_store();
        let mut control =
            LocalControlPlane::new("AX-persist", "install-proof-must-not-land-on-disk");
        let owner = control.create_account("owner", Role::Member);
        let guest = control.create_account("guest", Role::Guest);
        control.claim_device(&owner.id, true, None).unwrap();
        control
            .issue_grant(&owner.id, &guest.id, vec![Capability::ViewStatus], false)
            .unwrap();
        store.save(&control).unwrap();
        let disk = fs::read_to_string(path.join(FILE_NAME)).unwrap();
        assert!(!disk.contains("install-proof-must-not-land-on-disk"));
        assert!(!disk.contains("password"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path.join(FILE_NAME))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let restored = store
            .load_or_initialize("AX-persist", "new-runtime-proof")
            .unwrap();
        assert_eq!(restored.device.owner, Some(AccountId("acct-1".into())));
        assert!(restored.audit.verify());
        fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn uncommitted_lifecycle_journal_never_deletes_policy_key() {
        let (path, store) = test_store();
        let control = LocalControlPlane::new("AX-lifecycle", "proof");
        let record = ssh_key_manager::SshKeyLifecycleRecord {
            operation: ssh_key_manager::SshKeyLifecycleOperation::Delete,
            stage: ssh_key_manager::SshKeyLifecycleStage::Prepared,
            old_key: None,
            new_key: None,
            staged_account: None,
        };
        store.prepare_ssh_key_lifecycle(&record).unwrap();
        store.reconcile_ssh_key_lifecycle(&control).unwrap();
        assert!(!path.join(SSH_KEY_LIFECYCLE_FILE_NAME).exists());
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn lifecycle_journal_is_private_checksumming_and_secret_free() {
        let (path, store) = test_store();
        let record = ssh_key_manager::SshKeyLifecycleRecord {
            operation: ssh_key_manager::SshKeyLifecycleOperation::Create,
            stage: ssh_key_manager::SshKeyLifecycleStage::Prepared,
            old_key: None,
            new_key: None,
            staged_account: Some(ssh_key_manager::KeychainAccountLocator::current("key.1")),
        };
        store.prepare_ssh_key_lifecycle(&record).unwrap();
        let journal = fs::read_to_string(path.join(SSH_KEY_LIFECYCLE_FILE_NAME)).unwrap();
        assert!(journal.contains("v1:key.1"));
        assert!(!journal.contains("PRIVATE KEY"));
        assert!(!journal.contains("install-proof"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path.join(SSH_KEY_LIFECYCLE_FILE_NAME))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn concurrent_policy_writes_fail_with_a_version_conflict() {
        let (path, store) = test_store();
        let initial = LocalControlPlane::new("AX-revision", "proof");
        store.save(&initial).unwrap();
        let start = Arc::new(Barrier::new(2));
        let writers: Vec<_> = ["first", "second"]
            .into_iter()
            .map(|name| {
                let path = path.clone();
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    let store = LocalStateStore::at_app_data_dir(path).unwrap();
                    let mut control = store.load_or_initialize("AX-revision", "proof").unwrap();
                    control.create_account(name, Role::Member);
                    start.wait();
                    store.save(&control)
                })
            })
            .collect();
        let results: Vec<_> = writers
            .into_iter()
            .map(|writer| writer.join().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(LocalStateError::VersionConflict)))
                .count(),
            1
        );
        let restored = store.load_or_initialize("AX-revision", "proof").unwrap();
        assert_eq!(restored.accounts().len(), 1);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn checksum_and_audit_tampering_are_rejected() {
        let (path, store) = test_store();
        let control = LocalControlPlane::new("AX-tamper", "proof");
        store.save(&control).unwrap();
        let state_path = path.join(FILE_NAME);
        let changed = fs::read_to_string(&state_path)
            .unwrap()
            .replace("Local agent started", "Tampered event");
        fs::write(&state_path, changed).unwrap();
        assert!(matches!(
            store.load_or_initialize("AX-tamper", "proof"),
            Err(LocalStateError::Corrupt)
        ));
        fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn schema_zero_is_migrated_to_current_schema() {
        let (path, store) = test_store();
        let control = LocalControlPlane::new("AX-migrate", "proof");
        let legacy =
            serde_json::json!({"schema_version": 0, "state": control.persistent_snapshot()});
        fs::write(path.join(FILE_NAME), serde_json::to_vec(&legacy).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path.join(FILE_NAME), fs::Permissions::from_mode(0o600)).unwrap();
        }
        let restored = store.load_or_initialize("AX-migrate", "proof").unwrap();
        assert!(restored.audit.verify());
        let current: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join(FILE_NAME)).unwrap()).unwrap();
        assert_eq!(current["schema_version"], SCHEMA_VERSION);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn schema_two_missing_proof_reenrollment_preserves_exact_old_envelope() {
        let (path, store) = test_store();
        let old = LocalControlPlane::new("AX-schema-two", "old-proof");
        let payload = old.persistent_snapshot();
        let old_envelope = Envelope {
            schema_version: 2,
            revision: 0,
            // Installed v0.2.29 could not validate this older checksum after
            // fields were added to PersistentControlPlane.
            checksum: "legacy-checksum-no-longer-compatible".into(),
            payload,
        };
        let original = serde_json::to_vec_pretty(&old_envelope).unwrap();
        let mut file = private_file(&path.join(FILE_NAME)).unwrap();
        file.write_all(&original).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let stale_journal = b"{old schema journal with incompatible checksum}";
        let mut journal = private_file(&path.join(SSH_KEY_LIFECYCLE_FILE_NAME)).unwrap();
        journal.write_all(stale_journal).unwrap();
        journal.sync_all().unwrap();
        drop(journal);
        let fresh = store
            .archive_and_reenroll("AX-schema-two", "AX-new", "new-proof")
            .unwrap();
        assert_eq!(fresh.device.id.0, "AX-new");
        assert_eq!(fresh.device.status, crate::domain::DeviceStatus::Unclaimed);
        assert!(fresh.accounts().is_empty());
        let archived = fs::read_dir(&path)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .find(|item| {
                item.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("re-enrollment-backup-")
            })
            .unwrap();
        assert_eq!(fs::read(archived.join(FILE_NAME)).unwrap(), original);
        assert_eq!(
            fs::read(archived.join(SSH_KEY_LIFECYCLE_FILE_NAME)).unwrap(),
            stale_journal
        );
        assert!(!path.join(SSH_KEY_LIFECYCLE_FILE_NAME).exists());
        assert_eq!(store.existing_device_id().unwrap(), "AX-new");
        assert_eq!(
            store
                .load_or_initialize("AX-new", "new-proof")
                .unwrap()
                .device
                .status,
            crate::domain::DeviceStatus::Unclaimed
        );
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn migrate_numeric_device_id_preserves_policy_and_updates_id() {
        let (path, store) = test_store();
        let mut control = LocalControlPlane::new("878223943", "proof-secret");
        control.receive_enabled = true;
        let _ = control.sync_authenticated_owner("https://aixnn.com", "acct-1", "user@example.com");
        let expected_owner = control.device.owner.clone();
        assert!(expected_owner.is_some());
        store.save(&control).unwrap();

        let migrated = store
            .migrate_numeric_device_id("878223943", "000878223943", "proof-secret")
            .unwrap();
        assert_eq!(migrated.device.id.0, "000878223943");
        assert!(migrated.receive_enabled);
        assert_eq!(migrated.device.owner, expected_owner);
        assert_eq!(store.existing_device_id().unwrap(), "000878223943");
        let reloaded = store
            .load_or_initialize("000878223943", "proof-secret")
            .unwrap();
        assert_eq!(reloaded.device.id.0, "000878223943");
        assert!(reloaded.receive_enabled);
        fs::remove_dir_all(path).unwrap();
    }
}
