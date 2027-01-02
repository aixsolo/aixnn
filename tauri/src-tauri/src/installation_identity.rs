//! Per-installation identity bootstrap.
//!
//! Device ID is durable non-secret metadata. The install proof is an
//! authenticator and lives only in the platform credential vault.

use crate::credential_vault::{Entry, Error as KeyringError};
use crate::local_state::{LocalStateError, LocalStateStore};
use getrandom::fill;

const ACCOUNT_PREFIX: &str = "install-proof-v1:";

pub(crate) struct InstallationIdentity {
    pub device_id: String,
    pub proof: String,
    pub is_new_install: bool,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum IdentityError {
    #[error("local state identity is unavailable: {0}")]
    State(#[from] LocalStateError),
    #[error("OS credential vault is unavailable")]
    Vault,
    #[error("installation identity generation failed")]
    Generation,
    #[error("installation proof is missing; restore the original vault entry before restarting")]
    MissingProof,
}

fn entry(device_id: &str) -> Result<Entry, IdentityError> {
    Entry::new(
        &crate::build_identity::installation_proof_service(),
        format!("{ACCOUNT_PREFIX}{device_id}").as_str(),
    )
    .map_err(|_| IdentityError::Vault)
}

fn random_hex(bytes: usize) -> Result<String, IdentityError> {
    let mut value = vec![0_u8; bytes];
    fill(&mut value).map_err(|_| IdentityError::Generation)?;
    Ok(value.iter().map(|byte| format!("{byte:02x}")).collect())
}

// Twelve digits, without a leading zero. Rejection sampling avoids modulo bias.
fn random_device_id() -> Result<String, IdentityError> {
    const RANGE: u64 = 900_000_000_000;
    const LIMIT: u64 = u64::MAX - (u64::MAX % RANGE);
    loop {
        let mut bytes = [0_u8; 8];
        fill(&mut bytes).map_err(|_| IdentityError::Generation)?;
        let value = u64::from_le_bytes(bytes);
        if value < LIMIT {
            return Ok((100_000_000_000 + (value % RANGE)).to_string());
        }
    }
}

fn is_twelve_digit_device_id(id: &str) -> bool {
    id.len() == 12 && id.bytes().all(|byte| byte.is_ascii_digit())
}

// Left-pad legacy 6-11 digit numeric IDs with '0' so migrated installations keep
// a collision-free 12-digit ID matching backend migration 0033.
fn pad_legacy_numeric_device_id(id: &str) -> Option<String> {
    if (6..=11).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_digit()) {
        Some(format!("{id:0>12}"))
    } else {
        None
    }
}

trait ProofVault {
    fn load(&self, device_id: &str) -> Result<String, IdentityError>;
    fn store(&self, device_id: &str, proof: &str) -> Result<(), IdentityError>;
}

struct NativeVault;
impl ProofVault for NativeVault {
    fn load(&self, device_id: &str) -> Result<String, IdentityError> {
        entry(device_id)?
            .get_password()
            .map_err(|error| match error {
                KeyringError::NoEntry => IdentityError::MissingProof,
                _ => IdentityError::Vault,
            })
    }

    fn store(&self, device_id: &str, proof: &str) -> Result<(), IdentityError> {
        entry(device_id)?
            .set_password(proof)
            .map_err(|_| IdentityError::Vault)
    }
}

fn load_proof(device_id: &str) -> Result<String, IdentityError> {
    match NativeVault.load(device_id) {
        Ok(value) if !value.is_empty() => Ok(value),
        Ok(_) => Err(IdentityError::MissingProof),
        Err(error) => Err(error),
    }
}

pub(crate) fn existing_proof(device_id: &str) -> Result<String, IdentityError> {
    load_proof(device_id)
}

pub(crate) fn load_or_create(
    persistence: &LocalStateStore,
) -> Result<InstallationIdentity, IdentityError> {
    load_or_create_indexed(persistence, &NativeVault)
}

// Per application and OS user. The index is just a pointer. A lost policy
// never restores old permissions and an index alone cannot prove ownership.
#[cfg(target_os = "android")]
const ACTIVE_ID: &str = "active-android-id-v1";
#[cfg(not(target_os = "android"))]
const ACTIVE_ID: &str = "active-device-id-v1";

pub(crate) fn is_legacy_ax_id(id: &str) -> bool {
    id.strip_prefix("AX-").is_some_and(|suffix| {
        (6..=120).contains(&suffix.len())
            && suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

fn required_proof(vault: &impl ProofVault, id: &str) -> Result<String, IdentityError> {
    let proof = vault.load(id)?;
    if proof.is_empty() {
        return Err(IdentityError::MissingProof);
    }
    Ok(proof)
}

fn load_or_create_indexed(
    persistence: &LocalStateStore,
    vault: &impl ProofVault,
) -> Result<InstallationIdentity, IdentityError> {
    let indexed = match vault.load(ACTIVE_ID) {
        Ok(id) => Some(id),
        Err(IdentityError::MissingProof) => None,
        Err(error) => return Err(error),
    };
    if let Some(id) = &indexed {
        if matches!(
            persistence.existing_device_id(),
            Err(LocalStateError::NotInitialized)
        ) {
            if !is_twelve_digit_device_id(id) && !is_legacy_ax_id(id) {
                return Err(IdentityError::MissingProof);
            }
            return Ok(InstallationIdentity {
                device_id: id.clone(),
                proof: required_proof(vault, id)?,
                is_new_install: true,
            });
        }
    }
    let identity = load_or_create_with_vault(persistence, vault)?;
    if indexed.as_deref() != Some(identity.device_id.as_str()) {
        vault.store(ACTIVE_ID, &identity.device_id)?;
    }
    Ok(identity)
}

fn load_or_create_with_vault(
    persistence: &LocalStateStore,
    vault: &impl ProofVault,
) -> Result<InstallationIdentity, IdentityError> {
    match persistence.existing_device_id() {
        Ok(device_id) => {
            // Migration 0033 preserved AX records on the server. Rotating here
            // would let another login claim a second identity for this install.
            let padded = pad_legacy_numeric_device_id(&device_id);
            if padded.is_none()
                && !is_twelve_digit_device_id(&device_id)
                && !is_legacy_ax_id(&device_id)
            {
                return Err(IdentityError::State(LocalStateError::Corrupt));
            }
            let proof = required_proof(vault, &device_id)?;
            let device_id = if let Some(padded) = padded {
                vault.store(&padded, &proof)?;
                persistence.migrate_numeric_device_id(&device_id, &padded, &proof)?;
                padded
            } else {
                device_id
            };
            Ok(InstallationIdentity {
                device_id,
                proof,
                is_new_install: false,
            })
        }
        Err(LocalStateError::NotInitialized) => {
            let device_id = random_device_id()?;
            let proof = random_hex(32)?;
            vault.store(&device_id, &proof)?;
            Ok(InstallationIdentity {
                device_id,
                proof,
                is_new_install: true,
            })
        }
        Err(error) => Err(IdentityError::State(error)),
    }
}

/// Explicitly rotates the local installation to a brand-new, distinct 12-digit
/// device ID and fresh install proof, archiving the previous policy state.
pub(crate) fn reset_device_identity(
    persistence: &LocalStateStore,
    current_device_id: &str,
) -> Result<(InstallationIdentity, crate::domain::LocalControlPlane), IdentityError> {
    reset_device_identity_with_vault(persistence, current_device_id, &NativeVault)
}

fn reset_device_identity_with_vault(
    persistence: &LocalStateStore,
    current_device_id: &str,
    vault: &impl ProofVault,
) -> Result<(InstallationIdentity, crate::domain::LocalControlPlane), IdentityError> {
    let new_device_id = loop {
        let candidate = random_device_id()?;
        if candidate != current_device_id {
            break candidate;
        }
    };
    let proof = random_hex(32)?;
    vault.store(&new_device_id, &proof)?;
    // Invalidate the previous index before committing an explicit rotation.
    // A failed rotation still has its original policy and can rebuild the index.
    vault.store(ACTIVE_ID, "reset")?;
    let fresh = persistence.archive_and_reenroll(current_device_id, &new_device_id, &proof)?;
    // The rotation is committed. Bootstrap retries indexing if this write fails.
    let _ = vault.store(ACTIVE_ID, &new_device_id);
    Ok((
        InstallationIdentity {
            device_id: new_device_id,
            proof,
            is_new_install: false,
        },
        fresh,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{DeviceStatus, LocalControlPlane, Role};
    use crate::ssh_key_manager::{
        KeychainAccountLocator, SshKeyLifecycleOperation, SshKeyLifecycleRecord,
        SshKeyLifecycleStage,
    };
    use std::{
        collections::HashMap,
        fs,
        path::PathBuf,
        sync::{
            atomic::{AtomicU64, Ordering},
            Mutex,
        },
    };

    #[derive(Default)]
    struct MemoryVault {
        proofs: Mutex<HashMap<String, String>>,
        fail_load: bool,
        fail_store: bool,
    }
    impl ProofVault for MemoryVault {
        fn load(&self, device_id: &str) -> Result<String, IdentityError> {
            if self.fail_load {
                return Err(IdentityError::Vault);
            }
            self.proofs
                .lock()
                .unwrap()
                .get(device_id)
                .cloned()
                .ok_or(IdentityError::MissingProof)
        }
        fn store(&self, device_id: &str, proof: &str) -> Result<(), IdentityError> {
            if self.fail_store {
                return Err(IdentityError::Vault);
            }
            self.proofs
                .lock()
                .unwrap()
                .insert(device_id.into(), proof.into());
            Ok(())
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);
        loop {
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "aixnn-identity-{tag}-{}-{sequence}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return path,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create isolated identity fixture: {error}"),
            }
        }
    }

    fn fixture_store(device_id: &str) -> (PathBuf, LocalStateStore, Vec<u8>) {
        // Wall-clock values can repeat between parallel tests even when
        // formatted as nanoseconds. Claim a unique directory exclusively;
        // never let create_dir_all reuse another fixture's durable revision.
        let path = temp_dir("fixture");
        let store = LocalStateStore::at_app_data_dir(path.clone()).unwrap();
        let mut old = LocalControlPlane::new(device_id, "old-proof");
        let owner = old.create_account("old-owner", Role::Member);
        old.claim_device(&owner.id, true, None).unwrap();
        store.save(&old).unwrap();
        let record = SshKeyLifecycleRecord {
            operation: SshKeyLifecycleOperation::Create,
            stage: SshKeyLifecycleStage::Prepared,
            old_key: None,
            new_key: None,
            staged_account: Some(KeychainAccountLocator::current("old-key")),
        };
        store.prepare_ssh_key_lifecycle(&record).unwrap();
        let original = fs::read(path.join("local-policy-state.json")).unwrap();
        (path, store, original)
    }

    fn old_store() -> (PathBuf, LocalStateStore, Vec<u8>) {
        fixture_store("AX-old")
    }

    #[test]
    fn parallel_stores_keep_independent_initial_revisions() {
        let paths = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let (path, store, _) = old_store();
                        assert_eq!(store.existing_device_id().unwrap(), "AX-old");
                        path
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(
            paths.iter().collect::<std::collections::HashSet<_>>().len(),
            paths.len()
        );
        for path in paths {
            fs::remove_dir_all(path).unwrap();
        }
    }

    #[test]
    fn reuses_indexed_proof_after_policy_loss_and_respects_reset() {
        let path = temp_dir("android-identity");
        let store = LocalStateStore::at_app_data_dir(path.clone()).unwrap();
        let vault = MemoryVault::default();
        let id = "123456789012";
        vault.store(id, "original-proof").unwrap();
        store
            .save(&LocalControlPlane::new(id, "original-proof"))
            .unwrap();
        // Upgrade an existing installation without an index.
        assert_eq!(
            load_or_create_indexed(&store, &vault).unwrap().device_id,
            id
        );
        fs::remove_file(path.join("local-policy-state.json")).unwrap();
        let recovered = load_or_create_indexed(&store, &vault).unwrap();
        assert_eq!(recovered.device_id, id);
        assert_eq!(recovered.proof, "original-proof");
        assert!(recovered.is_new_install);
        let local = store.load_or_initialize(id, recovered.proof).unwrap();
        assert!(local.grants().is_empty());
        assert_eq!(local.device.status, DeviceStatus::Unclaimed);
        store.save(&local).unwrap();
        let (rotated, _) = reset_device_identity_with_vault(&store, id, &vault).unwrap();
        fs::remove_file(path.join("local-policy-state.json")).unwrap();
        let next = load_or_create_indexed(&store, &vault).unwrap();
        assert_ne!(next.device_id, id);
        assert_eq!(next.device_id, rotated.device_id);
        assert_eq!(next.proof, rotated.proof);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn index_alone_cannot_replace_a_missing_identity() {
        let path = temp_dir("android-no-proof");
        let store = LocalStateStore::at_app_data_dir(path.clone()).unwrap();
        let vault = MemoryVault::default();
        vault.store(ACTIVE_ID, "123456789012").unwrap();
        assert!(matches!(
            load_or_create_indexed(&store, &vault),
            Err(IdentityError::MissingProof)
        ));
        assert_eq!(vault.load(ACTIVE_ID).unwrap(), "123456789012");
        assert_eq!(vault.proofs.lock().unwrap().len(), 1);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn new_device_ids_are_twelve_digits_without_a_leading_zero() {
        for _ in 0..128 {
            let id = random_device_id().unwrap();
            assert_eq!(id.len(), 12);
            assert!(id.bytes().all(|byte| byte.is_ascii_digit()));
            assert!(!id.starts_with('0'));
        }
    }

    #[test]
    fn existing_twelve_digit_identity_and_proof_remain_stable() {
        let path = temp_dir("twelve-stable");
        let store = LocalStateStore::at_app_data_dir(path.clone()).unwrap();
        let control = LocalControlPlane::new("123456789012", "proof-twelve");
        store.save(&control).unwrap();
        let original = fs::read(path.join("local-policy-state.json")).unwrap();
        let vault = MemoryVault::default();
        vault.store("123456789012", "proof-twelve").unwrap();
        let identity = load_or_create_with_vault(&store, &vault).unwrap();
        assert_eq!(identity.device_id, "123456789012");
        assert_eq!(identity.proof, "proof-twelve");
        assert_eq!(
            fs::read(path.join("local-policy-state.json")).unwrap(),
            original
        );
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn legacy_numeric_id_is_zero_padded_to_twelve_digits_preserving_proof() {
        let path = temp_dir("legacy-num-pad");
        let store = LocalStateStore::at_app_data_dir(path.clone()).unwrap();
        let mut control = LocalControlPlane::new("878223943", "num-proof");
        control.receive_enabled = true;
        store.save(&control).unwrap();
        let vault = MemoryVault::default();
        vault.store("878223943", "num-proof").unwrap();

        let identity = load_or_create_with_vault(&store, &vault).unwrap();
        assert_eq!(identity.device_id, "000878223943");
        assert_eq!(identity.proof, "num-proof");
        assert_eq!(vault.load("000878223943").unwrap(), "num-proof");
        let reloaded = store
            .load_or_initialize("000878223943", "num-proof")
            .unwrap();
        assert!(reloaded.receive_enabled);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn upgrade_preserves_legacy_ax_owner_proof_and_journal() {
        let id = "AX-legacy123_5ea3";
        let (path, store, original) = fixture_store(id);
        let vault = MemoryVault::default();
        vault.store(id, "old-proof").unwrap();
        for _ in 0..2 {
            let identity = load_or_create_indexed(&store, &vault).unwrap();
            assert_eq!(identity.device_id, id);
            assert_eq!(identity.proof, "old-proof");
            assert!(!identity.is_new_install);
            assert_eq!(vault.load(ACTIVE_ID).unwrap(), id);
            assert_eq!(
                fs::read(path.join("local-policy-state.json")).unwrap(),
                original
            );
            assert!(path.join("ssh-key-lifecycle.json").is_file());
        }
        assert_eq!(vault.proofs.lock().unwrap().len(), 2);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn reset_device_identity_generates_distinct_twelve_digit_id() {
        let path = temp_dir("reset-id");
        let store = LocalStateStore::at_app_data_dir(path.clone()).unwrap();
        let control = LocalControlPlane::new("123456789012", "initial-proof");
        store.save(&control).unwrap();
        let vault = MemoryVault::default();
        vault.store("123456789012", "initial-proof").unwrap();

        let (identity, fresh) =
            reset_device_identity_with_vault(&store, "123456789012", &vault).unwrap();
        assert!(is_twelve_digit_device_id(&identity.device_id));
        assert!(!identity.device_id.starts_with('0'));
        assert_ne!(identity.device_id, "123456789012");
        assert_eq!(fresh.device.id.0, identity.device_id);
        assert_eq!(fresh.device.status, DeviceStatus::Unclaimed);
        assert_eq!(vault.load(&identity.device_id).unwrap(), identity.proof);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn missing_or_empty_proof_never_rotates_an_existing_installation() {
        for id in ["123456789012", "878223943", "AX-legacy_5ea3"] {
            let (path, store, original) = fixture_store(id);
            let vault = MemoryVault::default();
            for empty in [false, true] {
                if empty {
                    vault.store(id, "").unwrap();
                }
                assert!(matches!(
                    load_or_create_indexed(&store, &vault),
                    Err(IdentityError::MissingProof)
                ));
                assert_eq!(vault.proofs.lock().unwrap().len(), usize::from(empty));
                assert_eq!(
                    fs::read(path.join("local-policy-state.json")).unwrap(),
                    original
                );
                assert!(path.join("ssh-key-lifecycle.json").is_file());
            }
            fs::remove_dir_all(path).unwrap();
        }
    }

    #[test]
    fn vault_errors_leave_old_policy_and_journal_active() {
        for (fail_load, fail_store) in [(true, false), (false, true)] {
            let (path, store, original) = fixture_store("123456789012");
            let vault = MemoryVault {
                fail_load,
                fail_store,
                ..Default::default()
            };
            vault
                .proofs
                .lock()
                .unwrap()
                .insert("123456789012".into(), "old-proof".into());
            assert!(matches!(
                load_or_create_indexed(&store, &vault),
                Err(IdentityError::Vault)
            ));
            assert_eq!(
                fs::read(path.join("local-policy-state.json")).unwrap(),
                original
            );
            assert!(path.join("ssh-key-lifecycle.json").is_file());
            assert!(!fs::read_dir(&path).unwrap().flatten().any(|entry| entry
                .file_name()
                .to_string_lossy()
                .starts_with("re-enrollment-backup-")));
            fs::remove_dir_all(path).unwrap();
        }
    }
}
