//! Read-only, fail-closed validation of the old AixLink local policy state.
//!
//! This module never searches the home directory. It considers exactly one
//! platform-defined AixLink app-data location and exactly one state filename.
//! Credential vaults, SSH keys, bootstrap files, and MCP files are intentionally
//! out of scope; they require their own explicit confirmation flows.
//!
//! Legacy v1/v2 state integrity is protected only by an unkeyed checksum and
//! audit chain. Those values are attacker-recomputable and cannot authenticate
//! a source installation, so any parseable current legacy envelope is rejected
//! as integrity-unverifiable. The caller must require re-login/manual re-enrollment.
use super::{ensure_private_file, BrandIdentity, LocalStateError, LocalStateStore, FILE_NAME};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MigrationOutcome {
    NoLegacyState,
}

/// An endpoint identity attested by a platform-specific installation provider.
/// Its constructor is crate-private so call sites cannot substitute literals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedInstallationIdentity {
    device_id: String,
}

impl VerifiedInstallationIdentity {
    #[cfg(test)]
    fn from_verified_device_id(device_id: impl Into<String>) -> Self {
        Self {
            device_id: device_id.into(),
        }
    }
}

/// Supplies a verified local installation identity before legacy state is read.
/// Implementations must fail with `IdentityUnavailable` when an independent
/// platform attestation is unavailable; process literals are not verification.
pub(crate) trait InstallationIdentityProvider {
    fn verified_installation_identity(
        &self,
    ) -> Result<VerifiedInstallationIdentity, LocalStateError>;
}

#[derive(Deserialize)]
struct LegacyEnvelope {
    schema_version: u32,
}

const MAX_LEGACY_STATE_BYTES: u64 = 1024 * 1024;

pub(super) fn migrate_discovered(
    target: &LocalStateStore,
    identity_provider: &impl InstallationIdentityProvider,
) -> Result<MigrationOutcome, LocalStateError> {
    let identity = identity_provider.verified_installation_identity()?;
    let legacy_path = legacy_state_path()?;
    migrate_verified_from_path(target, &legacy_path, &identity)
}

fn legacy_state_path() -> Result<PathBuf, LocalStateError> {
    #[cfg(target_os = "windows")]
    let app_data = std::env::var_os("APPDATA").map(PathBuf::from);
    #[cfg(target_os = "macos")]
    let app_data = std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|home| home.join("Library/Application Support"));
    #[cfg(all(unix, not(target_os = "macos")))]
    let app_data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")));
    #[cfg(not(any(target_os = "windows", target_os = "macos", unix)))]
    let app_data: Option<PathBuf> = None;

    app_data
        .map(|directory| {
            directory
                .join(BrandIdentity::LEGACY_BUNDLE_IDENTIFIER)
                .join(FILE_NAME)
        })
        .ok_or(LocalStateError::LegacyLocationUnavailable)
}

#[cfg(test)]
fn migrate_from_path(
    target: &LocalStateStore,
    legacy_path: &Path,
    identity_provider: &impl InstallationIdentityProvider,
) -> Result<MigrationOutcome, LocalStateError> {
    // This must remain before any target or legacy source access. Without an
    // independently verified local identity, migration is not even attempted.
    let identity = identity_provider.verified_installation_identity()?;
    migrate_verified_from_path(target, legacy_path, &identity)
}

fn migrate_verified_from_path(
    target: &LocalStateStore,
    legacy_path: &Path,
    _identity: &VerifiedInstallationIdentity,
) -> Result<MigrationOutcome, LocalStateError> {
    match fs::symlink_metadata(&target.path) {
        Ok(_) => return Err(LocalStateError::MigrationConflict),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(LocalStateError::Io),
    }

    match read_current_legacy_envelope(legacy_path)? {
        Some(()) => {
            // Do not inspect or validate attacker-recomputable payload fields.
            // There is no authenticated source artifact from which ownership,
            // grants, policy, audit, or secrets could be safely projected.
            Err(LocalStateError::IntegrityUnverifiable)
        }
        None => Ok(MigrationOutcome::NoLegacyState),
    }
}

fn read_current_legacy_envelope(path: &Path) -> Result<Option<()>, LocalStateError> {
    let metadata = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(LocalStateError::Io),
        Ok(metadata) if !metadata.file_type().is_file() || metadata.file_type().is_symlink() => {
            return Err(LocalStateError::InsecurePermissions)
        }
        Ok(metadata) => metadata,
    };
    if metadata.len() > MAX_LEGACY_STATE_BYTES {
        return Err(LocalStateError::LegacyStateRejected);
    }
    ensure_private_file(path)?;
    let bytes = fs::read(path).map_err(|_| LocalStateError::Io)?;
    let envelope: LegacyEnvelope =
        serde_json::from_slice(&bytes).map_err(|_| LocalStateError::Corrupt)?;
    if matches!(envelope.schema_version, 1 | 2) {
        Ok(Some(()))
    } else {
        Err(LocalStateError::LegacyStateRejected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Capability, LocalControlPlane, PortForwardDestinationPolicy, Role};
    use crate::ssh_key_manager::{KeychainAccountLocator, SshKeyMetadata};
    use chrono::Utc;
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    struct AvailableIdentity;

    impl InstallationIdentityProvider for AvailableIdentity {
        fn verified_installation_identity(
            &self,
        ) -> Result<VerifiedInstallationIdentity, LocalStateError> {
            Ok(VerifiedInstallationIdentity::from_verified_device_id(
                "AX-legacy",
            ))
        }
    }

    struct UnavailableIdentity;

    impl InstallationIdentityProvider for UnavailableIdentity {
        fn verified_installation_identity(
            &self,
        ) -> Result<VerifiedInstallationIdentity, LocalStateError> {
            Err(LocalStateError::IdentityUnavailable)
        }
    }

    fn test_dir(label: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "aixnn-migration-{label}-{}-{suffix}-{sequence}",
            std::process::id()
        ))
    }

    fn write_private_legacy(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn active_legacy_store(path: PathBuf) -> LocalStateStore {
        let store = LocalStateStore::at_app_data_dir(path).unwrap();
        let mut control = LocalControlPlane::new("AX-legacy", "legacy-install-proof");
        let owner = control.create_account("owner", Role::Member);
        let guest = control.create_account("guest", Role::Guest);
        control.claim_device(&owner.id, true, None).unwrap();
        control
            .issue_grant(&owner.id, &guest.id, vec![Capability::ViewStatus], true)
            .unwrap();
        let mut payload = control.persistent_snapshot();
        payload.ssh_keys.push(SshKeyMetadata {
            id: "legacy-key".into(),
            label: "legacy key".into(),
            keychain_account: KeychainAccountLocator::legacy("legacy-key"),
            public_key: "ssh-ed25519 public-material".into(),
            fingerprint: "SHA256:legacy".into(),
            scope: vec![Capability::SshKeyManage],
            created_at: Utc::now(),
            expires_at: None,
            rotated_at: None,
            revoked_at: None,
        });
        payload
            .port_forward_destinations
            .push(PortForwardDestinationPolicy {
                label: "legacy-forward".into(),
                address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2200),
                enabled: true,
            });
        let envelope = serde_json::json!({
            "schema_version": 2,
            "checksum": "attacker-recomputed-checksum",
            "payload": payload,
        });
        write_private_legacy(&store.path, &serde_json::to_vec(&envelope).unwrap());
        store
    }

    #[test]
    fn current_legacy_candidate_requires_manual_reenrollment() {
        let root = test_dir("integrity-unverifiable");
        let legacy = active_legacy_store(root.join("old").join("io.aixlink.desktop"));
        let source_bytes = fs::read(&legacy.path).unwrap();
        let source = String::from_utf8(source_bytes.clone()).unwrap();
        let target =
            LocalStateStore::at_app_data_dir(root.join("new").join("com.aixnew.aixnn")).unwrap();

        assert!(source.contains("attacker-recomputed-checksum"));
        assert!(source.contains("acct-1"));
        assert!(source.contains("grant-1"));
        assert!(source.contains("legacy-key"));
        assert!(source.contains("legacy-forward"));
        assert!(matches!(
            migrate_from_path(&target, &legacy.path, &AvailableIdentity),
            Err(LocalStateError::IntegrityUnverifiable)
        ));
        assert_eq!(fs::read(&legacy.path).unwrap(), source_bytes);
        assert!(!target.path.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unavailable_identity_does_not_read_legacy_or_write_target() {
        let root = test_dir("identity-unavailable");
        let target = LocalStateStore::at_app_data_dir(root.join("new")).unwrap();
        let legacy_path = root.join("old").join(FILE_NAME);
        fs::create_dir_all(legacy_path.parent().unwrap()).unwrap();
        fs::write(&legacy_path, b"invalid legacy bytes that must not be read").unwrap();

        assert!(matches!(
            migrate_from_path(&target, &legacy_path, &UnavailableIdentity),
            Err(LocalStateError::IdentityUnavailable)
        ));
        assert_eq!(
            fs::read(&legacy_path).unwrap(),
            b"invalid legacy bytes that must not be read"
        );
        assert!(!target.path.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn every_current_checksum_or_audit_variant_is_integrity_unverifiable() {
        let root = test_dir("tamper");
        let legacy = active_legacy_store(root.join("old"));
        let target = LocalStateStore::at_app_data_dir(root.join("new")).unwrap();
        let changed = fs::read_to_string(&legacy.path)
            .unwrap()
            .replace("Local agent started", "Tampered event");
        write_private_legacy(&legacy.path, changed.as_bytes());
        assert!(matches!(
            migrate_from_path(&target, &legacy.path, &AvailableIdentity),
            Err(LocalStateError::IntegrityUnverifiable)
        ));
        assert!(!target.path.exists());

        let recomputed_legacy = active_legacy_store(root.join("old-recomputed"));
        assert!(matches!(
            migrate_from_path(&target, &recomputed_legacy.path, &AvailableIdentity),
            Err(LocalStateError::IntegrityUnverifiable)
        ));
        assert!(!target.path.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn current_v1_candidate_is_integrity_unverifiable_without_target_state() {
        let root = test_dir("v1-integrity-unverifiable");
        let target = LocalStateStore::at_app_data_dir(root.join("new")).unwrap();
        let legacy_path = root.join("old").join(FILE_NAME);
        fs::create_dir_all(legacy_path.parent().unwrap()).unwrap();
        let v1 = serde_json::json!({
            "schema_version": 1,
            "checksum": "attacker-controlled",
            "payload": { "device": { "owner": "acct-1" }, "grants": ["grant-1"] },
        });
        write_private_legacy(&legacy_path, &serde_json::to_vec(&v1).unwrap());

        assert!(matches!(
            migrate_from_path(&target, &legacy_path, &AvailableIdentity),
            Err(LocalStateError::IntegrityUnverifiable)
        ));
        assert!(!target.path.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn existing_target_conflict_is_never_merged_or_replaced() {
        let root = test_dir("conflict");
        let legacy = active_legacy_store(root.join("old"));
        let target = LocalStateStore::at_app_data_dir(root.join("new")).unwrap();
        let current = LocalControlPlane::new("AX-current", "current-proof");
        target.save(&current).unwrap();
        let before = fs::read(&target.path).unwrap();

        assert!(matches!(
            migrate_from_path(&target, &legacy.path, &AvailableIdentity),
            Err(LocalStateError::MigrationConflict)
        ));
        assert_eq!(fs::read(&target.path).unwrap(), before);
        assert!(legacy.path.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn world_readable_legacy_state_is_refused_without_creating_target_state() {
        use std::os::unix::fs::PermissionsExt;

        let root = test_dir("permissions");
        let legacy = active_legacy_store(root.join("old"));
        let target = LocalStateStore::at_app_data_dir(root.join("new")).unwrap();
        fs::set_permissions(&legacy.path, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(matches!(
            migrate_from_path(&target, &legacy.path, &AvailableIdentity),
            Err(LocalStateError::InsecurePermissions)
        ));
        assert!(!target.path.exists());
        assert!(legacy.path.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn discovery_never_walks_unrelated_paths() {
        let root = test_dir("discovery");
        let unrelated = root.join("unrelated").join(FILE_NAME);
        fs::create_dir_all(unrelated.parent().unwrap()).unwrap();
        fs::write(&unrelated, b"not a known location").unwrap();
        let requested = root.join("known").join(FILE_NAME);
        assert!(read_current_legacy_envelope(&requested).unwrap().is_none());
        assert!(unrelated.exists());
        fs::remove_dir_all(root).unwrap();
    }
}
