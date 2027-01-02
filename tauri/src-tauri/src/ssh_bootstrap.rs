//! SSH bootstrap planning and the deliberately narrow macOS system adapter.
//!
//! The macOS adapter has no downloader and accepts no caller-supplied command.
//! It can only write an aixnn-owned, hardened sshd drop-in and invoke the
//! absolute-path Apple tools listed in `MACOS_REVIEWED_COMMANDS`.  It never
//! invokes `sudo`, disables SIP, or enables root/password authentication.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatingSystem {
    Macos,
    Linux,
    Windows,
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformDetection {
    pub operating_system: OperatingSystem,
    pub architecture: String,
    /// The value is deliberately coarse; detailed OS configuration is never
    /// read or returned by discovery.
    pub package_manager_hint: Option<String>,
    pub ssh_client_detected: Option<bool>,
    pub ssh_server_detected: Option<bool>,
}

pub fn detect_local_platform() -> PlatformDetection {
    let operating_system = match std::env::consts::OS {
        "macos" => OperatingSystem::Macos,
        "linux" => OperatingSystem::Linux,
        "windows" => OperatingSystem::Windows,
        _ => OperatingSystem::Unsupported,
    };
    // No command discovery: this is intentionally only a declaration of what
    // an adapter may support, not a probe of sensitive local configuration.
    let package_manager_hint = match operating_system {
        OperatingSystem::Macos => Some("system-openssh".into()),
        OperatingSystem::Linux => Some("distribution-package-manager".into()),
        OperatingSystem::Windows => Some("windows-optional-feature".into()),
        OperatingSystem::Unsupported => None,
    };
    PlatformDetection {
        operating_system,
        architecture: std::env::consts::ARCH.into(),
        package_manager_hint,
        ssh_client_detected: None,
        ssh_server_detected: None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAdapterDeclaration {
    pub id: String,
    pub supported_os: OperatingSystem,
    /// A fixed OS-owned package channel only. This is informational for plans;
    /// no URL or package artifact is accepted from the webview.
    pub package_source: String,
    pub supported_version_range: String,
    pub rollback_supported: bool,
    pub requires_local_privilege_prompt: bool,
    pub execution_supported: bool,
    pub package_verification: String,
}

pub fn adapter_for(platform: &PlatformDetection) -> Option<SshAdapterDeclaration> {
    let (id, source, versions, execution_supported, package_verification) =
        match platform.operating_system {
            OperatingSystem::Macos => (
                "macos-system-openssh",
                "Apple system OpenSSH",
                "OS-provided OpenSSH only",
                true,
                "No package installation; Apple system binaries are fixed and allowlisted.",
            ),
            OperatingSystem::Linux => (
                "linux-distribution-openssh",
                "distribution signed package manager",
                "APT/DNF system OpenSSH packages only",
                true,
                "Execution requires the configured distribution package manager's built-in signed repository verification; arbitrary package URLs and package bytes are refused.",
            ),
            OperatingSystem::Windows => (
                "windows-openssh-capability",
                "Microsoft Windows OpenSSH Capability",
                "Microsoft-supported OpenSSH capability only",
                true,
                "Execution uses the Windows Optional Feature servicing API only; Microsoft component trust is verified by Windows servicing and arbitrary installers are refused.",
            ),
            OperatingSystem::Unsupported => return None,
        };
    Some(SshAdapterDeclaration {
        id: id.into(),
        supported_os: platform.operating_system.clone(),
        package_source: source.into(),
        supported_version_range: versions.into(),
        rollback_supported: true,
        requires_local_privilege_prompt: true,
        execution_supported,
        package_verification: package_verification.into(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetachedSignatureMetadata {
    pub format: String,
    pub signer_fingerprint: String,
    /// SHA-256 of the detached signature bytes, not an assertion that the
    /// signature's cryptographic trust chain was evaluated by this planner.
    pub signature_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageIntegrityMetadata {
    pub source_url: String,
    pub sha256: String,
    pub signature: Option<DetachedSignatureMetadata>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PackageVerification {
    pub sha256_verified: bool,
    pub signature_metadata_verified: bool,
    pub source_is_https: bool,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BootstrapError {
    #[error("SSH bootstrap requires a currently valid, explicit ssh.bootstrap grant or local confirmation")]
    AuthorizationRequired,
    #[error("package source must be a HTTPS URL")]
    InsecurePackageSource,
    #[error("package SHA-256 does not match")]
    ChecksumMismatch,
    #[error("package checksum metadata is malformed")]
    InvalidChecksumMetadata,
    #[error("signature metadata is malformed or detached signature is missing")]
    InvalidSignatureMetadata,
    #[error("SSH bootstrap execution is unsupported on this host platform")]
    ExecutionUnsupported,
    #[error("the target endpoint must explicitly confirm this SSH bootstrap action")]
    LocalConfirmationRequired,
    #[error("a local administrator privilege prompt is required; aixnn will not elevate itself")]
    PrivilegePromptRequired,
    #[error("reviewed macOS OpenSSH binaries are unavailable")]
    MacosOpenSshUnavailable,
    #[error("reviewed operating-system SSH tools are unavailable")]
    ReviewedToolsUnavailable,
    #[error("the local sshd_config does not include the reviewed aixnn drop-in directory")]
    MissingCompatibleSshdInclude,
    #[error("the reviewed configuration checksum does not match")]
    PlanChecksumMismatch,
    #[error("refusing an unsafe sshd configuration")]
    UnsafeConfiguration,
    #[error("macOS SSH adapter failed: {0}")]
    AdapterFailure(String),
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit())
}
fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Validates the package digest and, when supplied, the detached signature's
/// digest metadata.  This planner intentionally does not claim to verify a
/// cryptographic signing chain; an eventual executor must use an OS trust
/// store before installation.
pub fn verify_package_metadata(
    package_bytes: &[u8],
    metadata: &PackageIntegrityMetadata,
    detached_signature: Option<&[u8]>,
) -> Result<PackageVerification, BootstrapError> {
    if !metadata.source_url.starts_with("https://") {
        return Err(BootstrapError::InsecurePackageSource);
    }
    if !is_sha256(&metadata.sha256) {
        return Err(BootstrapError::InvalidChecksumMetadata);
    }
    if !sha256_hex(package_bytes).eq_ignore_ascii_case(&metadata.sha256) {
        return Err(BootstrapError::ChecksumMismatch);
    }
    let signature_metadata_verified = match &metadata.signature {
        None => false,
        Some(signature) => {
            if signature.format.trim().is_empty()
                || signature.signer_fingerprint.trim().is_empty()
                || !is_sha256(&signature.signature_sha256)
            {
                return Err(BootstrapError::InvalidSignatureMetadata);
            }
            let signature_bytes =
                detached_signature.ok_or(BootstrapError::InvalidSignatureMetadata)?;
            if !sha256_hex(signature_bytes).eq_ignore_ascii_case(&signature.signature_sha256) {
                return Err(BootstrapError::InvalidSignatureMetadata);
            }
            true
        }
    };
    Ok(PackageVerification {
        sha256_verified: true,
        signature_metadata_verified,
        source_is_https: true,
        warnings: (!signature_metadata_verified)
            .then_some("No detached-signature metadata was supplied; execution must require an OS package trust check.".into())
            .into_iter()
            .collect(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshdConfigurationPlan {
    pub target_path: String,
    pub constrained_directives: Vec<String>,
    pub prohibited_outcomes: Vec<String>,
}

fn constrained_sshd_config() -> SshdConfigurationPlan {
    SshdConfigurationPlan {
        target_path: "OS-managed sshd include/drop-in location (selected by reviewed executor)"
            .into(),
        constrained_directives: vec![
            "PasswordAuthentication no".into(),
            "KbdInteractiveAuthentication no".into(),
            "PermitEmptyPasswords no".into(),
            "PermitRootLogin no".into(),
            "AllowTcpForwarding no".into(),
            "X11Forwarding no".into(),
            "MaxAuthTries 3".into(),
            "ListenAddress 127.0.0.1".into(),
        ],
        prohibited_outcomes: vec![
            "No root direct login".into(),
            "No password or keyboard-interactive authentication".into(),
            "No system-protection bypass or security-prompt suppression".into(),
            "No public listener by default".into(),
        ],
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapPlanKind {
    ReadyForReview,
    UnsupportedOsException,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackPlan {
    pub supported: bool,
    pub steps: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SshBootstrapPlan {
    pub kind: BootstrapPlanKind,
    pub detection: PlatformDetection,
    pub adapter: Option<SshAdapterDeclaration>,
    pub authorization: String,
    pub requires_local_privilege_prompt: bool,
    pub configuration: Option<SshdConfigurationPlan>,
    pub rollback: RollbackPlan,
    pub actions_are_not_executed: bool,
    pub manual_prerequisites: Vec<String>,
}

/// A read-only view of the local, Apple-provided OpenSSH service.  It is
/// intentionally limited to binary/config/service state and never returns
/// authorization keys or other SSH configuration contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosSshStatus {
    pub supported: bool,
    pub ssh_client_present: bool,
    pub sshd_present: bool,
    pub config_present: bool,
    pub service_label: String,
    pub service_state: String,
    pub requires_local_privilege_prompt: bool,
    pub reviewed_commands: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosBootstrapImpact {
    pub creates_or_replaces: String,
    pub backup_path: String,
    pub service_action: String,
    pub prohibited_changes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosBootstrapPlan {
    pub status: MacosSshStatus,
    pub configuration_path: String,
    pub configuration_sha256: String,
    pub configuration_preview: String,
    pub impact: MacosBootstrapImpact,
    pub rollback: RollbackPlan,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosBootstrapResult {
    pub backup_path: String,
    pub previous_file_existed: bool,
    pub configuration_path: String,
    pub configuration_sha256: String,
    pub audit_summary: String,
}

/// Cross-platform plan for the reviewed Linux and Windows adapters. All values
/// are derived from fixed OS paths and allowlisted tools; callers cannot select
/// a package source, executable, configuration path, or service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeBootstrapPlan {
    pub adapter: SshAdapterDeclaration,
    pub configuration_path: String,
    pub configuration_sha256: String,
    pub configuration_preview: String,
    pub sshd_present: bool,
    pub service_name: String,
    pub service_state: String,
    pub requires_local_privilege_prompt: bool,
    pub rollback: RollbackPlan,
}

/// State retained by the UI only long enough to request an explicit rollback.
/// It contains no package URL, command, credentials, or remote target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeBootstrapResult {
    pub platform: OperatingSystem,
    pub backup_path: String,
    pub previous_file_existed: bool,
    pub package_was_installed: bool,
    pub prior_service_state: String,
    pub configuration_path: String,
    pub configuration_sha256: String,
    pub audit_summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyBootstrapPreflight {
    NoLegacyBootstrap,
    LegacyBootstrapRequiresLocalMigration,
}

const MACOS_SSHD: &str = "/usr/sbin/sshd";
const MACOS_SSH: &str = "/usr/bin/ssh";
const MACOS_LAUNCHCTL: &str = "/bin/launchctl";
const MACOS_SERVICE: &str = "com.openssh.sshd";
const MACOS_DROP_IN: &str = "/etc/ssh/sshd_config.d/90-aixnn.conf";
const LEGACY_MACOS_DROP_IN: &str = "/etc/ssh/sshd_config.d/90-aixlink.conf";

fn hardened_drop_in() -> &'static str {
    "# Managed by aixnn; remove this file or restore its backup to roll back.\n\
PasswordAuthentication no\n\
KbdInteractiveAuthentication no\n\
PermitEmptyPasswords no\n\
PermitRootLogin no\n\
AllowTcpForwarding no\n\
X11Forwarding no\n\
MaxAuthTries 3\n\
ListenAddress 127.0.0.1\n"
}

fn reviewed_config_is_safe(config: &str) -> bool {
    [
        "PasswordAuthentication no",
        "PermitRootLogin no",
        "PermitEmptyPasswords no",
    ]
    .iter()
    .all(|required| config.lines().any(|line| line.trim() == *required))
        && !config.lines().any(|line| {
            let normalized = line.trim().to_ascii_lowercase();
            normalized == "passwordauthentication yes"
                || normalized == "permitrootlogin yes"
                || normalized == "permitemptypasswords yes"
        })
}

fn command_output(path: &str, args: &[&str]) -> Result<std::process::Output, BootstrapError> {
    let mut command = Command::new(path);
    command.args(args);
    // Keep Windows service/config probes (sc.exe / sshd.exe) headless without flashing a console.
    crate::configure_background_command(&mut command);
    command
        .output()
        .map_err(|error| BootstrapError::AdapterFailure(format!("{path}: {error}")))
}

/// Performs macOS-only read-only discovery using fixed Apple binary paths.
pub fn detect_macos_ssh_status() -> Result<MacosSshStatus, BootstrapError> {
    if std::env::consts::OS != "macos" {
        return Err(BootstrapError::ExecutionUnsupported);
    }
    let ssh_client_present = Path::new(MACOS_SSH).is_file();
    let sshd_present = Path::new(MACOS_SSHD).is_file();
    let service_state = if sshd_present {
        let output = command_output(
            MACOS_LAUNCHCTL,
            &["print", &format!("system/{MACOS_SERVICE}")],
        )?;
        if output.status.success() {
            "loaded".into()
        } else {
            "not_loaded".into()
        }
    } else {
        "unavailable".into()
    };
    Ok(MacosSshStatus {
        supported: ssh_client_present && sshd_present,
        ssh_client_present,
        sshd_present,
        config_present: Path::new("/etc/ssh/sshd_config").is_file(),
        service_label: MACOS_SERVICE.into(),
        service_state,
        requires_local_privilege_prompt: !is_root(),
        reviewed_commands: vec![MACOS_SSHD.into(), MACOS_LAUNCHCTL.into()],
    })
}

fn is_root() -> bool {
    #[cfg(unix)]
    {
        return libc_geteuid() == 0;
    }
    #[allow(unreachable_code)]
    false
}
#[cfg(unix)]
unsafe extern "C" {
    fn geteuid() -> u32;
}
#[cfg(unix)]
fn libc_geteuid() -> u32 {
    unsafe { geteuid() }
}

/// Produces the exact config bytes, checksum, effects, and rollback approach
/// before any state-changing command is possible.
pub fn plan_macos_bootstrap() -> Result<MacosBootstrapPlan, BootstrapError> {
    let status = detect_macos_ssh_status()?;
    if !status.supported {
        return Err(BootstrapError::MacosOpenSshUnavailable);
    }
    if !macos_dropin_is_included()? {
        return Err(BootstrapError::MissingCompatibleSshdInclude);
    }
    let config = hardened_drop_in();
    Ok(MacosBootstrapPlan {
        status,
        configuration_path: MACOS_DROP_IN.into(),
        configuration_sha256: sha256_hex(config.as_bytes()),
        configuration_preview: config.into(),
        impact: MacosBootstrapImpact {
            creates_or_replaces: MACOS_DROP_IN.into(),
            backup_path: format!("{MACOS_DROP_IN}.aixnn-backup-<unix-seconds>"),
            service_action: format!("validate with {MACOS_SSHD} -t, then kickstart the already-enabled system/{MACOS_SERVICE} service"),
            prohibited_changes: vec!["No package download or installation".into(), "No sudo or self-elevation".into(), "No SIP/security protection changes".into(), "No root or password SSH authentication".into()],
        },
        rollback: RollbackPlan { supported: true, steps: vec![format!("Restore the timestamped backup beside {MACOS_DROP_IN}."), format!("Validate using {MACOS_SSHD} -t -f /etc/ssh/sshd_config and kickstart system/{MACOS_SERVICE}.")] },
    })
}

fn macos_dropin_is_included() -> Result<bool, BootstrapError> {
    let config = fs::read_to_string("/etc/ssh/sshd_config")
        .map_err(|error| BootstrapError::AdapterFailure(error.to_string()))?;
    Ok(config.lines().any(|line| {
        let compact = line.trim().to_ascii_lowercase();
        compact.starts_with("include ") && compact.contains("/etc/ssh/sshd_config.d/")
    }))
}

/// Inspects only the fixed legacy drop-in path after local confirmation. It
/// never reads its contents, changes the legacy file, or treats an arbitrary
/// sshd include as an AixLink asset.
pub fn preflight_legacy_macos_bootstrap(
    locally_confirmed: bool,
) -> Result<LegacyBootstrapPreflight, BootstrapError> {
    if !locally_confirmed {
        return Err(BootstrapError::LocalConfirmationRequired);
    }
    if std::env::consts::OS != "macos" {
        return Err(BootstrapError::ExecutionUnsupported);
    }
    match fs::symlink_metadata(LEGACY_MACOS_DROP_IN) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(LegacyBootstrapPreflight::NoLegacyBootstrap)
        }
        Err(error) => Err(BootstrapError::AdapterFailure(error.to_string())),
        Ok(metadata) if metadata.file_type().is_file() && !metadata.file_type().is_symlink() => {
            Ok(LegacyBootstrapPreflight::LegacyBootstrapRequiresLocalMigration)
        }
        Ok(_) => Err(BootstrapError::AdapterFailure(
            "legacy bootstrap path is not a regular file".into(),
        )),
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), BootstrapError> {
    let parent = path
        .parent()
        .ok_or_else(|| BootstrapError::AdapterFailure("configuration has no parent".into()))?;
    let temp = parent.join(format!(
        ".{}.aixnn-{}.tmp",
        path.file_name().and_then(|v| v.to_str()).unwrap_or("sshd"),
        std::process::id()
    ));
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|e| BootstrapError::AdapterFailure(e.to_string()))?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| BootstrapError::AdapterFailure(e.to_string()))?;
    }
    if let Err(error) = replace_atomic(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn replace_atomic(temp: &Path, path: &Path) -> Result<(), BootstrapError> {
    fs::rename(temp, path).map_err(|error| BootstrapError::AdapterFailure(error.to_string()))
}

#[cfg(target_os = "windows")]
fn replace_atomic(temp: &Path, path: &Path) -> Result<(), BootstrapError> {
    use std::os::windows::ffi::OsStrExt;
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, replacement: *const u16, flags: u32) -> i32;
    }
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    let source: Vec<u16> = temp
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let destination: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // Windows' replace-and-write-through operation provides the required
    // same-volume replacement semantics; std::fs::rename cannot replace an
    // existing destination on Windows.
    if unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(BootstrapError::AdapterFailure(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    Ok(())
}

fn restore_configuration(path: &Path, prior: Option<&[u8]>) -> Result<(), BootstrapError> {
    match prior {
        Some(bytes) => atomic_write(path, bytes),
        None => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(BootstrapError::AdapterFailure(error.to_string())),
        },
    }
}

fn backup_name(path: &Path) -> Result<PathBuf, BootstrapError> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| BootstrapError::AdapterFailure(e.to_string()))?
        .as_secs();
    Ok(path.with_file_name(format!(
        "{}.aixnn-backup-{timestamp}",
        path.file_name()
            .and_then(|v| v.to_str())
            .unwrap_or("sshd_config")
    )))
}

fn execute_macos_at(
    path: &Path,
    expected_sha256: &str,
) -> Result<MacosBootstrapResult, BootstrapError> {
    if !reviewed_config_is_safe(hardened_drop_in()) {
        return Err(BootstrapError::UnsafeConfiguration);
    }
    if expected_sha256 != sha256_hex(hardened_drop_in().as_bytes()) {
        return Err(BootstrapError::PlanChecksumMismatch);
    }
    if !is_root() {
        return Err(BootstrapError::PrivilegePromptRequired);
    }
    if !Path::new(MACOS_SSHD).is_file() || !Path::new(MACOS_LAUNCHCTL).is_file() {
        return Err(BootstrapError::MacosOpenSshUnavailable);
    }
    if !macos_dropin_is_included()? {
        return Err(BootstrapError::MissingCompatibleSshdInclude);
    }
    let parent = path
        .parent()
        .ok_or_else(|| BootstrapError::AdapterFailure("configuration has no parent".into()))?;
    fs::create_dir_all(parent).map_err(|e| BootstrapError::AdapterFailure(e.to_string()))?;
    let previous_file_existed = path.exists();
    let prior = if previous_file_existed {
        Some(fs::read(path).map_err(|e| BootstrapError::AdapterFailure(e.to_string()))?)
    } else {
        None
    };
    let backup = if let Some(prior) = &prior {
        let backup = backup_name(path)?;
        atomic_write(&backup, prior)?;
        Some(backup)
    } else {
        None
    };
    atomic_write(path, hardened_drop_in().as_bytes())?;
    let validation = match command_output(MACOS_SSHD, &["-t", "-f", "/etc/ssh/sshd_config"]) {
        Ok(output) => output,
        Err(error) => {
            restore_configuration(path, prior.as_deref())?;
            return Err(error);
        }
    };
    if !validation.status.success() {
        restore_configuration(path, prior.as_deref())?;
        return Err(BootstrapError::AdapterFailure(
            "sshd configuration validation failed; previous file restored".into(),
        ));
    }
    let kickstart = match command_output(
        MACOS_LAUNCHCTL,
        &["kickstart", "-k", &format!("system/{MACOS_SERVICE}")],
    ) {
        Ok(output) => output,
        Err(error) => {
            restore_configuration(path, prior.as_deref())?;
            return Err(error);
        }
    };
    if !kickstart.status.success() {
        restore_configuration(path, prior.as_deref())?;
        return Err(BootstrapError::AdapterFailure(
            "launchctl kickstart failed; previous file restored".into(),
        ));
    }
    Ok(MacosBootstrapResult { backup_path: backup.map(|value| value.display().to_string()).unwrap_or_default(), previous_file_existed, configuration_path: path.display().to_string(), configuration_sha256: sha256_hex(hardened_drop_in().as_bytes()), audit_summary: "macOS OpenSSH enabled with an aixnn loopback-only, key-only configuration; timestamped backup retained when a prior aixnn file existed.".into() })
}

/// The Tauri boundary only calls this after its exact-grant/local-confirmation
/// checks.  This function also requires local confirmation defensively.
pub fn execute_macos_bootstrap(
    locally_confirmed: bool,
    expected_sha256: &str,
) -> Result<MacosBootstrapResult, BootstrapError> {
    if !locally_confirmed {
        return Err(BootstrapError::LocalConfirmationRequired);
    }
    if std::env::consts::OS != "macos" {
        return Err(BootstrapError::ExecutionUnsupported);
    }
    execute_macos_at(Path::new(MACOS_DROP_IN), expected_sha256)
}

pub fn rollback_macos_bootstrap(
    locally_confirmed: bool,
    backup_path: &str,
    remove_configuration: bool,
) -> Result<String, BootstrapError> {
    if !locally_confirmed {
        return Err(BootstrapError::LocalConfirmationRequired);
    }
    if std::env::consts::OS != "macos" {
        return Err(BootstrapError::ExecutionUnsupported);
    }
    if !is_root() {
        return Err(BootstrapError::PrivilegePromptRequired);
    }
    let current = match fs::read(MACOS_DROP_IN) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(BootstrapError::AdapterFailure(error.to_string())),
    };
    if remove_configuration {
        if !backup_path.is_empty() {
            return Err(BootstrapError::AdapterFailure(
                "new-file rollback cannot include a backup path".into(),
            ));
        }
        restore_configuration(Path::new(MACOS_DROP_IN), None)?;
    } else {
        let backup = Path::new(backup_path);
        if backup.parent() != Some(Path::new("/etc/ssh/sshd_config.d"))
            || !backup
                .file_name()
                .and_then(|v| v.to_str())
                .is_some_and(|v| v.starts_with("90-aixnn.conf.aixnn-backup-"))
        {
            return Err(BootstrapError::AdapterFailure(
                "backup is not an aixnn SSH bootstrap backup".into(),
            ));
        }
        let prior = fs::read(backup).map_err(|e| BootstrapError::AdapterFailure(e.to_string()))?;
        atomic_write(Path::new(MACOS_DROP_IN), &prior)?;
    }
    let validation = command_output(MACOS_SSHD, &["-t", "-f", "/etc/ssh/sshd_config"])?;
    if !validation.status.success() {
        restore_configuration(Path::new(MACOS_DROP_IN), current.as_deref())?;
        return Err(BootstrapError::AdapterFailure(
            "rollback validation failed; original configuration restored".into(),
        ));
    }
    let kickstart = match command_output(
        MACOS_LAUNCHCTL,
        &["kickstart", "-k", &format!("system/{MACOS_SERVICE}")],
    ) {
        Ok(output) => output,
        Err(error) => {
            restore_configuration(Path::new(MACOS_DROP_IN), current.as_deref())?;
            return Err(error);
        }
    };
    if !kickstart.status.success() {
        restore_configuration(Path::new(MACOS_DROP_IN), current.as_deref())?;
        return Err(BootstrapError::AdapterFailure(
            "rollback service restart failed; original configuration restored".into(),
        ));
    }
    Ok("aixnn SSH bootstrap configuration restored from its verified local backup.".into())
}

const LINUX_SSHD: &str = "/usr/sbin/sshd";
const LINUX_SYSTEMCTL: &str = "/bin/systemctl";
const LINUX_APT_GET: &str = "/usr/bin/apt-get";
const LINUX_DNF: &str = "/usr/bin/dnf";
const LINUX_CONFIG: &str = "/etc/ssh/sshd_config";
const LINUX_DROP_IN: &str = "/etc/ssh/sshd_config.d/90-aixnn.conf";
const WINDOWS_SSHD: &str = r"C:\Windows\System32\OpenSSH\sshd.exe";
const WINDOWS_DISM: &str = r"C:\Windows\System32\dism.exe";
const WINDOWS_SC: &str = r"C:\Windows\System32\sc.exe";
const WINDOWS_CONFIG: &str = r"C:\ProgramData\ssh\sshd_config";
const WINDOWS_BACKUP_DIR: &str = r"C:\ProgramData\ssh\aixnn-backups";

fn native_hardened_configuration() -> &'static str {
    "# Managed by aixnn; restore the aixnn backup to roll back.\n\
PasswordAuthentication no\n\
KbdInteractiveAuthentication no\n\
PermitEmptyPasswords no\n\
PermitRootLogin no\n\
AllowTcpForwarding no\n\
X11Forwarding no\n\
MaxAuthTries 3\n\
ListenAddress 127.0.0.1\n"
}

fn native_configuration_is_safe(config: &str) -> bool {
    reviewed_config_is_safe(config)
        && config
            .lines()
            .any(|line| line.trim() == "KbdInteractiveAuthentication no")
        && config
            .lines()
            .any(|line| line.trim() == "ListenAddress 127.0.0.1")
}

fn service_state_from_output(output: std::process::Output) -> Result<String, BootstrapError> {
    if output.status.success() {
        Ok("running".into())
    } else {
        Ok("stopped".into())
    }
}

#[cfg(target_os = "linux")]
fn linux_service_name() -> Result<&'static str, BootstrapError> {
    for service in ["ssh", "sshd"] {
        let output = command_output(
            LINUX_SYSTEMCTL,
            &["show", "-p", "LoadState", "--value", service],
        )?;
        if output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "loaded" {
            return Ok(service);
        }
    }
    // If the server is not installed yet, select only the service shipped by
    // the fixed signed distribution package that will be invoked below.
    linux_package_manager().map(|(_, service)| service)
}

#[cfg(target_os = "linux")]
fn linux_service_state(service: &str) -> Result<String, BootstrapError> {
    let loaded = command_output(
        LINUX_SYSTEMCTL,
        &["show", "-p", "LoadState", "--value", service],
    )?;
    if !loaded.status.success() || String::from_utf8_lossy(&loaded.stdout).trim() != "loaded" {
        return Ok("absent".into());
    }
    service_state_from_output(command_output(
        LINUX_SYSTEMCTL,
        &["is-active", "--quiet", service],
    )?)
}

#[cfg(target_os = "linux")]
fn linux_restore_service_state(service: &str, state: &str) -> Result<(), BootstrapError> {
    if state == "absent" {
        return Ok(());
    }
    let action = if state == "running" { "start" } else { "stop" };
    let output = command_output(LINUX_SYSTEMCTL, &[action, service])?;
    if output.status.success() {
        Ok(())
    } else {
        Err(BootstrapError::AdapterFailure(format!(
            "systemctl {action} {service} failed"
        )))
    }
}

#[cfg(target_os = "linux")]
fn linux_dropin_is_included() -> Result<bool, BootstrapError> {
    let config = fs::read_to_string(LINUX_CONFIG)
        .map_err(|error| BootstrapError::AdapterFailure(error.to_string()))?;
    Ok(config.lines().any(|line| {
        let compact = line.trim().to_ascii_lowercase();
        compact.starts_with("include ") && compact.contains("/etc/ssh/sshd_config.d/")
    }))
}

#[cfg(target_os = "linux")]
fn linux_package_manager() -> Result<(&'static str, &'static str), BootstrapError> {
    if Path::new(LINUX_APT_GET).is_file() {
        Ok((LINUX_APT_GET, "ssh"))
    } else if Path::new(LINUX_DNF).is_file() {
        Ok((LINUX_DNF, "sshd"))
    } else {
        Err(BootstrapError::AdapterFailure(
            "no reviewed APT or DNF package manager is available".into(),
        ))
    }
}

#[cfg(target_os = "linux")]
fn install_linux_openssh_if_needed() -> Result<bool, BootstrapError> {
    if Path::new(LINUX_SSHD).is_file() {
        return Ok(false);
    }
    let (manager, _) = linux_package_manager()?;
    // APT and DNF verify the configured distribution repository signatures.
    // We deliberately never fetch a URL, accept package bytes, or bypass trust.
    let output = command_output(manager, &["install", "-y", "openssh-server"])?;
    if !output.status.success() || !Path::new(LINUX_SSHD).is_file() {
        return Err(BootstrapError::AdapterFailure(
            "the signed distribution OpenSSH installation failed".into(),
        ));
    }
    Ok(true)
}

pub fn plan_linux_bootstrap() -> Result<NativeBootstrapPlan, BootstrapError> {
    #[cfg(not(target_os = "linux"))]
    {
        return Err(BootstrapError::ExecutionUnsupported);
    }
    #[cfg(target_os = "linux")]
    {
        let adapter = adapter_for(&PlatformDetection {
            operating_system: OperatingSystem::Linux,
            architecture: std::env::consts::ARCH.into(),
            package_manager_hint: Some("distribution-package-manager".into()),
            ssh_client_detected: None,
            ssh_server_detected: None,
        })
        .expect("Linux adapter exists");
        if !Path::new(LINUX_SYSTEMCTL).is_file() || !Path::new(LINUX_CONFIG).is_file() {
            return Err(BootstrapError::ReviewedToolsUnavailable);
        }
        if !linux_dropin_is_included()? {
            return Err(BootstrapError::MissingCompatibleSshdInclude);
        }
        let service = linux_service_name()?;
        Ok(NativeBootstrapPlan {
            adapter,
            configuration_path: LINUX_DROP_IN.into(),
            configuration_sha256: sha256_hex(native_hardened_configuration().as_bytes()),
            configuration_preview: native_hardened_configuration().into(),
            sshd_present: Path::new(LINUX_SSHD).is_file(),
            service_name: service.into(),
            service_state: linux_service_state(service)?,
            requires_local_privilege_prompt: !is_root(),
            rollback: RollbackPlan { supported: true, steps: vec!["Restore the timestamped aixnn drop-in backup or remove the new drop-in.".into(), "Restore the recorded systemd SSH service running state.".into(), "The signed distribution package is retained; aixnn never removes system packages automatically.".into()] },
        })
    }
}

pub fn execute_linux_bootstrap(
    locally_confirmed: bool,
    expected_sha256: &str,
) -> Result<NativeBootstrapResult, BootstrapError> {
    if !locally_confirmed {
        return Err(BootstrapError::LocalConfirmationRequired);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = expected_sha256;
        return Err(BootstrapError::ExecutionUnsupported);
    }
    #[cfg(target_os = "linux")]
    {
        if expected_sha256 != sha256_hex(native_hardened_configuration().as_bytes()) {
            return Err(BootstrapError::PlanChecksumMismatch);
        }
        if !native_configuration_is_safe(native_hardened_configuration()) {
            return Err(BootstrapError::UnsafeConfiguration);
        }
        if !is_root() {
            return Err(BootstrapError::PrivilegePromptRequired);
        }
        if !Path::new(LINUX_SYSTEMCTL).is_file()
            || !Path::new(LINUX_CONFIG).is_file()
            || !linux_dropin_is_included()?
        {
            return Err(BootstrapError::MissingCompatibleSshdInclude);
        }
        let package_was_installed = install_linux_openssh_if_needed()?;
        let service = linux_service_name()?;
        let prior_service_state = linux_service_state(service)?;
        let path = Path::new(LINUX_DROP_IN);
        let prior = match fs::read(path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(BootstrapError::AdapterFailure(error.to_string())),
        };
        let backup = if let Some(bytes) = &prior {
            let backup = backup_name(path)?;
            atomic_write(&backup, bytes)?;
            backup
        } else {
            PathBuf::new()
        };
        let parent = path
            .parent()
            .ok_or_else(|| BootstrapError::AdapterFailure("configuration has no parent".into()))?;
        fs::create_dir_all(parent)
            .map_err(|error| BootstrapError::AdapterFailure(error.to_string()))?;
        atomic_write(path, native_hardened_configuration().as_bytes())?;
        let validation = command_output(LINUX_SSHD, &["-t", "-f", LINUX_CONFIG])?;
        if !validation.status.success() {
            restore_configuration(path, prior.as_deref())?;
            return Err(BootstrapError::AdapterFailure(
                "sshd validation failed; previous configuration restored".into(),
            ));
        }
        if let Err(error) = linux_restore_service_state(service, "running") {
            restore_configuration(path, prior.as_deref())?;
            let _ = linux_restore_service_state(service, &prior_service_state);
            return Err(error);
        }
        Ok(NativeBootstrapResult { platform: OperatingSystem::Linux, backup_path: backup.display().to_string(), previous_file_existed: prior.is_some(), package_was_installed, prior_service_state, configuration_path: LINUX_DROP_IN.into(), configuration_sha256: expected_sha256.into(), audit_summary: "Linux OpenSSH configured key-only and loopback-only through the reviewed distribution package manager and fixed systemd adapter.".into() })
    }
}

pub fn rollback_linux_bootstrap(
    locally_confirmed: bool,
    backup_path: &str,
    remove_configuration: bool,
    prior_service_state: &str,
) -> Result<String, BootstrapError> {
    if !locally_confirmed {
        return Err(BootstrapError::LocalConfirmationRequired);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (backup_path, remove_configuration, prior_service_state);
        return Err(BootstrapError::ExecutionUnsupported);
    }
    #[cfg(target_os = "linux")]
    {
        if !is_root() {
            return Err(BootstrapError::PrivilegePromptRequired);
        }
        let path = Path::new(LINUX_DROP_IN);
        let current = fs::read(path).ok();
        if remove_configuration {
            if !backup_path.is_empty() {
                return Err(BootstrapError::AdapterFailure(
                    "new configuration rollback cannot include a backup path".into(),
                ));
            }
            restore_configuration(path, None)?;
        } else {
            let backup = Path::new(backup_path);
            if backup.parent() != Some(Path::new("/etc/ssh/sshd_config.d"))
                || !backup
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("90-aixnn.conf.aixnn-backup-"))
            {
                return Err(BootstrapError::AdapterFailure(
                    "backup is not an aixnn Linux SSH bootstrap backup".into(),
                ));
            }
            atomic_write(
                path,
                &fs::read(backup)
                    .map_err(|error| BootstrapError::AdapterFailure(error.to_string()))?,
            )?;
        }
        let validation = command_output(LINUX_SSHD, &["-t", "-f", LINUX_CONFIG])?;
        if !validation.status.success() {
            restore_configuration(path, current.as_deref())?;
            return Err(BootstrapError::AdapterFailure(
                "rollback validation failed; current configuration restored".into(),
            ));
        }
        let service = linux_service_name()?;
        if let Err(error) = linux_restore_service_state(service, prior_service_state) {
            restore_configuration(path, current.as_deref())?;
            return Err(error);
        }
        Ok("aixnn Linux SSH bootstrap configuration and recorded service state restored; signed system package retained.".into())
    }
}

#[cfg(target_os = "windows")]
fn windows_service_state() -> Result<String, BootstrapError> {
    let output = command_output(WINDOWS_SC, &["query", "sshd"])?;
    if !output.status.success() {
        return Ok("absent".into());
    }
    let stdout = String::from_utf8_lossy(&output.stdout).to_ascii_uppercase();
    Ok(if stdout.contains("RUNNING") {
        "running"
    } else {
        "stopped"
    }
    .into())
}

#[cfg(target_os = "windows")]
fn windows_restore_service_state(state: &str) -> Result<(), BootstrapError> {
    if state == "absent" {
        return Ok(());
    }
    let action = if state == "running" { "start" } else { "stop" };
    let output = command_output(WINDOWS_SC, &[action, "sshd"])?;
    if output.status.success() {
        Ok(())
    } else {
        Err(BootstrapError::AdapterFailure(format!(
            "sc.exe {action} sshd failed"
        )))
    }
}

#[cfg(target_os = "windows")]
fn install_windows_openssh_if_needed() -> Result<bool, BootstrapError> {
    if Path::new(WINDOWS_SSHD).is_file() {
        return Ok(false);
    }
    if !Path::new(WINDOWS_DISM).is_file() {
        return Err(BootstrapError::ReviewedToolsUnavailable);
    }
    // DISM activates only the inbox Microsoft OpenSSH Server capability. Windows
    // component servicing validates the Microsoft package trust chain; aixnn
    // cannot receive an installer path, URL, or package payload.
    let output = command_output(
        WINDOWS_DISM,
        &[
            "/Online",
            "/Add-Capability",
            "/CapabilityName:OpenSSH.Server~~~~0.0.1.0",
            "/NoRestart",
        ],
    )?;
    if !output.status.success() || !Path::new(WINDOWS_SSHD).is_file() {
        return Err(BootstrapError::AdapterFailure(
            "Windows OpenSSH Capability installation failed".into(),
        ));
    }
    Ok(true)
}

#[cfg(target_os = "windows")]
fn windows_validate_configuration() -> Result<(), BootstrapError> {
    let output = command_output(WINDOWS_SSHD, &["-t", "-f", WINDOWS_CONFIG])?;
    if output.status.success() {
        Ok(())
    } else {
        Err(BootstrapError::AdapterFailure(
            "Windows sshd configuration validation failed".into(),
        ))
    }
}

pub fn plan_windows_bootstrap() -> Result<NativeBootstrapPlan, BootstrapError> {
    #[cfg(not(target_os = "windows"))]
    {
        return Err(BootstrapError::ExecutionUnsupported);
    }
    #[cfg(target_os = "windows")]
    {
        let adapter = adapter_for(&PlatformDetection {
            operating_system: OperatingSystem::Windows,
            architecture: std::env::consts::ARCH.into(),
            package_manager_hint: Some("windows-optional-feature".into()),
            ssh_client_detected: None,
            ssh_server_detected: None,
        })
        .expect("Windows adapter exists");
        Ok(NativeBootstrapPlan {
            adapter,
            configuration_path: WINDOWS_CONFIG.into(),
            configuration_sha256: sha256_hex(native_hardened_configuration().as_bytes()),
            configuration_preview: native_hardened_configuration().into(),
            sshd_present: Path::new(WINDOWS_SSHD).is_file(),
            service_name: "sshd".into(),
            service_state: windows_service_state()?,
            requires_local_privilege_prompt: true,
            rollback: RollbackPlan { supported: true, steps: vec!["Restore the timestamped aixnn sshd_config backup or remove the new configuration.".into(), "Restore the recorded sshd service running state.".into(), "The Microsoft OpenSSH Capability is retained; aixnn never removes Windows features automatically.".into()] },
        })
    }
}

pub fn execute_windows_bootstrap(
    locally_confirmed: bool,
    expected_sha256: &str,
) -> Result<NativeBootstrapResult, BootstrapError> {
    if !locally_confirmed {
        return Err(BootstrapError::LocalConfirmationRequired);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = expected_sha256;
        return Err(BootstrapError::ExecutionUnsupported);
    }
    #[cfg(target_os = "windows")]
    {
        if expected_sha256 != sha256_hex(native_hardened_configuration().as_bytes()) {
            return Err(BootstrapError::PlanChecksumMismatch);
        }
        if !native_configuration_is_safe(native_hardened_configuration()) {
            return Err(BootstrapError::UnsafeConfiguration);
        }
        // DISM and service writes show the native UAC/admin denial; aixnn does
        // not invoke an elevation helper or accept a WebView-controlled command.
        let package_was_installed = install_windows_openssh_if_needed()?;
        let prior_service_state = windows_service_state()?;
        let path = Path::new(WINDOWS_CONFIG);
        let prior = match fs::read(path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(BootstrapError::AdapterFailure(error.to_string())),
        };
        let backup = if let Some(bytes) = &prior {
            let backup_directory = Path::new(WINDOWS_BACKUP_DIR);
            fs::create_dir_all(backup_directory)
                .map_err(|error| BootstrapError::AdapterFailure(error.to_string()))?;
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|error| BootstrapError::AdapterFailure(error.to_string()))?
                .as_secs();
            let backup = backup_directory.join(format!("sshd_config.aixnn-backup-{timestamp}"));
            atomic_write(&backup, bytes)?;
            backup
        } else {
            PathBuf::new()
        };
        let parent = path
            .parent()
            .ok_or_else(|| BootstrapError::AdapterFailure("configuration has no parent".into()))?;
        fs::create_dir_all(parent)
            .map_err(|error| BootstrapError::AdapterFailure(error.to_string()))?;
        atomic_write(path, native_hardened_configuration().as_bytes())?;
        if let Err(error) = windows_validate_configuration() {
            restore_configuration(path, prior.as_deref())?;
            return Err(error);
        }
        if let Err(error) = windows_restore_service_state("running") {
            restore_configuration(path, prior.as_deref())?;
            let _ = windows_restore_service_state(&prior_service_state);
            return Err(error);
        }
        Ok(NativeBootstrapResult { platform: OperatingSystem::Windows, backup_path: backup.display().to_string(), previous_file_existed: prior.is_some(), package_was_installed, prior_service_state, configuration_path: WINDOWS_CONFIG.into(), configuration_sha256: expected_sha256.into(), audit_summary: "Windows OpenSSH configured key-only and loopback-only through the Microsoft Optional Feature and fixed Windows service adapter.".into() })
    }
}

pub fn rollback_windows_bootstrap(
    locally_confirmed: bool,
    backup_path: &str,
    remove_configuration: bool,
    prior_service_state: &str,
) -> Result<String, BootstrapError> {
    if !locally_confirmed {
        return Err(BootstrapError::LocalConfirmationRequired);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (backup_path, remove_configuration, prior_service_state);
        return Err(BootstrapError::ExecutionUnsupported);
    }
    #[cfg(target_os = "windows")]
    {
        let path = Path::new(WINDOWS_CONFIG);
        let current = fs::read(path).ok();
        if remove_configuration {
            if !backup_path.is_empty() {
                return Err(BootstrapError::AdapterFailure(
                    "new configuration rollback cannot include a backup path".into(),
                ));
            }
            restore_configuration(path, None)?;
        } else {
            let backup = Path::new(backup_path);
            if backup.parent() != Some(Path::new(WINDOWS_BACKUP_DIR))
                || !backup
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("sshd_config.aixnn-backup-"))
            {
                return Err(BootstrapError::AdapterFailure(
                    "backup is not an aixnn Windows SSH bootstrap backup".into(),
                ));
            }
            atomic_write(
                path,
                &fs::read(backup)
                    .map_err(|error| BootstrapError::AdapterFailure(error.to_string()))?,
            )?;
        }
        if let Err(error) = windows_validate_configuration() {
            restore_configuration(path, current.as_deref())?;
            return Err(error);
        }
        if let Err(error) = windows_restore_service_state(prior_service_state) {
            restore_configuration(path, current.as_deref())?;
            return Err(error);
        }
        Ok("aixnn Windows SSH bootstrap configuration and recorded service state restored; Microsoft OpenSSH Capability retained.".into())
    }
}

/// Produces a plan after the caller has already checked the exact grant, or
/// collected a target-side local confirmation. `authorized` is explicit to
/// keep this pure function testable and prevent accidental plan issuance.
pub fn plan_bootstrap(
    platform: PlatformDetection,
    authorized: bool,
) -> Result<SshBootstrapPlan, BootstrapError> {
    if !authorized {
        return Err(BootstrapError::AuthorizationRequired);
    }
    let adapter = adapter_for(&platform);
    if adapter.is_none() {
        return Ok(SshBootstrapPlan {
            kind: BootstrapPlanKind::UnsupportedOsException,
            detection: platform,
            adapter: None,
            authorization: "Explicit authorization verified; no supported adapter is available.".into(),
            requires_local_privilege_prompt: false,
            configuration: None,
            rollback: RollbackPlan { supported: false, steps: vec![] },
            actions_are_not_executed: true,
            manual_prerequisites: vec![
                "Install a vendor-supported OpenSSH server using the OS administrator's documented process.".into(),
                "Retain password authentication disabled and root direct login prohibited.".into(),
                "Return to aixnn for a new reviewed plan after supported platform evidence is available.".into(),
            ],
        });
    }
    Ok(SshBootstrapPlan {
        kind: BootstrapPlanKind::ReadyForReview,
        detection: platform,
        adapter,
        authorization: "Explicit ssh.bootstrap authorization verified.".into(),
        requires_local_privilege_prompt: true,
        configuration: Some(constrained_sshd_config()),
        rollback: RollbackPlan {
            supported: true,
            steps: vec![
                "Restore the pre-change OS-managed SSH service configuration backup.".into(),
                "Restore the prior service enablement state recorded by the executor.".into(),
                "Re-validate SSH daemon configuration before marking rollback complete.".into(),
            ],
        },
        actions_are_not_executed: true,
        manual_prerequisites: vec![
            "A target-side local privilege prompt is required before any later execution.".into(),
            "Review package source, version, checksum, signature status, impact, and rollback plan.".into(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn supported() -> PlatformDetection {
        PlatformDetection {
            operating_system: OperatingSystem::Linux,
            architecture: "x86_64".into(),
            package_manager_hint: Some("apt".into()),
            ssh_client_detected: Some(true),
            ssh_server_detected: Some(false),
        }
    }
    #[test]
    fn planning_without_authorization_is_refused() {
        assert_eq!(
            plan_bootstrap(supported(), false),
            Err(BootstrapError::AuthorizationRequired)
        );
    }
    #[test]
    fn unsupported_os_is_an_exception_path_not_a_command() {
        let plan = plan_bootstrap(
            PlatformDetection {
                operating_system: OperatingSystem::Unsupported,
                architecture: "mips".into(),
                package_manager_hint: None,
                ssh_client_detected: None,
                ssh_server_detected: None,
            },
            true,
        )
        .unwrap();
        assert_eq!(plan.kind, BootstrapPlanKind::UnsupportedOsException);
        assert!(plan.adapter.is_none());
        assert!(plan.actions_are_not_executed);
        assert!(!plan.manual_prerequisites.is_empty());
    }
    #[test]
    fn configuration_never_allows_root_or_password_login() {
        let plan = plan_bootstrap(supported(), true).unwrap();
        let directives = &plan.configuration.unwrap().constrained_directives;
        assert!(directives.contains(&"PasswordAuthentication no".into()));
        assert!(directives.contains(&"PermitRootLogin no".into()));
        assert!(!directives.iter().any(|line| line.contains(" yes")));
    }
    #[test]
    fn validates_package_and_signature_checksums() {
        let package = b"signed package";
        let signature = b"detached signature";
        let metadata = PackageIntegrityMetadata {
            source_url: "https://packages.example.test/openssh.pkg".into(),
            sha256: sha256_hex(package),
            signature: Some(DetachedSignatureMetadata {
                format: "openpgp".into(),
                signer_fingerprint: "ABCD 1234".into(),
                signature_sha256: sha256_hex(signature),
            }),
        };
        let result = verify_package_metadata(package, &metadata, Some(signature)).unwrap();
        assert!(result.sha256_verified && result.signature_metadata_verified);
        assert_eq!(
            verify_package_metadata(b"altered", &metadata, Some(signature)),
            Err(BootstrapError::ChecksumMismatch)
        );
    }
    #[test]
    fn macos_adapter_config_is_loopback_only_and_never_weakens_authentication() {
        let config = hardened_drop_in();
        assert!(reviewed_config_is_safe(config));
        assert!(config.contains("ListenAddress 127.0.0.1"));
        assert!(config.contains("PasswordAuthentication no"));
        assert!(config.contains("PermitRootLogin no"));
        assert!(!config.contains("Authentication yes"));
    }
    #[test]
    fn execution_demands_target_confirmation_before_platform_or_privilege_checks() {
        assert_eq!(
            execute_macos_bootstrap(false, &sha256_hex(hardened_drop_in().as_bytes())),
            Err(BootstrapError::LocalConfirmationRequired)
        );
        assert_eq!(
            execute_linux_bootstrap(
                false,
                &sha256_hex(native_hardened_configuration().as_bytes())
            ),
            Err(BootstrapError::LocalConfirmationRequired)
        );
        assert_eq!(
            execute_windows_bootstrap(
                false,
                &sha256_hex(native_hardened_configuration().as_bytes())
            ),
            Err(BootstrapError::LocalConfirmationRequired)
        );
    }

    #[test]
    fn native_adapters_are_fixed_vendor_trust_paths() {
        for operating_system in [OperatingSystem::Linux, OperatingSystem::Windows] {
            let adapter = adapter_for(&PlatformDetection {
                operating_system,
                architecture: "x86_64".into(),
                package_manager_hint: None,
                ssh_client_detected: None,
                ssh_server_detected: None,
            })
            .unwrap();
            assert!(adapter.execution_supported);
            assert!(adapter.requires_local_privilege_prompt);
            assert!(!adapter.package_source.contains("http"));
            assert!(adapter.package_verification.contains("arbitrary"));
        }
        assert!(native_configuration_is_safe(native_hardened_configuration()));
    }

    #[test]
    fn native_execution_rejects_an_unreviewed_plan_before_touching_host_state() {
        #[cfg(target_os = "linux")]
        assert_eq!(
            execute_linux_bootstrap(true, "not-a-reviewed-checksum"),
            Err(BootstrapError::PlanChecksumMismatch)
        );
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            execute_linux_bootstrap(true, "not-a-reviewed-checksum"),
            Err(BootstrapError::ExecutionUnsupported)
        );

        #[cfg(target_os = "windows")]
        assert_eq!(
            execute_windows_bootstrap(true, "not-a-reviewed-checksum"),
            Err(BootstrapError::PlanChecksumMismatch)
        );
        #[cfg(not(target_os = "windows"))]
        assert_eq!(
            execute_windows_bootstrap(true, "not-a-reviewed-checksum"),
            Err(BootstrapError::ExecutionUnsupported)
        );
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    #[test]
    fn execution_is_explicitly_unsupported_on_foreign_non_macos_hosts() {
        assert_eq!(
            execute_macos_bootstrap(true, &sha256_hex(hardened_drop_in().as_bytes())),
            Err(BootstrapError::ExecutionUnsupported)
        );
        assert_eq!(
            plan_windows_bootstrap(),
            Err(BootstrapError::ExecutionUnsupported)
        );
        assert_eq!(
            execute_windows_bootstrap(
                true,
                &sha256_hex(native_hardened_configuration().as_bytes())
            ),
            Err(BootstrapError::ExecutionUnsupported)
        );
        assert_eq!(
            rollback_windows_bootstrap(true, "", true, "stopped"),
            Err(BootstrapError::ExecutionUnsupported)
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn macos_execution_is_explicitly_unsupported_on_windows() {
        assert_eq!(
            execute_macos_bootstrap(true, &sha256_hex(hardened_drop_in().as_bytes())),
            Err(BootstrapError::ExecutionUnsupported)
        );
    }
}
