//! Explicit local configuration generation.  This module never discovers or
//! reads `~/.ssh`; callers must supply an exact path, and preview is pure.
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const START: &str = "# >>> aixnn managed: ";
const END: &str = "# <<< aixnn managed: ";
const LEGACY_START: &str = "# >>> AixLink managed: ";
const LEGACY_END: &str = "# <<< AixLink managed: ";

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
pub struct SshManagedProfile {
    pub profile_id: String,
    pub alias: String,
    pub host_name: String,
    pub user: String,
    pub port: Option<u16>,
    pub identity_file: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SshPreview {
    pub profile_id: String,
    pub alias: String,
    pub action: String,
    pub managed_block: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacySshConfigPreflight {
    NoLegacyManagedBlock,
    LegacyManagedBlockRequiresLocalMigration,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LocalConfigError {
    #[error("configuration contains sensitive content")]
    SensitiveContent,
    #[error("invalid local configuration field")]
    InvalidField,
    #[error("SSH alias is already used outside this aixnn profile")]
    AliasConflict,
    #[error("managed block markers are malformed")]
    MalformedBlock,
    #[error("local confirmation is required before writing SSH configuration")]
    LocalConfirmationRequired,
    #[error("legacy SSH configuration migration requires local confirmation")]
    LegacyMigrationRequiresConfirmation,
    #[error("legacy SSH managed block contains an unsupported Include directive")]
    LegacyManagedBlockUnsupported,
    #[error("filesystem operation failed")]
    Io,
}

/// Inspects only the exact marker-delimited legacy block for this profile.
/// It performs no file discovery or write, and never accepts arbitrary legacy
/// SSH content as aixnn-managed data.
pub fn preflight_legacy_ssh_config(
    existing: &str,
    profile: &SshManagedProfile,
) -> Result<LegacySshConfigPreflight, LocalConfigError> {
    reject_sensitive(existing)?;
    validate_profile(profile)?;
    let (_, found) = remove_profile_block(existing, &profile.profile_id, LEGACY_START, LEGACY_END)?;
    if found {
        reject_legacy_include(existing, &profile.profile_id)?;
        Ok(LegacySshConfigPreflight::LegacyManagedBlockRequiresLocalMigration)
    } else {
        Ok(LegacySshConfigPreflight::NoLegacyManagedBlock)
    }
}

pub fn preview_ssh_config(
    existing: &str,
    profile: &SshManagedProfile,
) -> Result<SshPreview, LocalConfigError> {
    reject_sensitive(existing)?;
    validate_profile(profile)?;
    let (without_current_block, current_block_found) =
        remove_profile_block(existing, &profile.profile_id, START, END)?;
    if current_block_found {
        if host_alias_exists(&without_current_block, &profile.alias) {
            return Err(LocalConfigError::AliasConflict);
        }
        return Ok(SshPreview {
            profile_id: profile.profile_id.clone(),
            alias: profile.alias.clone(),
            action: "update".into(),
            managed_block: render_block(profile),
        });
    }

    let (without_legacy_block, legacy_block_found) =
        remove_profile_block(existing, &profile.profile_id, LEGACY_START, LEGACY_END)?;
    if legacy_block_found {
        reject_legacy_include(existing, &profile.profile_id)?;
        if host_alias_exists(&without_legacy_block, &profile.alias) {
            return Err(LocalConfigError::AliasConflict);
        }
        return Ok(SshPreview {
            profile_id: profile.profile_id.clone(),
            alias: profile.alias.clone(),
            action: "legacy_migration_requires_confirmation".into(),
            managed_block: render_block(profile),
        });
    }
    if host_alias_exists(existing, &profile.alias) {
        return Err(LocalConfigError::AliasConflict);
    }
    Ok(SshPreview {
        profile_id: profile.profile_id.clone(),
        alias: profile.alias.clone(),
        action: "create".into(),
        managed_block: render_block(profile),
    })
}

/// This compatibility entry point no longer writes configuration because it
/// cannot carry an endpoint-local confirmation. The command layer must use
/// `apply_ssh_config_confirmed` after collecting that confirmation.
pub fn apply_ssh_config(_: &Path, _: &SshManagedProfile) -> Result<SshPreview, LocalConfigError> {
    Err(LocalConfigError::LocalConfirmationRequired)
}

/// Applies only a single named aixnn block after endpoint-local confirmation.
/// The caller chooses the exact path; there is intentionally no default
/// `~/.ssh/config` lookup. A recognized legacy block requires the separate,
/// explicitly confirmed migration function below.
pub fn apply_ssh_config_confirmed(
    path: &Path,
    profile: &SshManagedProfile,
    locally_confirmed: bool,
) -> Result<SshPreview, LocalConfigError> {
    if !locally_confirmed {
        return Err(LocalConfigError::LocalConfirmationRequired);
    }
    let existing = read_config(path)?;
    let preview = preview_ssh_config(&existing, profile)?;
    if preview.action == "legacy_migration_requires_confirmation" {
        return Err(LocalConfigError::LegacyMigrationRequiresConfirmation);
    }
    let (base, _) = remove_profile_block(&existing, &profile.profile_id, START, END)?;
    write_updated_config(path, &existing, &base, &preview)?;
    Ok(preview)
}

/// Migrates exactly one marker-delimited AixLink block after an explicit local
/// confirmation. It does not discover SSH paths, edit unmanaged blocks, or
/// remove legacy backups; the original file is retained as an aixnn backup.
pub fn migrate_legacy_ssh_config(
    path: &Path,
    profile: &SshManagedProfile,
    locally_confirmed: bool,
) -> Result<SshPreview, LocalConfigError> {
    if !locally_confirmed {
        return Err(LocalConfigError::LegacyMigrationRequiresConfirmation);
    }
    let existing = read_config(path)?;
    let preview = preview_ssh_config(&existing, profile)?;
    if preview.action != "legacy_migration_requires_confirmation" {
        return Err(LocalConfigError::AliasConflict);
    }
    let (base, legacy_found) =
        remove_profile_block(&existing, &profile.profile_id, LEGACY_START, LEGACY_END)?;
    if !legacy_found {
        return Err(LocalConfigError::MalformedBlock);
    }
    write_updated_config(path, &existing, &base, &preview)?;
    Ok(preview)
}

pub fn render_mcp_stdio_config(profile_id: &str) -> Result<String, LocalConfigError> {
    if !safe_token(profile_id, 1, 80) {
        return Err(LocalConfigError::InvalidField);
    }
    // Values are fixed local launcher arguments, never URLs, tokens, or key data.
    serde_json::to_string_pretty(&serde_json::json!({"mcpServers": {profile_id: {"command": "aixnn", "args": ["mcp", "serve", "--profile", profile_id]}}})).map_err(|_| LocalConfigError::Io)
}

fn validate_profile(profile: &SshManagedProfile) -> Result<(), LocalConfigError> {
    if !safe_token(&profile.profile_id, 1, 80)
        || !safe_token(&profile.alias, 1, 64)
        || !safe_host(&profile.host_name)
        || !safe_user(&profile.user)
        || profile
            .identity_file
            .as_deref()
            .is_some_and(contains_sensitive)
    {
        return Err(
            if profile
                .identity_file
                .as_deref()
                .is_some_and(contains_sensitive)
            {
                LocalConfigError::SensitiveContent
            } else {
                LocalConfigError::InvalidField
            },
        );
    }
    Ok(())
}
fn safe_token(value: &str, min: usize, max: usize) -> bool {
    value.len() >= min
        && value.len() <= max
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}
fn safe_host(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
}
fn safe_user(value: &str) -> bool {
    safe_token(value, 1, 80)
}
fn contains_sensitive(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    [
        "private key",
        "passphrase",
        "password",
        "authorization:",
        "bearer ",
        "secret",
        "token=",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}
fn reject_sensitive(value: &str) -> Result<(), LocalConfigError> {
    if contains_sensitive(value) {
        Err(LocalConfigError::SensitiveContent)
    } else {
        Ok(())
    }
}
fn render_block(p: &SshManagedProfile) -> String {
    let mut output = format!(
        "{START}{} >>>\nHost {}\n  HostName {}\n  User {}\n",
        p.profile_id, p.alias, p.host_name, p.user
    );
    if let Some(port) = p.port {
        output.push_str(&format!("  Port {port}\n"));
    }
    if let Some(identity) = &p.identity_file {
        output.push_str(&format!("  IdentityFile {identity}\n"));
    }
    output.push_str(&format!("{END}{} <<<", p.profile_id));
    output
}
fn profile_block_range(
    existing: &str,
    profile_id: &str,
    start_marker: &str,
    end_marker: &str,
) -> Result<Option<(usize, usize)>, LocalConfigError> {
    let start = format!("{start_marker}{profile_id} >>>");
    let end = format!("{end_marker}{profile_id} <<<");
    let mut start_at = None;
    let mut end_at = None;
    let mut offset = 0;
    for line in existing.split_inclusive('\n') {
        let line_without_ending = line.trim_end_matches(['\r', '\n']);
        if line_without_ending == start {
            if start_at.replace(offset).is_some() || end_at.is_some() {
                return Err(LocalConfigError::MalformedBlock);
            }
        } else if line_without_ending == end
            && (start_at.is_none() || end_at.replace(offset + line_without_ending.len()).is_some())
        {
            return Err(LocalConfigError::MalformedBlock);
        }
        offset += line.len();
    }
    match (start_at, end_at) {
        (None, None) => Ok(None),
        (Some(begin), Some(finish)) => Ok(Some((begin, finish))),
        _ => Err(LocalConfigError::MalformedBlock),
    }
}

fn remove_profile_block(
    existing: &str,
    profile_id: &str,
    start_marker: &str,
    end_marker: &str,
) -> Result<(String, bool), LocalConfigError> {
    let Some((begin, finish)) =
        profile_block_range(existing, profile_id, start_marker, end_marker)?
    else {
        return Ok((existing.to_owned(), false));
    };
    let mut result = String::with_capacity(existing.len());
    result.push_str(&existing[..begin]);
    result.push_str(&existing[finish..]);
    Ok((result, true))
}

fn reject_legacy_include(existing: &str, profile_id: &str) -> Result<(), LocalConfigError> {
    let Some((begin, finish)) =
        profile_block_range(existing, profile_id, LEGACY_START, LEGACY_END)?
    else {
        return Err(LocalConfigError::MalformedBlock);
    };
    if existing[begin..finish].lines().any(|line| {
        line.split_whitespace()
            .next()
            .is_some_and(|directive| directive.eq_ignore_ascii_case("Include"))
    }) {
        return Err(LocalConfigError::LegacyManagedBlockUnsupported);
    }
    Ok(())
}

fn read_config(path: &Path) -> Result<String, LocalConfigError> {
    match fs::read_to_string(path) {
        Ok(value) => Ok(value),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(_) => Err(LocalConfigError::Io),
    }
}

fn write_updated_config(
    path: &Path,
    existing: &str,
    base: &str,
    preview: &SshPreview,
) -> Result<(), LocalConfigError> {
    let mut updated = base.trim_end().to_owned();
    if !updated.is_empty() {
        updated.push_str("\n\n");
    }
    updated.push_str(&preview.managed_block);
    updated.push('\n');
    if path.exists() {
        secure_backup(path)?;
    }
    atomic_write(path, updated.as_bytes())?;
    if fs::read_to_string(path).ok().as_deref() == Some(updated.as_str()) {
        return Ok(());
    }
    if existing.is_empty() {
        fs::remove_file(path).map_err(|_| LocalConfigError::Io)?;
    } else {
        atomic_write(path, existing.as_bytes())?;
    }
    Err(LocalConfigError::Io)
}
fn host_alias_exists(config: &str, alias: &str) -> bool {
    config
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next()?.eq_ignore_ascii_case("Host")).then_some(fields)
        })
        .flatten()
        .any(|candidate| candidate == alias)
}
fn secure_backup(path: &Path) -> Result<(), LocalConfigError> {
    let backup = backup_path(path);
    if backup.exists() {
        return Err(LocalConfigError::Io);
    }
    fs::copy(path, &backup).map_err(|_| LocalConfigError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&backup, fs::Permissions::from_mode(0o600))
            .map_err(|_| LocalConfigError::Io)?;
    }
    Ok(())
}
fn backup_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.aixnn.bak", path.display()))
}
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), LocalConfigError> {
    let parent = path.parent().ok_or(LocalConfigError::Io)?;
    fs::create_dir_all(parent).map_err(|_| LocalConfigError::Io)?;
    let temporary = parent.join(format!(
        ".aixnn-{}-{}.tmp",
        std::process::id(),
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("config")
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|_| LocalConfigError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| LocalConfigError::Io)?;
    }
    if file.write_all(bytes).is_err() || file.sync_all().is_err() {
        let _ = fs::remove_file(&temporary);
        return Err(LocalConfigError::Io);
    }
    fs::rename(&temporary, path).map_err(|_| LocalConfigError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn profile() -> SshManagedProfile {
        SshManagedProfile {
            profile_id: "dev-1".into(),
            alias: "aix-dev".into(),
            host_name: "127.0.0.1".into(),
            user: "dev".into(),
            port: Some(2222),
            identity_file: None,
        }
    }
    #[test]
    fn preview_updates_only_its_block() {
        let input = "Host keep\n  HostName example\n# >>> aixnn managed: dev-1 >>>\nHost aix-dev\n  HostName old\n# <<< aixnn managed: dev-1 <<<\n";
        let output = preview_ssh_config(input, &profile()).unwrap();
        assert_eq!(output.action, "update");
        assert!(output.managed_block.contains("127.0.0.1"));
        assert!(input.contains("Host keep"));
    }
    #[test]
    fn marker_text_inside_unmanaged_content_is_not_a_managed_block() {
        let input = "# note: # >>> AixLink managed: dev-1 >>>\nHost keep\n";
        assert_eq!(
            preflight_legacy_ssh_config(input, &profile()),
            Ok(LegacySshConfigPreflight::NoLegacyManagedBlock)
        );
        assert_eq!(
            preview_ssh_config(input, &profile()).unwrap().action,
            "create"
        );
    }

    #[test]
    fn legacy_block_requires_confirmation_and_preserves_unmanaged_include() {
        let input = "Include ~/.ssh/work.conf\n# >>> AixLink managed: dev-1 >>>\nHost aix-dev\n  HostName old\n# <<< AixLink managed: dev-1 <<<\n";
        assert_eq!(
            preflight_legacy_ssh_config(input, &profile()),
            Ok(LegacySshConfigPreflight::LegacyManagedBlockRequiresLocalMigration)
        );
        let preview = preview_ssh_config(input, &profile()).unwrap();
        assert_eq!(preview.action, "legacy_migration_requires_confirmation");
        assert!(input.contains("Include ~/.ssh/work.conf"));
        assert_eq!(
            migrate_legacy_ssh_config(
                Path::new("/path-not-used-without-confirmation"),
                &profile(),
                false,
            ),
            Err(LocalConfigError::LegacyMigrationRequiresConfirmation)
        );
    }
    #[test]
    fn legacy_block_with_include_is_not_migrated() {
        let input = "# >>> AixLink managed: dev-1 >>>\nInclude ~/.ssh/unknown.conf\n# <<< AixLink managed: dev-1 <<<\n";
        assert_eq!(
            preview_ssh_config(input, &profile()),
            Err(LocalConfigError::LegacyManagedBlockUnsupported)
        );
    }
    #[test]
    fn alias_conflict_and_secrets_are_rejected() {
        assert_eq!(
            preview_ssh_config("Host aix-dev\n", &profile()),
            Err(LocalConfigError::AliasConflict)
        );
        assert_eq!(
            preview_ssh_config("# PRIVATE KEY\n", &profile()),
            Err(LocalConfigError::SensitiveContent)
        );
    }
    #[test]
    fn apply_makes_backup_and_preserves_unmanaged_content() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "aixlink-config-test-{}-{unique}",
            std::process::id()
        ));
        let path = dir.join("config");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&path, "Host keep\n").unwrap();
        assert_eq!(
            apply_ssh_config(&path, &profile()),
            Err(LocalConfigError::LocalConfirmationRequired)
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "Host keep\n");
        apply_ssh_config_confirmed(&path, &profile(), true).unwrap();
        let final_text = fs::read_to_string(&path).unwrap();
        assert!(final_text.contains("Host keep"));
        assert!(final_text.contains("Host aix-dev"));
        assert_eq!(
            fs::read_to_string(backup_path(&path)).unwrap(),
            "Host keep\n"
        );
        let _ = fs::remove_dir_all(dir);
    }
    #[test]
    fn mcp_json_never_contains_secret_or_network_endpoint() {
        let config = render_mcp_stdio_config("diagnostics").unwrap();
        assert!(config.contains("\"command\": \"aixnn\""));
        assert!(!contains_sensitive(&config));
        assert!(!config.contains("http"));
    }
}
