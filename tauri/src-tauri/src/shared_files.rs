//! Endpoint-owned shared directory, exposed only after a local file permission.
use crate::ssh_session::{OperationStatus, SftpOperation, SftpResult};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::OnceLock,
};
const LIMIT: usize = 192 * 1024;

static MOBILE_APP_DATA_DIR: OnceLock<PathBuf> = OnceLock::new();
static MOBILE_DOCUMENT_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Registers the Android/iOS app-private data directory (and iOS Documents dir) early
/// during Tauri setup so file RPC and embedded SSH fallback home directories resolve
/// reliably inside mobile app sandboxes.
pub(crate) fn set_mobile_shared_dirs(app_data_dir: PathBuf, document_dir: Option<PathBuf>) {
    let _ = MOBILE_APP_DATA_DIR.set(app_data_dir);
    if let Some(doc_dir) = document_dir {
        let _ = MOBILE_DOCUMENT_DIR.set(doc_dir);
    }
}

/// Verifies both directory readability and write permission by creating and removing a
/// hidden probe file. On Android 11+ scoped storage, `/storage/emulated/0` can pass
/// `read_dir` while rejecting writes without `MANAGE_EXTERNAL_STORAGE`, so file/SSH
/// roots must fall back to app-private storage unless writes actually succeed.
fn is_writable_dir(dir: &Path) -> bool {
    if !dir.is_dir() || fs::read_dir(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".aixnn-write-probe-{}", std::process::id()));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Resolves the mobile shared root directory inside a helper that can also be unit-tested
/// on desktop hosts.
fn resolve_mobile_shared_root(
    is_android: bool,
    external_root: Option<&Path>,
    document_dir: Option<&Path>,
    app_data_dir: Option<&Path>,
) -> Option<PathBuf> {
    if is_android {
        if let Some(external) = external_root {
            if is_writable_dir(external) {
                return external.canonicalize().ok();
            }
        }
    } else if let Some(doc_dir) = document_dir {
        // iOS 将 Documents/aixnn-shared 暴露给“文件”App（配合 Info.plist UIFileSharingEnabled）
        let shared = doc_dir.join("aixnn-shared");
        if fs::create_dir_all(&shared).is_ok() {
            return shared.canonicalize().ok();
        }
    }
    if let Some(app_dir) = app_data_dir {
        let shared = app_dir.join("shared");
        if fs::create_dir_all(&shared).is_ok() {
            return shared.canonicalize().ok();
        }
    }
    None
}

/// Resolves the Android/iOS working directory used when `$HOME` is unset or external
/// storage is not granted.
#[cfg_attr(not(any(target_os = "android", target_os = "ios")), allow(dead_code))]
pub(crate) fn mobile_default_home() -> Option<PathBuf> {
    resolve_mobile_shared_root(
        cfg!(target_os = "android"),
        Some(Path::new("/storage/emulated/0")),
        MOBILE_DOCUMENT_DIR.get().map(PathBuf::as_path),
        MOBILE_APP_DATA_DIR.get().map(PathBuf::as_path),
    )
}

/// Root for the grant-gated device file browser. Legacy SFTP keeps its own
/// Downloads/aixnn-files directory below.
pub fn user_directory() -> Result<PathBuf, String> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        if let Some(dir) = mobile_default_home() {
            return Ok(dir);
        }
        return Err("Mobile shared directory unavailable".into());
    }
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE");
    #[cfg(not(any(windows, target_os = "android", target_os = "ios")))]
    let home = std::env::var_os("HOME");
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let root = PathBuf::from(home.ok_or("User directory unavailable")?);
        if !root.is_absolute() || !root.is_dir() {
            return Err("User directory unavailable".into());
        }
        root.canonicalize()
            .map_err(|_| "User directory unavailable".into())
    }
}

pub fn directory() -> Result<PathBuf, String> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        if let Some(base) = mobile_default_home() {
            let root = base.join("aixnn-files");
            if fs::create_dir_all(&root).is_ok() {
                if let Ok(resolved) = root.canonicalize() {
                    return Ok(resolved);
                }
            }
        }
        // If primary mobile external/document storage fails creation, fall back to
        // app-private `<app_data_dir>/shared/aixnn-files` so file transfers keep working.
        if let Some(app_dir) = MOBILE_APP_DATA_DIR.get() {
            let fallback = app_dir.join("shared").join("aixnn-files");
            fs::create_dir_all(&fallback).map_err(|_| "Unable to create the shared folder")?;
            return fallback
                .canonicalize()
                .map_err(|_| "Shared folder unavailable".into());
        }
        return Err("Mobile shared folder unavailable".into());
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .ok_or("User directory unavailable")?;
        let root = PathBuf::from(home).join("Downloads").join("aixnn-files");
        fs::create_dir_all(&root).map_err(|_| "Unable to create the shared folder")?;
        root.canonicalize()
            .map_err(|_| "Shared folder unavailable".into())
    }
}
fn resolve(root: &Path, remote: &str, creating: bool) -> Result<PathBuf, String> {
    let relative = remote
        .strip_prefix("/srv/aixnn")
        .ok_or("File path is outside the shared folder")?;
    if !relative.is_empty() && !relative.starts_with('/') {
        return Err("File path is outside the shared folder".into());
    }
    let mut path = root.to_path_buf();
    let segments: Vec<_> = relative
        .split('/')
        .filter(|value| !value.is_empty())
        .collect();
    for (index, segment) in segments.iter().enumerate() {
        if *segment == "."
            || *segment == ".."
            || segment.contains(['\\', ':'])
            || segment.chars().any(char::is_control)
        {
            return Err("Invalid shared file path".into());
        }
        path.push(segment);
        if creating && index + 1 == segments.len() && !path.exists() {
            continue;
        }
        let metadata = fs::symlink_metadata(&path).map_err(|_| "Shared file does not exist")?;
        if metadata.file_type().is_symlink() {
            return Err("Shared file links are unavailable".into());
        }
        let canonical = path.canonicalize().map_err(|_| "Shared file unavailable")?;
        if !canonical.starts_with(root) {
            return Err("File path is outside the shared folder".into());
        }
    }
    Ok(path)
}
pub fn execute(
    root: &Path,
    action: SftpOperation,
    path: &str,
    bytes: Option<&[u8]>,
) -> Result<SftpResult, String> {
    let root = root
        .canonicalize()
        .map_err(|_| "Shared folder unavailable")?;
    let path = resolve(&root, path, action == SftpOperation::Write)?;
    let mut entries = Vec::new();
    let mut data = None;
    let mut count = 0;
    match action {
        SftpOperation::List => {
            for entry in fs::read_dir(path)
                .map_err(|_| "Unable to read shared folder")?
                .take(1000)
            {
                let entry = entry.map_err(|_| "Unable to read shared folder")?;
                let kind = entry
                    .file_type()
                    .map_err(|_| "Unable to read shared file")?;
                if kind.is_symlink() {
                    continue;
                }
                if let Some(name) = entry.file_name().to_str() {
                    entries.push(format!("{name}{}", if kind.is_dir() { "/" } else { "" }));
                }
            }
            entries.sort();
        }
        SftpOperation::Read => {
            let mut options = fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NOFOLLOW);
            }
            let file = options
                .open(path)
                .map_err(|_| "Unable to read shared file")?;
            let mut result = Vec::new();
            file.take((LIMIT + 1) as u64)
                .read_to_end(&mut result)
                .map_err(|_| "Unable to read shared file")?;
            if result.len() > LIMIT {
                return Err("File exceeds the current 192 KiB transfer limit".into());
            }
            count = result.len();
            data = Some(result);
        }
        SftpOperation::Write => {
            let bytes = bytes.ok_or("File contents unavailable")?;
            if bytes.len() > LIMIT {
                return Err("File exceeds the current 192 KiB transfer limit".into());
            }
            // Create-new avoids overwriting existing files and following a raced link.
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .map_err(|_| "File already exists or cannot be created")?;
            file.write_all(bytes)
                .map_err(|_| "Unable to write shared file")?;
            count = bytes.len();
        }
    }
    Ok(SftpResult {
        operation_id: "shared-file".into(),
        status: OperationStatus::Completed,
        entries,
        bytes: data,
        bytes_transferred: count,
        total_bytes: Some(count),
        resumable: false,
        resumed_from: 0,
        message: "Shared file operation completed".into(),
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_files_reject_traversal_and_do_not_overwrite() {
        let root = std::env::temp_dir().join(format!("aixnn-shared-test-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        assert!(execute(&root, SftpOperation::List, "/srv/aixnn/../private", None).is_err());
        assert!(execute(&root, SftpOperation::List, "/srv/aixnn-other", None).is_err());
        execute(
            &root,
            SftpOperation::Write,
            "/srv/aixnn/test.txt",
            Some(b"first"),
        )
        .unwrap();
        assert!(execute(
            &root,
            SftpOperation::Write,
            "/srv/aixnn/test.txt",
            Some(b"second")
        )
        .is_err());
        assert_eq!(
            execute(&root, SftpOperation::Read, "/srv/aixnn/test.txt", None)
                .unwrap()
                .bytes
                .unwrap(),
            b"first"
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(std::env::temp_dir(), root.join("outside")).unwrap();
            assert!(execute(&root, SftpOperation::List, "/srv/aixnn/outside", None).is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn mobile_shared_root_prefers_platform_dirs_and_falls_back_to_app_data() {
        let base = std::env::temp_dir().join(format!(
            "aixnn-mobile-shared-test-{}",
            std::process::id()
        ));
        let ext = base.join("external");
        let docs = base.join("docs");
        let app_data = base.join("app_data");
        fs::create_dir_all(&ext).unwrap();
        fs::create_dir_all(&docs).unwrap();
        fs::create_dir_all(&app_data).unwrap();

        assert_eq!(
            resolve_mobile_shared_root(true, Some(&ext), Some(&docs), Some(&app_data)).unwrap(),
            ext.canonicalize().unwrap()
        );
        assert_eq!(
            resolve_mobile_shared_root(
                true,
                Some(&base.join("missing-ext")),
                Some(&docs),
                Some(&app_data),
            )
            .unwrap(),
            app_data.join("shared").canonicalize().unwrap()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let readonly_ext = base.join("readonly-ext");
            fs::create_dir_all(&readonly_ext).unwrap();
            let orig_mode = fs::metadata(&readonly_ext).unwrap().permissions().mode();
            // Mode 0o555 mimics Android scoped storage where read_dir succeeds but writes fail.
            fs::set_permissions(&readonly_ext, fs::Permissions::from_mode(0o555)).unwrap();
            if unsafe { libc::geteuid() } != 0 {
                assert_eq!(
                    resolve_mobile_shared_root(
                        true,
                        Some(&readonly_ext),
                        Some(&docs),
                        Some(&app_data),
                    )
                    .unwrap(),
                    app_data.join("shared").canonicalize().unwrap()
                );
            }
            fs::set_permissions(&readonly_ext, fs::Permissions::from_mode(orig_mode)).unwrap();
        }
        assert_eq!(
            resolve_mobile_shared_root(false, None, Some(&docs), Some(&app_data)).unwrap(),
            docs.join("aixnn-shared").canonicalize().unwrap()
        );
        assert_eq!(
            resolve_mobile_shared_root(false, None, None, Some(&app_data)).unwrap(),
            app_data.join("shared").canonicalize().unwrap()
        );
        fs::remove_dir_all(base).unwrap();
    }
}
