//! Cross-platform credential vault wrapper.
//!
//! Desktop targets delegate to the OS `keyring` crate. Android and iOS store
//! entries atomically inside a private `0700` app-sandbox directory with `0600`
//! per-entry files. On iOS the directory is marked for backup exclusion.

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) use keyring::{Entry, Error};

#[cfg(any(target_os = "android", target_os = "ios", test))]
#[cfg_attr(not(any(target_os = "android", target_os = "ios")), allow(dead_code))]
mod file_vault {
    use sha2::{Digest, Sha256};
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    #[cfg(target_os = "ios")]
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::{
        collections::HashMap,
        fs,
        io::Write,
        path::{Path, PathBuf},
        sync::OnceLock,
    };

    #[derive(Debug)]
    pub(crate) enum FileVaultError {
        NoEntry,
        Platform(String),
    }

    impl std::fmt::Display for FileVaultError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::NoEntry => f.write_str("Credential entry not found"),
                Self::Platform(msg) => f.write_str(msg),
            }
        }
    }

    impl std::error::Error for FileVaultError {}

    static VAULT_ROOT: OnceLock<PathBuf> = OnceLock::new();
    #[cfg(target_os = "ios")]
    static IOS_BACKUP_EXCLUSION_RETRY: AtomicBool = AtomicBool::new(false);

    /// Registers the app-private vault directory early during Tauri setup so all
    /// subsequent credential reads/writes land inside `<app_data_dir>/vault`.
    pub(crate) fn set_root_dir(dir: PathBuf) {
        #[cfg(target_os = "ios")]
        VAULT_ROOT.get_or_init(|| {
            // Protect existing credentials as soon as the vault is registered.
            // Failure is logged by the guard; existing entries stay readable.
            let _ = ensure_ios_vault_dir(&dir, true);
            dir
        });
        #[cfg(not(target_os = "ios"))]
        let _ = VAULT_ROOT.set(dir);
    }

    /// Resolves the vault root directory, falling back to `/proc/self/cmdline` package
    /// resolution on Android if invoked before `.setup()` runs.
    fn resolve_root_dir() -> Result<PathBuf, FileVaultError> {
        if let Some(dir) = VAULT_ROOT.get() {
            return Ok(dir.clone());
        }
        #[cfg(target_os = "android")]
        if let Ok(cmdline) = fs::read("/proc/self/cmdline") {
            let pkg = cmdline
                .split(|b| *b == 0)
                .next()
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains(".."));
            if let Some(pkg) = pkg {
                let candidate = PathBuf::from(format!("/data/user/0/{pkg}/files/vault"));
                let _ = VAULT_ROOT.set(candidate.clone());
                return Ok(candidate);
            }
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            let candidate = PathBuf::from(home).join(".aixnn-vault");
            return Ok(candidate);
        }
        Err(FileVaultError::Platform(
            "Android credential vault directory is unavailable".into(),
        ))
    }

    fn ensure_vault_dir(dir: &Path) -> Result<(), FileVaultError> {
        #[cfg(target_os = "ios")]
        fs::create_dir_all(dir)
            .map_err(|_| ios_guard_error(c"iOS credential vault directory preparation failed"))?;
        #[cfg(not(target_os = "ios"))]
        fs::create_dir_all(dir).map_err(|e| FileVaultError::Platform(e.to_string()))?;
        #[cfg(unix)]
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        #[cfg(target_os = "ios")]
        exclude_ios_vault_from_backup(dir)?;
        Ok(())
    }

    #[cfg(target_os = "ios")]
    fn ensure_ios_vault_dir(dir: &Path, track_retry: bool) -> Result<(), FileVaultError> {
        let result = ensure_vault_dir(dir);
        if track_retry {
            IOS_BACKUP_EXCLUSION_RETRY.store(result.is_err(), Ordering::Relaxed);
        }
        result
    }

    #[cfg(target_os = "ios")]
    fn ios_guard_error(message: &'static std::ffi::CStr) -> FileVaultError {
        // SAFETY: The format and message are NUL-terminated. The message is a
        // fixed diagnostic, never a path or a native error string.
        unsafe { libc::syslog(libc::LOG_WARNING, c"%s".as_ptr(), message.as_ptr()) };
        FileVaultError::Platform(message.to_string_lossy().into_owned())
    }

    #[cfg(target_os = "ios")]
    fn exclude_ios_vault_from_backup(dir: &Path) -> Result<(), FileVaultError> {
        use core_foundation_sys::{
            base::{Boolean, CFEqual, CFRelease, CFTypeRef},
            error::CFErrorRef,
            number::kCFBooleanTrue,
            string::CFStringRef,
            url::{
                kCFURLIsExcludedFromBackupKey, CFURLClearResourcePropertyCacheForKey,
                CFURLCreateFromFileSystemRepresentation, CFURLRef, CFURLSetResourcePropertyForKey,
            },
        };
        use std::{ffi::c_void, os::unix::ffi::OsStrExt, ptr};

        // Public Core Foundation API from CFURL.h, not bound by core-foundation-sys 0.8.
        extern "C" {
            fn CFURLCopyResourcePropertyForKey(
                url: CFURLRef,
                key: CFStringRef,
                value: *mut c_void,
                error: *mut CFErrorRef,
            ) -> Boolean;
        }

        let fail = || ios_guard_error(c"iOS credential vault backup exclusion failed");
        let path = dir.as_os_str().as_bytes();
        let len = path.len().try_into().map_err(|_| fail())?;
        // SAFETY: The path bytes are valid for len bytes. A non-null URL is
        // owned by this scope and released exactly once. This CFBoolean key is
        // the Core Foundation counterpart of NSURLIsExcludedFromBackupKey.
        unsafe {
            let url = CFURLCreateFromFileSystemRepresentation(ptr::null(), path.as_ptr(), len, 1);
            if url.is_null() {
                return Err(fail());
            }
            let key = kCFURLIsExcludedFromBackupKey;
            let excluded = kCFBooleanTrue.cast();
            let set = CFURLSetResourcePropertyForKey(url, key, excluded, ptr::null_mut());
            // The setter can ignore unsupported values without an error. Read
            // from the backing store rather than trusting the NSURL cache.
            let verified = if set != 0 {
                CFURLClearResourcePropertyCacheForKey(url, key);
                let mut value: CFTypeRef = ptr::null();
                let get = CFURLCopyResourcePropertyForKey(
                    url,
                    key,
                    (&mut value as *mut CFTypeRef).cast(),
                    ptr::null_mut(),
                );
                if get != 0 && !value.is_null() {
                    let matches = CFEqual(value, excluded) != 0;
                    CFRelease(value);
                    matches
                } else {
                    false
                }
            } else {
                false
            };
            CFRelease(url.cast());
            if !verified {
                return Err(fail());
            }
        }
        Ok(())
    }

    #[derive(Clone)]
    pub(crate) struct FileVaultEntry {
        path: PathBuf,
        root: PathBuf,
    }

    impl FileVaultEntry {
        pub(crate) fn new(service: &str, user: &str) -> Result<Self, FileVaultError> {
            let root = resolve_root_dir()?;
            let mut hasher = Sha256::new();
            hasher.update(service.as_bytes());
            hasher.update([0u8]);
            hasher.update(user.as_bytes());
            let name: String = hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let path = root.join(format!("{name}.bin"));
            Ok(Self { path, root })
        }

        pub(crate) fn get_secret(&self) -> Result<Vec<u8>, FileVaultError> {
            match fs::read(&self.path) {
                Ok(bytes) => {
                    #[cfg(target_os = "ios")]
                    if IOS_BACKUP_EXCLUSION_RETRY.load(Ordering::Relaxed)
                        && VAULT_ROOT.get() == Some(&self.root)
                    {
                        // Retry a failed guard on read-only sessions without
                        // turning an existing credential into a read error.
                        let _ = ensure_ios_vault_dir(&self.root, true);
                    }
                    Ok(bytes)
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    Err(FileVaultError::NoEntry)
                }
                Err(err) => Err(FileVaultError::Platform(err.to_string())),
            }
        }

        pub(crate) fn set_secret(&self, secret: &[u8]) -> Result<(), FileVaultError> {
            #[cfg(target_os = "ios")]
            ensure_ios_vault_dir(&self.root, VAULT_ROOT.get() == Some(&self.root))?;
            #[cfg(not(target_os = "ios"))]
            ensure_vault_dir(&self.root)?;
            let tmp = self.path.with_extension("bin.tmp");
            let mut opts = fs::OpenOptions::new();
            opts.create(true).truncate(true).write(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let mut file = opts
                .open(&tmp)
                .map_err(|e| FileVaultError::Platform(e.to_string()))?;
            file.write_all(secret)
                .and_then(|_| file.sync_all())
                .map_err(|e| FileVaultError::Platform(e.to_string()))?;
            fs::rename(&tmp, &self.path).map_err(|e| FileVaultError::Platform(e.to_string()))?;
            Ok(())
        }

        pub(crate) fn get_password(&self) -> Result<String, FileVaultError> {
            let bytes = self.get_secret()?;
            String::from_utf8(bytes).map_err(|e| FileVaultError::Platform(e.to_string()))
        }

        pub(crate) fn set_password(&self, password: &str) -> Result<(), FileVaultError> {
            self.set_secret(password.as_bytes())
        }

        pub(crate) fn delete_credential(&self) -> Result<(), FileVaultError> {
            match fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    Err(FileVaultError::NoEntry)
                }
                Err(err) => Err(FileVaultError::Platform(err.to_string())),
            }
        }

        #[allow(dead_code)]
        pub(crate) fn get_attributes(&self) -> Result<HashMap<String, String>, FileVaultError> {
            if self.path.exists() {
                Ok(HashMap::new())
            } else {
                Err(FileVaultError::NoEntry)
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn file_vault_round_trips_secrets_and_reports_no_entry() {
            let root = std::env::temp_dir().join(format!(
                "aixnn-file-vault-test-{}-{}",
                std::process::id(),
                chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
            ));
            fs::create_dir_all(&root).unwrap();
            let entry = FileVaultEntry {
                root: root.clone(),
                path: root.join("entry.bin"),
            };
            assert!(matches!(entry.get_password(), Err(FileVaultError::NoEntry)));
            entry.set_password("secret-token").unwrap();
            assert_eq!(entry.get_password().unwrap(), "secret-token");
            assert!(entry.get_attributes().is_ok());
            entry.set_secret(b"\x01\x02\x03").unwrap();
            assert_eq!(entry.get_secret().unwrap(), vec![1, 2, 3]);
            entry.delete_credential().unwrap();
            assert!(matches!(entry.get_secret(), Err(FileVaultError::NoEntry)));
            let _ = fs::remove_dir_all(&root);
        }
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub(crate) use file_vault::{set_root_dir, FileVaultEntry as Entry, FileVaultError as Error};

/// No-op on desktop where OS keychains manage storage locations.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) fn set_root_dir(_dir: std::path::PathBuf) {}
