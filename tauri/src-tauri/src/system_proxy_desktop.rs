//! Per-user desktop settings. All subprocess arguments are passed without a shell.
//! Windows: https://learn.microsoft.com/en-us/windows/win32/wininet/enabling-internet-functionality
//! GNOME: https://wiki.gnome.org/DevGnomeOrg%282f%29Gnome3PortingGuide%282f%29ProxyConfiguration.html
//! The SOCKS endpoint is SOCKS5; legacy SOCKS4-only consumers are not supported.
use super::SystemProxyStatus;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::PathBuf,
};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Value {
    key: String,
    value: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Record {
    id: String,
    original: Vec<Value>,
    written: Vec<Value>,
}
trait Adapter {
    fn read(&self, key: &str) -> Result<Option<String>, String>;
    fn write(&self, key: &str, value: Option<&str>) -> Result<(), String>;
}
fn restore(adapter: &impl Adapter, record: &Record) -> Result<bool, String> {
    let mut conflict = false;
    for (original, written) in record.original.iter().zip(&record.written).rev() {
        let current = adapter.read(&written.key)?;
        if current == original.value {
            continue;
        }
        if current == written.value {
            adapter.write(&original.key, original.value.as_deref())?;
        } else {
            conflict = true;
        }
    }
    Ok(conflict)
}
pub(super) struct DesktopProxy {
    path: PathBuf,
    _lock: File,
    record: Option<Record>,
    detail: Option<String>,
}
impl DesktopProxy {
    pub(super) fn open() -> Result<Self, String> {
        if !crate::build_identity::is_production() {
            return Err("System proxy switching is unavailable in this isolated test build".into());
        }
        let base = if cfg!(target_os = "windows") {
            std::env::var_os("LOCALAPPDATA")
        } else {
            std::env::var_os("XDG_STATE_HOME").or_else(|| {
                std::env::var_os("HOME")
                    .map(|p| PathBuf::from(p).join(".local/state").into_os_string())
            })
        }
        .ok_or("User state directory unavailable")?;
        let directory = PathBuf::from(base).join("Aixnn/system-proxy");
        fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let metadata = fs::symlink_metadata(&directory).map_err(|e| e.to_string())?;
            if !metadata.is_dir() || metadata.uid() != unsafe { libc::geteuid() } {
                return Err("Proxy recovery directory must be owned by current user".into());
            }
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())?;
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let lock = options
            .open(directory.join("recovery.lock"))
            .map_err(|e| e.to_string())?;
        lock.try_lock_exclusive()
            .map_err(|_| "Another Aixnn process owns desktop proxy recovery")?;
        let path = directory.join("recovery.json");
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let journal_bytes = (|| {
            let mut bytes = Vec::new();
            let file = options.open(&path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let meta = file.metadata()?;
                if !meta.is_file()
                    || meta.uid() != unsafe { libc::geteuid() }
                    || meta.mode() & 0o077 != 0
                    || meta.nlink() != 1
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Proxy journal must be private and owned by current user",
                    ));
                }
            }
            file.take(65537).read_to_end(&mut bytes)?;
            Ok::<_, std::io::Error>(bytes)
        })();
        let record = match journal_bytes {
            Ok(bytes) => {
                if bytes.len() > 65536 {
                    return Err("Proxy recovery journal exceeds size limit".into());
                }
                Some(
                    serde_json::from_slice::<Record>(&bytes)
                        .map_err(|_| "Invalid proxy recovery journal")?,
                )
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.to_string()),
        };
        if let Some(record) = &record {
            let keys = expected(1080);
            if record.id.is_empty()
                || record.id.len() > 256
                || record.original.len() != keys.len()
                || record.written.len() != keys.len()
                || record
                    .original
                    .iter()
                    .zip(&record.written)
                    .zip(&keys)
                    .any(|((a, b), key)| {
                        a.key != key.key
                            || b.key != key.key
                            || a.value.as_ref().is_some_and(|v| v.len() > 8192)
                    })
            {
                return Err("Invalid desktop proxy recovery journal".into());
            }
            #[cfg(target_os = "linux")]
            if record.written[0].value.as_deref() != Some("'127.0.0.1'")
                || record.written[1]
                    .value
                    .as_deref()
                    .and_then(|v| v.parse::<u16>().ok())
                    .filter(|v| *v != 0)
                    .is_none()
                || record.written[2].value.as_deref() != Some("'manual'")
            {
                return Err("Invalid GNOME proxy recovery endpoint".into());
            }
            #[cfg(target_os = "windows")]
            if record.written[1].value.as_deref() != Some("1")
                || !record.written[0]
                    .value
                    .as_deref()
                    .is_some_and(is_valid_windows_proxy_server)
            {
                return Err("Invalid Windows proxy recovery endpoint".into());
            }
        }
        let mut manager = Self {
            path,
            _lock: lock,
            record,
            detail: None,
        };
        if manager.record.is_some() {
            if let Err(error) = manager.disable(None) {
                manager.detail = Some(format!("Proxy recovery pending: {error}"));
                return Ok(manager);
            }
        }
        // Probe the actual desktop backend, without writing any settings.
        for value in expected(1080) {
            Native.read(&value.key)?;
        }
        Ok(manager)
    }
    fn save(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec(self.record.as_ref().ok_or("No proxy recovery record")?)
            .map_err(|e| e.to_string())?;
        let mut random = [0u8; 12];
        getrandom::fill(&mut random).map_err(|e| e.to_string())?;
        let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let temporary = self.path.with_extension(format!("{suffix}.tmp"));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let result = (|| {
            let mut file = options.open(&temporary).map_err(|e| e.to_string())?;
            file.write_all(&bytes)
                .and_then(|_| file.sync_all())
                .map_err(|e| e.to_string())?;
            fs::rename(&temporary, &self.path).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            File::open(self.path.parent().ok_or("Missing recovery directory")?)
                .and_then(|f| f.sync_all())
                .map_err(|e| e.to_string())?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }

    pub(super) fn enable(&mut self, id: &str, port: u16) -> Result<SystemProxyStatus, String> {
        if let Some(record) = &self.record {
            if record.id == id
                && self
                    .detail
                    .as_ref()
                    .is_some_and(|v| v.starts_with("System SOCKS"))
            {
                return Ok(self.status());
            }
            return Err("Another desktop proxy owns these settings".into());
        }
        let written = expected(port);
        let original = written
            .iter()
            .map(|value| {
                Ok(Value {
                    key: value.key.clone(),
                    value: Native.read(&value.key)?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        self.record = Some(Record {
            id: id.into(),
            original,
            written,
        });
        self.save()?;
        let result = (|| {
            let record = self.record.as_ref().unwrap();
            for (original, value) in record.original.iter().zip(&record.written) {
                if Native.read(&value.key)? != original.value {
                    return Err("Desktop proxy settings changed during installation".into());
                }
                Native.write(&value.key, value.value.as_deref())?;
                if Native.read(&value.key)? != value.value {
                    return Err("Desktop did not apply proxy settings".into());
                }
            }
            Ok::<(), String>(())
        })();
        if let Err(error) = result {
            let recovery = self.disable(Some(id));
            return Err(format!(
                "Cannot enable desktop SOCKS proxy: {error}; recovery: {recovery:?}"
            ));
        }
        self.detail = Some(
            "System SOCKS proxy enabled for applications that honor desktop settings. TCP only."
                .into(),
        );
        Ok(self.status())
    }
    pub(super) fn disable(&mut self, id: Option<&str>) -> Result<SystemProxyStatus, String> {
        if let Some(record) = &self.record {
            if id.is_some_and(|id| id != record.id) {
                return Err("System proxy handle does not match active listener".into());
            }
            let conflict = restore(&Native, record)?;
            fs::remove_file(&self.path).map_err(|e| e.to_string())?;
            self.record = None;
            self.detail = if conflict {
                Some("Preserved proxy settings changed by the user or another application".into())
            } else {
                None
            };
        }
        Ok(self.status())
    }
    pub(super) fn status(&self) -> SystemProxyStatus {
        SystemProxyStatus {
            supported: true,
            enabled: self.record.is_some(),
            detail: self.detail.clone(),
        }
    }
}
struct Native;
#[cfg(target_os = "linux")]
fn expected(port: u16) -> Vec<Value> {
    [
        ("org.gnome.system.proxy.socks host", "'127.0.0.1'".into()),
        ("org.gnome.system.proxy.socks port", port.to_string()),
        ("org.gnome.system.proxy mode", "'manual'".into()),
    ]
    .into_iter()
    .map(|(key, value)| Value {
        key: key.into(),
        value: Some(value),
    })
    .collect()
}
#[cfg(target_os = "linux")]
impl Adapter for Native {
    fn read(&self, key: &str) -> Result<Option<String>, String> {
        let (schema, key) = key.split_once(' ').ok_or("Invalid GNOME proxy key")?;
        let output = std::process::Command::new("/usr/bin/gsettings")
            .args(["get", schema, key])
            .output()
            .map_err(|e| format!("GNOME desktop settings unavailable: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "GNOME desktop proxy unavailable: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        Ok(Some(
            String::from_utf8(output.stdout)
                .map_err(|e| e.to_string())?
                .trim()
                .into(),
        ))
    }
    fn write(&self, key: &str, value: Option<&str>) -> Result<(), String> {
        let (schema, key) = key.split_once(' ').ok_or("Invalid GNOME proxy key")?;
        let status = std::process::Command::new("/usr/bin/gsettings")
            .args([
                "set",
                schema,
                key,
                value.ok_or("Missing GNOME proxy value")?,
            ])
            .status()
            .map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err("GNOME desktop refused proxy settings".into())
        }
    }
}
/// Validates a Windows `ProxyServer` value written by Aixnn, accepting both the current
/// HTTP/mixed endpoint (`127.0.0.1:<port>`) and legacy `socks=127.0.0.1:<port>` journals.
#[cfg(any(target_os = "windows", test))]
fn is_valid_windows_proxy_server(value: &str) -> bool {
    let port_str = value
        .strip_prefix("127.0.0.1:")
        .or_else(|| value.strip_prefix("socks=127.0.0.1:"));
    port_str
        .and_then(|v| v.parse::<u16>().ok())
        .is_some_and(|v| v != 0)
}

#[cfg(target_os = "windows")]
fn expected(port: u16) -> Vec<Value> {
    // Use plain `127.0.0.1:<port>` (HTTP CONNECT + mixed loopback listener) rather than
    // `socks=` so Windows browsers/apps forward hostnames without local DNS poisoning.
    vec![
        Value {
            key: "ProxyServer".into(),
            value: Some(format!("127.0.0.1:{port}")),
        },
        Value {
            key: "ProxyEnable".into(),
            value: Some("1".into()),
        },
    ]
}
#[cfg(target_os = "windows")]
mod windows_native {
    use super::*;
    use windows_sys::Win32::System::Registry::*;
    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }
    fn key() -> Result<HKEY, String> {
        let mut key = 0;
        let result = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wide("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings").as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                &mut key,
            )
        };
        if result == 0 {
            Ok(key)
        } else {
            Err(format!("Cannot open Windows proxy settings: {result}"))
        }
    }
    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            handle: isize,
            option: u32,
            buffer: *mut core::ffi::c_void,
            length: u32,
        ) -> i32;
    }
    impl Adapter for Native {
        fn read(&self, name: &str) -> Result<Option<String>, String> {
            let key = key()?;
            let name = wide(name);
            let mut kind = 0;
            let mut size = 0;
            let result = unsafe {
                RegQueryValueExW(
                    key,
                    name.as_ptr(),
                    std::ptr::null_mut(),
                    &mut kind,
                    std::ptr::null_mut(),
                    &mut size,
                )
            };
            if result == 2 {
                unsafe { RegCloseKey(key) };
                return Ok(None);
            }
            if result != 0 || size > 65536 {
                unsafe { RegCloseKey(key) };
                return Err("Cannot read Windows proxy value".into());
            }
            let mut bytes = vec![0u8; size as usize];
            let result = unsafe {
                RegQueryValueExW(
                    key,
                    name.as_ptr(),
                    std::ptr::null_mut(),
                    &mut kind,
                    bytes.as_mut_ptr(),
                    &mut size,
                )
            };
            unsafe { RegCloseKey(key) };
            if result != 0 {
                return Err("Cannot snapshot Windows proxy value".into());
            }
            if kind == REG_DWORD && bytes.len() == 4 {
                Ok(Some(
                    u32::from_le_bytes(bytes.try_into().unwrap()).to_string(),
                ))
            } else if kind == REG_SZ {
                if bytes.len() & 1 != 0 {
                    return Err("Invalid Windows proxy registry string".into());
                }
                let words: Vec<u16> = bytes
                    .chunks(2)
                    .map(|b| u16::from_le_bytes([b[0], b[1]]))
                    .take_while(|n| *n != 0)
                    .collect();
                Ok(Some(String::from_utf16(&words).map_err(|e| e.to_string())?))
            } else {
                Err("Unsupported Windows proxy registry value type".into())
            }
        }
        fn write(&self, name: &str, value: Option<&str>) -> Result<(), String> {
            let key = key()?;
            let name_w = wide(name);
            let result = if let Some(value) = value {
                let (kind, bytes) = if name == "ProxyEnable" {
                    (
                        REG_DWORD,
                        value
                            .parse::<u32>()
                            .map_err(|e| e.to_string())?
                            .to_le_bytes()
                            .to_vec(),
                    )
                } else {
                    (
                        REG_SZ,
                        wide(value).iter().flat_map(|v| v.to_le_bytes()).collect(),
                    )
                };
                unsafe {
                    RegSetValueExW(
                        key,
                        name_w.as_ptr(),
                        0,
                        kind,
                        bytes.as_ptr(),
                        bytes.len() as u32,
                    )
                }
            } else {
                unsafe { RegDeleteValueW(key, name_w.as_ptr()) }
            };
            unsafe { RegCloseKey(key) };
            if result != 0 && result != 2 {
                return Err(format!("Cannot write Windows proxy settings: {result}"));
            }
            unsafe {
                if InternetSetOptionW(0, 39, std::ptr::null_mut(), 0) == 0
                    || InternetSetOptionW(0, 37, std::ptr::null_mut(), 0) == 0
                {
                    return Err(
                        "Windows proxy changed but notification failed; restore settings".into(),
                    );
                }
            }
            Ok(())
        }
    }
}
#[cfg(all(test, not(any(target_os = "windows", target_os = "linux"))))]
fn expected(_: u16) -> Vec<Value> {
    vec![]
}
#[cfg(all(test, not(any(target_os = "windows", target_os = "linux"))))]
impl Adapter for Native {
    fn read(&self, _: &str) -> Result<Option<String>, String> {
        Err("Test adapter only".into())
    }
    fn write(&self, _: &str, _: Option<&str>) -> Result<(), String> {
        Err("Test adapter only".into())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    struct Fake(RefCell<Option<String>>);
    impl Adapter for Fake {
        fn read(&self, _: &str) -> Result<Option<String>, String> {
            Ok(self.0.borrow().clone())
        }
        fn write(&self, _: &str, v: Option<&str>) -> Result<(), String> {
            *self.0.borrow_mut() = v.map(str::to_owned);
            Ok(())
        }
    }
    fn record() -> Record {
        Record {
            id: "test".into(),
            original: vec![Value {
                key: "proxy".into(),
                value: None,
            }],
            written: vec![Value {
                key: "proxy".into(),
                value: Some("ours".into()),
            }],
        }
    }
    #[test]
    fn restores_only_owned_values() {
        let fake = Fake(RefCell::new(Some("ours".into())));
        assert!(!restore(&fake, &record()).unwrap());
        assert_eq!(*fake.0.borrow(), None);
    }
    #[test]
    fn preserves_user_changes() {
        let fake = Fake(RefCell::new(Some("user".into())));
        assert!(restore(&fake, &record()).unwrap());
        assert_eq!(fake.0.borrow().as_deref(), Some("user"));
    }
    #[test]
    fn validates_current_and_legacy_windows_proxy_server_formats() {
        assert!(is_valid_windows_proxy_server("127.0.0.1:60724"));
        assert!(is_valid_windows_proxy_server("socks=127.0.0.1:60724"));
        assert!(!is_valid_windows_proxy_server("127.0.0.1:0"));
        assert!(!is_valid_windows_proxy_server("socks=127.0.0.1:0"));
        assert!(!is_valid_windows_proxy_server("192.168.1.1:7890"));
        assert!(!is_valid_windows_proxy_server("http=127.0.0.1:8080"));
    }
}
