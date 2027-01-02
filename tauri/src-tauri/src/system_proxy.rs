//! Optional OS-level proxy switch for the temporary network proxy.
//!
//! macOS, Windows and GNOME desktop proxy settings are supported. A private, durable journal precedes every change;
//! a process lock protects live instances and stale settings are recovered on
//! initialization. Recovery only changes values still owned by this journal.
//! Only the system SOCKS proxy is pointed at the listener. HTTP/HTTPS settings
//! are snapshotted for comparison but never modified.
use std::sync::{Arc, Mutex};

#[cfg(target_os = "macos")]
const SOCKS_DETAIL: &str = "macOS system SOCKS proxy enabled for applications that use SOCKS settings. HTTP/HTTPS proxy settings are left unchanged; the loopback listener accepts SOCKS5 without authentication.";
#[cfg(target_os = "macos")]
const ISOLATED_BUILD_DETAIL: &str =
    "System proxy switching is unavailable in this isolated test build";

#[cfg(target_os = "macos")]
fn system_proxy_allowed() -> bool {
    crate::build_identity::is_production()
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn isolated_build_cannot_use_the_production_system_proxy_journal() {
        assert_eq!(
            system_proxy_allowed(),
            crate::build_identity::is_production()
        );
        if !system_proxy_allowed() {
            let manager = SystemProxyManager::default();
            let status = manager.status().unwrap();
            assert!(!status.supported);
            assert!(!status.enabled);
            assert_eq!(status.detail.as_deref(), Some(ISOLATED_BUILD_DETAIL));
            assert_eq!(
                manager.enable("test", "127.0.0.1", 1080).unwrap_err(),
                ISOLATED_BUILD_DETAIL
            );
            assert_eq!(manager.disable(None).unwrap_err(), ISOLATED_BUILD_DETAIL);
        }
    }
}

#[derive(Clone)]
pub struct SystemProxyManager(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    #[cfg(target_os = "macos")]
    installed: Option<macos::Installed>,
    #[cfg(target_os = "macos")]
    journal: Option<macos::Journal>,
    #[cfg(target_os = "macos")]
    recovery_pending: bool,
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    desktop: Option<desktop::DesktopProxy>,
    last_error: Option<String>,
}

impl Default for SystemProxyManager {
    fn default() -> Self {
        let mut state = State::default();
        #[cfg(target_os = "macos")]
        if !system_proxy_allowed() {
            // The journal controls machine-wide settings and belongs to the
            // production app. A test bundle must not inspect or restore it.
            state.last_error = Some(ISOLATED_BUILD_DETAIL.into());
        } else {
            match macos::Journal::open() {
                Ok(journal) => {
                    match journal.load() {
                        Ok(Some(installed)) => match macos::restore(&installed, &journal) {
                            Ok(detail) => {
                                state.last_error = Some(detail.unwrap_or_else(|| {
                                    "Recovered macOS SOCKS settings from a previous Aixnn session"
                                        .into()
                                }));
                            }
                            Err(error) => {
                                state.installed = Some(installed);
                                state.recovery_pending = true;
                                state.last_error = Some(error);
                            }
                        },
                        Ok(None) => {}
                        Err(error) => {
                            state.recovery_pending = true;
                            state.last_error = Some(error);
                        }
                    }
                    state.journal = Some(journal);
                }
                Err(error) => state.last_error = Some(error),
            }
        }
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        {
            match desktop::DesktopProxy::open() {
                Ok(proxy) => state.desktop = Some(proxy),
                Err(error) => state.last_error = Some(error),
            }
        }
        Self(Arc::new(Mutex::new(state)))
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct SystemProxyStatus {
    pub supported: bool,
    pub enabled: bool,
    pub detail: Option<String>,
}

impl SystemProxyManager {
    pub fn enable(
        &self,
        proxy_id: &str,
        bind_address: &str,
        local_port: u16,
    ) -> Result<SystemProxyStatus, String> {
        #[cfg(target_os = "macos")]
        if !system_proxy_allowed() {
            return Err(ISOLATED_BUILD_DETAIL.into());
        }
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        if !crate::build_identity::is_production() {
            return Err("System proxy switching is unavailable in this isolated test build".into());
        }
        // A wildcard listener accepts the local loopback connection used by
        // macOS system SOCKS while separately exposing the explicitly enabled
        // LAN listener to authenticated peer clients.
        if !matches!(bind_address, "127.0.0.1" | "0.0.0.0") || local_port == 0 {
            return Err("System proxy requires an active listener bound to 127.0.0.1".into());
        }
        #[cfg(target_os = "macos")]
        {
            let mut state = self
                .0
                .lock()
                .map_err(|_| "System proxy state unavailable")?;
            if state.journal.is_none() || state.recovery_pending {
                return Err(state.last_error.clone().unwrap_or_else(|| {
                    "System proxy recovery must complete before enabling a new proxy".into()
                }));
            }
            if let Some(installed) = &state.installed {
                if installed.proxy_id == proxy_id && installed.port == local_port {
                    return Ok(SystemProxyStatus {
                        supported: true,
                        enabled: true,
                        detail: Some(SOCKS_DETAIL.into()),
                    });
                }
                return Err(
                    "Another Aixnn system proxy is active; disable it before switching listeners"
                        .into(),
                );
            }
            state.last_error = None;
            let installed = match macos::install(
                proxy_id,
                local_port,
                state
                    .journal
                    .as_ref()
                    .ok_or("System proxy journal unavailable")?,
            ) {
                Ok(installed) => installed,
                Err(error) => {
                    if let Some(journal) = &state.journal {
                        match journal.load() {
                            Ok(pending) => {
                                state.recovery_pending = pending.is_some();
                                state.installed = pending;
                            }
                            Err(_) => state.recovery_pending = true,
                        }
                    }
                    state.last_error = Some(error.clone());
                    return Err(error);
                }
            };
            state.installed = Some(installed);
            Ok(SystemProxyStatus {
                supported: true,
                enabled: true,
                detail: Some(SOCKS_DETAIL.into()),
            })
        }
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        {
            let mut state = self
                .0
                .lock()
                .map_err(|_| "System proxy state unavailable")?;
            let error = state.last_error.clone();
            state
                .desktop
                .as_mut()
                .ok_or_else(|| error.unwrap_or_else(|| "Desktop proxy unavailable".into()))?
                .enable(proxy_id, local_port)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = (proxy_id, local_port);
            Err("System proxy control is unsupported on this platform".into())
        }
    }

    pub fn disable(&self, proxy_id: Option<&str>) -> Result<SystemProxyStatus, String> {
        #[cfg(target_os = "macos")]
        if !system_proxy_allowed() {
            return Err(ISOLATED_BUILD_DETAIL.into());
        }
        #[cfg(target_os = "macos")]
        {
            let mut state = self
                .0
                .lock()
                .map_err(|_| "System proxy state unavailable")?;
            let Some(installed) = state.installed.clone() else {
                if state.recovery_pending || state.journal.is_none() {
                    return Err(state
                        .last_error
                        .clone()
                        .unwrap_or_else(|| "System proxy recovery journal is unavailable".into()));
                }
                return Ok(SystemProxyStatus {
                    supported: true,
                    enabled: false,
                    detail: state.last_error.clone(),
                });
            };
            if proxy_id.is_some_and(|expected| expected != installed.proxy_id) {
                return Err("System proxy handle does not match the active listener".into());
            }
            match macos::restore(
                &installed,
                state
                    .journal
                    .as_ref()
                    .ok_or("System proxy journal unavailable")?,
            ) {
                Ok(detail) => {
                    state.installed = None;
                    state.recovery_pending = false;
                    state.last_error = detail.clone();
                    Ok(SystemProxyStatus {
                        supported: true,
                        enabled: false,
                        detail,
                    })
                }
                Err(error) => {
                    state.recovery_pending = true;
                    state.last_error = Some(error.clone());
                    Err(error)
                }
            }
        }
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        {
            let mut state = self
                .0
                .lock()
                .map_err(|_| "System proxy state unavailable")?;
            let error = state.last_error.clone();
            state
                .desktop
                .as_mut()
                .ok_or_else(|| error.unwrap_or_else(|| "Desktop proxy unavailable".into()))?
                .disable(proxy_id)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = proxy_id;
            Ok(SystemProxyStatus {
                supported: false,
                enabled: false,
                detail: Some("System proxy control is unsupported on this platform".into()),
            })
        }
    }

    pub fn status(&self) -> Result<SystemProxyStatus, String> {
        let state = self
            .0
            .lock()
            .map_err(|_| "System proxy state unavailable")?;
        #[cfg(target_os = "macos")]
        {
            Ok(SystemProxyStatus {
                supported: system_proxy_allowed(),
                enabled: state.installed.is_some(),
                detail: state
                    .last_error
                    .clone()
                    .or_else(|| state.installed.as_ref().map(|_| SOCKS_DETAIL.to_owned())),
            })
        }
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        {
            Ok(state
                .desktop
                .as_ref()
                .map(|proxy| proxy.status())
                .unwrap_or(SystemProxyStatus {
                    supported: false,
                    enabled: false,
                    detail: state.last_error.clone(),
                }))
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            Ok(SystemProxyStatus {
                supported: false,
                enabled: false,
                detail: Some("System proxy control is unsupported on this platform".into()),
            })
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use fs2::FileExt;
    use serde::{Deserialize, Serialize};
    use std::{
        fs::{self, File, OpenOptions},
        io::{Read, Write},
        os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        path::{Path, PathBuf},
        process::Command,
    };

    const NETWORKSETUP: &str = "/usr/sbin/networksetup";
    const LOOPBACK: &str = "127.0.0.1";

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Kind {
        Http,
        Https,
        Socks,
    }
    impl Kind {
        fn get_arg(self) -> &'static str {
            match self {
                Self::Http => "-getwebproxy",
                Self::Https => "-getsecurewebproxy",
                Self::Socks => "-getsocksfirewallproxy",
            }
        }
        fn set_arg(self) -> &'static str {
            match self {
                Self::Http => "-setwebproxy",
                Self::Https => "-setsecurewebproxy",
                Self::Socks => "-setsocksfirewallproxy",
            }
        }
        fn state_arg(self) -> &'static str {
            match self {
                Self::Http => "-setwebproxystate",
                Self::Https => "-setsecurewebproxystate",
                Self::Socks => "-setsocksfirewallproxystate",
            }
        }
        fn label(self) -> &'static str {
            match self {
                Self::Http => "HTTP",
                Self::Https => "HTTPS",
                Self::Socks => "SOCKS",
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ProxyValue {
        enabled: bool,
        server: String,
        port: u16,
        auth: bool,
        hidden_credentials: bool,
    }
    #[derive(Clone, Debug)]
    struct ServiceSnapshot {
        name: String,
        values: [(Kind, ProxyValue); 3],
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Phase {
        Pending,
        Installing,
        Installed,
        Restoring,
        Done,
        Conflict,
    }
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct InstalledService {
        name: String,
        written: [ProxyValue; 3],
        original: [ProxyValue; 3],
        phase: Phase,
    }
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Installed {
        pub proxy_id: String,
        pub port: u16,
        services: Vec<InstalledService>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Record {
        version: u32,
        installed: Installed,
    }

    pub(super) struct Journal {
        directory: PathBuf,
        // Held for the manager's entire lifetime, including restoration.
        _lock: File,
    }

    impl Journal {
        pub(super) fn open() -> Result<Self, String> {
            let home = std::env::var_os("HOME").ok_or("Unable to locate user home directory")?;
            let directory = PathBuf::from(home)
                .join("Library/Application Support/com.aixnew.aixnn/system-proxy");
            fs::create_dir_all(&directory).map_err(|error| {
                format!("Cannot create system proxy recovery directory: {error}")
            })?;
            let metadata = fs::symlink_metadata(&directory).map_err(|error| {
                format!("Cannot inspect system proxy recovery directory: {error}")
            })?;
            if !metadata.is_dir() || metadata.uid() != unsafe { libc::geteuid() } {
                return Err("System proxy recovery directory is not owned by this user".into());
            }
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).map_err(
                |error| format!("Cannot secure system proxy recovery directory: {error}"),
            )?;
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(directory.join("recovery.lock"))
                .map_err(|error| format!("Cannot open system proxy recovery lock: {error}"))?;
            private_file(&lock)?;
            FileExt::try_lock_exclusive(&lock)
                .map_err(|_| "Another Aixnn process owns system proxy recovery".to_owned())?;
            Ok(Self {
                directory,
                _lock: lock,
            })
        }

        fn path(&self) -> PathBuf {
            self.directory.join("recovery.json")
        }

        pub(super) fn load(&self) -> Result<Option<Installed>, String> {
            let file = match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(self.path())
            {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => {
                    return Err(format!(
                        "Cannot read system proxy recovery journal: {error}"
                    ))
                }
            };
            private_file(&file)?;
            let mut bytes = Vec::new();
            file.take(1024 * 1024 + 1)
                .read_to_end(&mut bytes)
                .map_err(|error| format!("Cannot read system proxy recovery journal: {error}"))?;
            if bytes.len() > 1024 * 1024 {
                return Err("System proxy recovery journal exceeds its size limit".into());
            }
            let record: Record = serde_json::from_slice(&bytes).map_err(|_| {
                "System proxy recovery journal is invalid; it has been preserved".to_owned()
            })?;
            validate_record(&record)?;
            Ok(Some(record.installed))
        }

        fn save(&self, installed: &Installed) -> Result<(), String> {
            let record = Record {
                version: 1,
                installed: installed.clone(),
            };
            validate_record(&record)?;
            let bytes = serde_json::to_vec(&record)
                .map_err(|_| "Cannot encode system proxy recovery journal")?;
            if bytes.len() > 1024 * 1024 {
                return Err("System proxy recovery journal exceeds its size limit".into());
            }
            let mut random = [0u8; 8];
            getrandom::fill(&mut random)
                .map_err(|_| "Cannot allocate recovery journal filename")?;
            let temporary = self
                .directory
                .join(format!(".recovery-{:016x}.tmp", u64::from_ne_bytes(random)));
            let result = (|| {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&temporary)
                    .map_err(|error| {
                        format!("Cannot create system proxy recovery journal: {error}")
                    })?;
                file.write_all(&bytes)
                    .and_then(|_| file.sync_all())
                    .map_err(|error| {
                        format!("Cannot persist system proxy recovery journal: {error}")
                    })?;
                fs::rename(&temporary, self.path()).map_err(|error| {
                    format!("Cannot publish system proxy recovery journal: {error}")
                })?;
                sync_directory(&self.directory)
            })();
            if result.is_err() {
                let _ = fs::remove_file(&temporary);
            }
            result
        }

        fn clear(&self) -> Result<(), String> {
            match fs::remove_file(self.path()) {
                Ok(()) => sync_directory(&self.directory),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(format!(
                    "Cannot clear system proxy recovery journal: {error}"
                )),
            }
        }
    }

    fn private_file(file: &File) -> Result<(), String> {
        let metadata = file
            .metadata()
            .map_err(|error| format!("Cannot inspect recovery file: {error}"))?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
        {
            return Err("System proxy recovery file must be private and owned by this user".into());
        }
        Ok(())
    }

    fn sync_directory(directory: &Path) -> Result<(), String> {
        File::open(directory)
            .and_then(|file| file.sync_all())
            .map_err(|error| format!("Cannot sync system proxy recovery directory: {error}"))
    }

    fn validate_record(record: &Record) -> Result<(), String> {
        let installed = &record.installed;
        if record.version != 1
            || installed.port == 0
            || installed.proxy_id.is_empty()
            || installed.proxy_id.len() > 256
            || installed.services.is_empty()
            || installed.services.len() > 128
        {
            return Err("System proxy recovery journal has unsupported metadata".into());
        }
        let mut names = std::collections::HashSet::new();
        for service in &installed.services {
            if service.name.is_empty()
                || service.name.len() > 1024
                || service.name.chars().any(char::is_control)
                || !names.insert(&service.name)
                || service.written[2] != expected(installed.port)
                || service.original[2].auth
                || service.original[2].hidden_credentials
                || service.original[..2] != service.written[..2]
                || service.original.iter().any(|value| {
                    value.server.len() > 4096 || value.server.chars().any(char::is_control)
                })
            {
                return Err(
                    "System proxy recovery journal contains invalid service settings".into(),
                );
            }
        }
        Ok(())
    }

    fn run(args: &[&str]) -> Result<String, String> {
        let output = Command::new(NETWORKSETUP)
            .args(args)
            .output()
            .map_err(|error| format!("Unable to run networksetup: {error}"))?;
        if !output.status.success() {
            let message = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(if message.is_empty() {
                format!(
                    "networksetup {} failed",
                    args.first().copied().unwrap_or("command")
                )
            } else {
                message
            });
        }
        String::from_utf8(output.stdout).map_err(|_| "networksetup returned invalid UTF-8".into())
    }

    fn active_services() -> Result<Vec<String>, String> {
        let output = run(&["-listallnetworkservices"])?;
        let mut services = Vec::new();
        for line in output.lines().skip(1) {
            let line = line.trim();
            if line.is_empty() || line.starts_with("An asterisk") || line.starts_with('*') {
                continue;
            }
            services.push(line.to_owned());
        }
        if services.is_empty() {
            return Err("macOS reported no active network services".into());
        }
        Ok(services)
    }

    fn parse_value(kind: Kind, output: &str) -> Result<ProxyValue, String> {
        let mut enabled = None;
        let mut server = None;
        let mut port = None;
        let mut auth = None;
        let mut hidden_credentials = false;
        for line in output.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim();
            let value = value.trim();
            match key {
                "Enabled" => {
                    enabled = Some(matches!(
                        value.to_ascii_lowercase().as_str(),
                        "yes" | "on" | "1"
                    ))
                }
                "Server" => {
                    server = Some(if value == "(null)" || value == "none" {
                        String::new()
                    } else {
                        value.to_owned()
                    })
                }
                "Port" => {
                    port =
                        Some(value.parse::<u16>().map_err(|_| {
                            format!("Could not snapshot {} proxy port", kind.label())
                        })?)
                }
                "Authenticated Proxy Enabled" => {
                    auth = Some(matches!(
                        value.to_ascii_lowercase().as_str(),
                        "yes" | "on" | "1"
                    ))
                }
                "Username" | "Password" => {
                    hidden_credentials |= !value.is_empty() && value != "(null)" && value != "none"
                }
                _ => {}
            }
        }
        Ok(ProxyValue {
            enabled: enabled.ok_or_else(|| {
                format!("Could not snapshot {} proxy enabled state", kind.label())
            })?,
            server: server
                .ok_or_else(|| format!("Could not snapshot {} proxy server", kind.label()))?,
            port: port.ok_or_else(|| format!("Could not snapshot {} proxy port", kind.label()))?,
            auth: auth.ok_or_else(|| {
                format!(
                    "Could not snapshot {} proxy authentication state",
                    kind.label()
                )
            })?,
            hidden_credentials,
        })
    }

    fn get(service: &str, kind: Kind) -> Result<ProxyValue, String> {
        let output = run(&[kind.get_arg(), service])?;
        parse_value(kind, &output)
    }

    fn snapshot() -> Result<Vec<ServiceSnapshot>, String> {
        active_services()?
            .into_iter()
            .map(|name| {
                let values =
                    [Kind::Http, Kind::Https, Kind::Socks].map(|kind| (kind, get(&name, kind)));
                let values = values
                    .into_iter()
                    .map(|(kind, result)| result.map(|value| (kind, value)))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(ServiceSnapshot {
                    name,
                    values: values
                        .try_into()
                        .map_err(|_| "Internal proxy snapshot error")?,
                })
            })
            .collect()
    }

    fn set(service: &str, kind: Kind, value: &ProxyValue) -> Result<(), String> {
        // HTTP/HTTPS addresses and any stored credentials are never rewritten.
        // Only SOCKS has its endpoint replaced, and authenticated SOCKS
        // configurations are rejected before installation begins.
        if kind == Kind::Socks {
            run(&[
                kind.set_arg(),
                service,
                &value.server,
                &value.port.to_string(),
                "off",
            ])?;
        }
        run(&[
            kind.state_arg(),
            service,
            if value.enabled { "on" } else { "off" },
        ])?;
        Ok(())
    }

    fn expected(port: u16) -> ProxyValue {
        ProxyValue {
            enabled: true,
            server: LOOPBACK.into(),
            port,
            auth: false,
            hidden_credentials: false,
        }
    }
    pub(super) fn install(
        proxy_id: &str,
        port: u16,
        journal: &Journal,
    ) -> Result<Installed, String> {
        if journal.load()?.is_some() {
            return Err(
                "An earlier system proxy recovery must complete before installation".into(),
            );
        }
        let snapshots = snapshot()?;
        let mut installed = Installed {
            proxy_id: proxy_id.to_owned(),
            port,
            services: Vec::new(),
        };
        for service in snapshots {
            let value = &service.values[2].1;
            if value.auth || value.hidden_credentials {
                return Err(format!("Cannot safely enable system proxy: {} has SOCKS authentication material that networksetup cannot reliably restore", service.name));
            }
            let original = [
                service.values[0].1.clone(),
                service.values[1].1.clone(),
                service.values[2].1.clone(),
            ];
            let mut written = original.clone();
            written[2] = expected(port);
            installed.services.push(InstalledService {
                name: service.name,
                written,
                original,
                phase: Phase::Pending,
            });
        }
        // The entire original snapshot is durable before the first OS write.
        journal.save(&installed)?;
        let result = (|| {
            for index in 0..installed.services.len() {
                installed.services[index].phase = Phase::Installing;
                journal.save(&installed)?;
                let service = &installed.services[index];
                // Recheck ownership after snapshotting and before changing it.
                if get(&service.name, Kind::Socks)? != service.original[2] {
                    installed.services[index].phase = Phase::Conflict;
                    journal.save(&installed)?;
                    return Err("SOCKS settings changed while the proxy was being enabled".into());
                }
                set(&service.name, Kind::Socks, &service.written[2])?;
                if get(&service.name, Kind::Socks)? != service.written[2] {
                    return Err("macOS did not apply the requested SOCKS settings".into());
                }
                installed.services[index].phase = Phase::Installed;
                journal.save(&installed)?;
            }
            Ok::<(), String>(())
        })();
        if let Err(error) = result {
            return match restore(&installed, journal) {
                Ok(_) => Err(format!("Unable to enable macOS SOCKS proxy: {error}; prior settings were conditionally restored")),
                Err(recovery_error) => Err(format!("Unable to enable macOS SOCKS proxy: {error}; recovery remains pending: {recovery_error}")),
            };
        }
        Ok(installed)
    }

    fn owned_value(service: &InstalledService, current: &ProxyValue) -> bool {
        if *current == service.written[2] {
            return true;
        }
        if matches!(service.phase, Phase::Installing | Phase::Restoring) {
            // Setting the server and the enabled flag are separate OS writes.
            let mut partial_install = service.written[2].clone();
            partial_install.enabled = service.original[2].enabled;
            if *current == partial_install {
                return true;
            }
        }
        if service.phase == Phase::Restoring {
            // A previous restore may have set the original endpoint but died
            // before resetting its enabled flag. networksetup can enable it.
            let mut partial_restore = service.original[2].clone();
            partial_restore.enabled = true;
            return *current == partial_restore;
        }
        false
    }

    pub(super) fn restore(
        installed: &Installed,
        journal: &Journal,
    ) -> Result<Option<String>, String> {
        // Reload phase checkpoints after a prior failed restore. The caller's
        // in-memory snapshot can lag a successful atomic journal write.
        let Some(mut recovery) = journal.load()? else {
            return Ok(None);
        };
        if recovery.proxy_id != installed.proxy_id || recovery.port != installed.port {
            return Err("System proxy recovery journal belongs to another proxy".into());
        }
        let mut failures = Vec::new();
        for index in (0..recovery.services.len()).rev() {
            let service = &recovery.services[index];
            if matches!(
                service.phase,
                Phase::Done | Phase::Conflict | Phase::Pending
            ) {
                continue;
            }
            let current = match get(&service.name, Kind::Socks) {
                Ok(current) => current,
                Err(error) => {
                    failures.push(format!("{}: {error}", service.name));
                    continue;
                }
            };
            if current == service.original[2] {
                recovery.services[index].phase = Phase::Done;
                journal.save(&recovery)?;
                continue;
            }
            if !owned_value(service, &current) {
                recovery.services[index].phase = Phase::Conflict;
                journal.save(&recovery)?;
                continue;
            }
            recovery.services[index].phase = Phase::Restoring;
            journal.save(&recovery)?;
            let service = &recovery.services[index];
            if let Err(error) = set(&service.name, Kind::Socks, &service.original[2]) {
                failures.push(format!("{}: {error}", service.name));
                continue;
            }
            match get(&service.name, Kind::Socks) {
                Ok(current) if current == service.original[2] => {
                    recovery.services[index].phase = Phase::Done;
                    journal.save(&recovery)?;
                }
                Ok(_) => failures.push(format!(
                    "{}: restored SOCKS settings did not match",
                    service.name
                )),
                Err(error) => failures.push(format!("{}: {error}", service.name)),
            }
        }
        if !failures.is_empty() {
            return Err(format!(
                "Could not restore some macOS proxy settings; recovery journal retained: {}",
                failures.join("; ")
            ));
        }
        let conflicts: Vec<_> = recovery
            .services
            .iter()
            .filter(|service| service.phase == Phase::Conflict)
            .map(|service| service.name.clone())
            .collect();
        // Clear only after all owned settings are recovered. Conflicts remain
        // untouched; they belong to the user or another proxy application.
        journal.clear()?;
        if conflicts.is_empty() {
            Ok(None)
        } else {
            Ok(Some(format!(
                "Preserved SOCKS settings changed after Aixnn enabled the proxy: {}",
                conflicts.join(", ")
            )))
        }
    }
}

#[cfg(any(target_os = "windows", target_os = "linux", test))]
#[cfg_attr(all(test, target_os = "macos"), allow(dead_code))]
#[path = "system_proxy_desktop.rs"]
mod desktop;
