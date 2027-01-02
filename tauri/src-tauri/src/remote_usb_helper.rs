//! Linux privileged USB/IP socket import helper. No installers or USB export.
//! Loads only the existing vhci_hcd module, after authenticating an import request.
//! Kernel ABI: https://github.com/torvalds/linux/blob/master/drivers/usb/usbip/vhci_sysfs.c
#[cfg(target_os = "linux")]
use serde::Deserialize;
use serde::Serialize;
#[derive(Clone, Debug, Serialize)]
pub struct UsbImportReadiness {
    pub supported: bool,
    pub ready: bool,
    pub detail: String,
}
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperRequest {
    pub port: u16,
    pub busid: String,
    pub token: [u8; 32],
    pub expires_at: u64,
}
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperReply {
    pub port: Option<u32>,
    pub error: Option<String>,
}
#[cfg(target_os = "linux")]
pub const HELPER_PATH: &str = "/usr/libexec/aixnn-usb-helper";
pub fn readiness() -> UsbImportReadiness {
    #[cfg(target_os = "linux")]
    {
        let result = linux::validate_installed_helper();
        let driver = linux::driver_readiness();
        let ready = result.is_ok() && driver.is_ok();
        UsbImportReadiness {
            supported: true,
            ready,
            detail: if let Err(error) = result {
                error
            } else {
                driver.unwrap_or_else(|error| error)
            },
        }
    }
    #[cfg(target_os = "windows")]
    {
        crate::remote_usb_windows::readiness()
    }
    #[cfg(target_os = "macos")]
    {
        UsbImportReadiness { supported: false, ready: false,
        detail: "macOS USB sharing is available through the native libusb exporter. Native virtual USB import needs an Apple-approved IOUSBHostControllerInterface entitlement and a deployed signed controller adapter; neither a Linux driver nor usbipd-win enables macOS import.".into() }
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        UsbImportReadiness {
            supported: false,
            ready: false,
            detail: "No native USB importer is available on this platform.".into(),
        }
    }
}
/// A copied privileged helper can never fall through into GUI, MCP or other helpers.
pub fn restricted_invocation(executable: &std::path::Path, args: &[String]) -> Option<bool> {
    let name = executable.file_name()?.to_str()?;
    if name != "aixnn-usb-helper" && name != "aixnn-usb-helper (deleted)" {
        return None;
    }
    Some(args.len() == 3 && args.get(1).map(String::as_str) == Some("--usb-helper"))
}
pub fn run_helper(args: &[String]) -> i32 {
    #[cfg(target_os = "linux")]
    {
        match linux::helper(args) {
            Ok(()) => 0,
            Err(_) => 1,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        1
    }
}
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct VhciPort {
    hub: String,
    port: u32,
    status: u32,
    speed: u32,
    devid: u32,
    sockfd: i32,
    local_busid: String,
}
#[cfg(any(target_os = "linux", test))]
fn parse_status(output: &str) -> Result<Vec<VhciPort>, String> {
    let mut ports = vec![];
    for line in output.lines().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() != 7 || !matches!(fields[0], "hs" | "ss") || ports.len() >= 1024 {
            return Err("Unsupported vhci_hcd status format".into());
        }
        ports.push(VhciPort {
            hub: fields[0].into(),
            port: fields[1].parse().map_err(|_| "Invalid vhci port")?,
            status: fields[2].parse().map_err(|_| "Invalid vhci status")?,
            speed: fields[3].parse().map_err(|_| "Invalid vhci speed")?,
            devid: u32::from_str_radix(fields[4], 16).map_err(|_| "Invalid vhci device")?,
            sockfd: fields[5].parse().map_err(|_| "Invalid vhci socket")?,
            local_busid: fields[6].into(),
        });
    }
    Ok(ports)
}
#[cfg(any(target_os = "linux", test))]
fn same_status(current: &VhciPort, owned: &VhciPort) -> bool {
    current.port == owned.port
        && current.status == 6
        && current.devid == owned.devid
        && current.sockfd == owned.sockfd
        && current.local_busid == owned.local_busid
        && current.hub == owned.hub
        && current.speed == owned.speed
}
#[cfg(any(target_os = "linux", test))]
struct Imported(std::net::TcpStream);
#[cfg(any(target_os = "linux", test))]
impl Drop for Imported {
    fn drop(&mut self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        fs::{self, OpenOptions},
        io::{Read, Write},
        net::{Ipv4Addr, SocketAddr, TcpStream},
        os::{
            fd::AsRawFd,
            unix::{
                fs::{MetadataExt, OpenOptionsExt},
                net::UnixStream,
                process::CommandExt,
            },
        },
        path::Path,
        process::{Command, Stdio},
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };
    const VHCI: &str = "/sys/devices/platform/vhci_hcd.0";
    const MODULE_ERROR: &str = "The running Linux kernel has no usable vhci_hcd USB/IP driver. Install the matching kernel modules (on Ubuntu this may be linux-modules-extra for the running kernel), then retry; Aixnn does not install kernel drivers.";
    fn loaded() -> bool {
        Path::new(VHCI).join("attach").exists()
    }
    fn contains_vhci_module(index: &str) -> bool {
        index.lines().any(|line| {
            let entry = line.split(':').next().unwrap_or_default();
            let name = Path::new(entry)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            ["vhci-hcd.ko", "vhci_hcd.ko"].iter().any(|module| {
                name == *module
                    || name
                        .strip_prefix(*module)
                        .is_some_and(|suffix| matches!(suffix, ".xz" | ".gz" | ".zst"))
            })
        })
    }
    fn module_available() -> bool {
        let Ok(release) = fs::read_to_string("/proc/sys/kernel/osrelease") else {
            return false;
        };
        let release = release.trim();
        if release.is_empty()
            || !release
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
        {
            return false;
        }
        ["modules.dep", "modules.builtin"].iter().any(|index| {
            let path = Path::new("/lib/modules").join(release).join(index);
            fs::metadata(&path).is_ok_and(|metadata| metadata.len() <= 32 * 1024 * 1024)
                && fs::read_to_string(path).is_ok_and(|index| contains_vhci_module(&index))
        })
    }
    fn trusted_modprobe() -> Result<std::path::PathBuf, String> {
        for candidate in ["/usr/sbin/modprobe", "/sbin/modprobe", "/usr/bin/modprobe"] {
            let Ok(path) = Path::new(candidate).canonicalize() else {
                continue;
            };
            if !path.is_file() {
                continue;
            }
            let trusted = path.ancestors().all(|entry| {
                fs::metadata(entry)
                    .is_ok_and(|metadata| metadata.uid() == 0 && metadata.mode() & 0o022 == 0)
            });
            if trusted && fs::metadata(&path).is_ok_and(|metadata| metadata.mode() & 0o111 != 0) {
                return Ok(path);
            }
        }
        Err("A trusted system modprobe is required to enable vhci_hcd. Install the distribution's kmod package.".into())
    }
    pub(super) fn driver_readiness() -> Result<String, String> {
        if loaded() {
            return Ok("Linux USB/IP importer and trusted helper are ready. Import requires administrator authorization and an approved remote bus ID.".into());
        }
        if !module_available() {
            return Err(MODULE_ERROR.into());
        }
        trusted_modprobe()?;
        Ok("Linux USB/IP driver is installed. Import will ask for administrator authorization, then enable vhci_hcd for this import.".into())
    }
    fn ensure_driver() -> Result<(), String> {
        if loaded() {
            return Ok(());
        }
        if !module_available() {
            return Err(MODULE_ERROR.into());
        }
        let mut child = Command::new(trusted_modprobe()?)
            // Distribution modprobe is often a symlink to the kmod multicall
            // binary. Preserve its fixed operation after canonicalizing it.
            .arg0("modprobe")
            .args(["--use-blacklist", "vhci_hcd"])
            .env_clear()
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| format!("Cannot enable vhci_hcd: {error}"))?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return if status.success() && loaded() {
                        Ok(())
                    } else {
                        Err("Cannot enable the installed vhci_hcd driver. Check the running kernel's module compatibility and administrator policy, then retry.".into())
                    };
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(25))
                }
                result => {
                    // Administrator install rules may spawn subprocesses.
                    // Stop only this child's dedicated group on timeout.
                    unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(match result {
                        Err(error) => format!("Cannot wait for vhci_hcd initialization: {error}"),
                        _ => "Enabling vhci_hcd timed out; retry after an administrator checks the driver.".into(),
                    });
                }
            }
        }
    }
    pub(super) fn validate_installed_helper() -> Result<(), String> {
        for path in ["/usr", "/usr/libexec", HELPER_PATH] {
            let metadata=fs::symlink_metadata(path).map_err(|_|"Install the administrator-owned Aixnn USB helper at /usr/libexec/aixnn-usb-helper before attaching USB devices")?;
            if metadata.file_type().is_symlink()
                || metadata.uid() != 0
                || metadata.mode() & 0o022 != 0
            {
                return Err("Aixnn USB helper and parent directories must be root-owned and not writable by other users".into());
            }
            if path == HELPER_PATH && (!metadata.is_file() || metadata.mode() & 0o111 == 0) {
                return Err("Aixnn USB helper is not executable".into());
            }
        }
        let policy = Path::new("/usr/share/polkit-1/actions/com.aixnn.usb.policy");
        let metadata = fs::symlink_metadata(policy).map_err(|_| {
            "Install the packaged com.aixnn.usb.import PolicyKit action with the helper"
        })?;
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
        {
            return Err("USB PolicyKit action must be a root-owned regular file".into());
        }
        if !Path::new("/usr/bin/pkexec").is_file() {
            return Err(
                "PolicyKit pkexec is required for explicit USB import authorization".into(),
            );
        }
        Ok(())
    }
    fn peer(stream: &UnixStream) -> Result<libc::ucred, String> {
        let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
        let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut credentials as *mut _ as *mut libc::c_void,
                &mut size,
            )
        };
        if result != 0 || size as usize != std::mem::size_of::<libc::ucred>() {
            return Err("Cannot authenticate USB helper peer".into());
        }
        Ok(credentials)
    }
    pub(crate) fn read_message<T: serde::de::DeserializeOwned>(
        stream: &mut UnixStream,
    ) -> Result<T, String> {
        let mut size = [0u8; 4];
        stream.read_exact(&mut size).map_err(|e| e.to_string())?;
        let size = u32::from_be_bytes(size) as usize;
        if size == 0 || size > 4096 {
            return Err("USB helper message exceeds size limit".into());
        }
        let mut bytes = vec![0u8; size];
        stream.read_exact(&mut bytes).map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|_| "Invalid USB helper message".into())
    }
    pub(crate) fn write_message<T: Serialize>(
        stream: &mut UnixStream,
        value: &T,
    ) -> Result<(), String> {
        let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
        if bytes.len() > 4096 {
            return Err("USB helper message exceeds size limit".into());
        }
        stream
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .and_then(|_| stream.write_all(&bytes))
            .map_err(|e| e.to_string())
    }
    fn statuses() -> Result<Vec<VhciPort>, String> {
        let mut ports = vec![];
        for entry in fs::read_dir(VHCI)
            .map_err(|_| "Linux vhci_hcd is not available")?
            .flatten()
        {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name == "status"
                || name.strip_prefix("status.").is_some_and(|suffix| {
                    !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
                })
            {
                let output = fs::read_to_string(entry.path()).map_err(|e| e.to_string())?;
                if output.len() > 128 * 1024 {
                    return Err("vhci status exceeds limit".into());
                }
                ports.extend(parse_status(&output)?);
            }
        }
        if ports.len() > 1024 {
            return Err("Too many vhci ports".into());
        }
        Ok(ports)
    }
    fn sysfs_write(name: &str, value: &str) -> Result<(), String> {
        if name != "attach" {
            return Err("Invalid vhci operation".into());
        }
        let mut file = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(Path::new(VHCI).join(name))
            .map_err(|e| e.to_string())?;
        file.write_all(value.as_bytes()).map_err(|e| e.to_string())
    }
    fn now() -> Result<u64, String> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|time| time.as_secs())
            .map_err(|e| e.to_string())
    }
    fn validate_socket_path(path: &Path) -> Result<u32, String> {
        let parent = path.parent().ok_or("Invalid USB control directory")?;
        if parent.parent() != Some(Path::new("/tmp"))
            || path.file_name().and_then(|n| n.to_str()) != Some("control.sock")
            || !parent
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| {
                    n.starts_with("aixnn-usb-")
                        && n.len() == 34
                        && n[10..].bytes().all(|b| b.is_ascii_hexdigit())
                })
        {
            return Err("Invalid private USB control path".into());
        }
        let metadata = fs::symlink_metadata(parent).map_err(|e| e.to_string())?;
        let socket_metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        use std::os::unix::fs::FileTypeExt;
        if !metadata.is_dir()
            || metadata.uid() == 0
            || metadata.mode() & 0o777 != 0o700
            || !socket_metadata.file_type().is_socket()
            || socket_metadata.uid() != metadata.uid()
            || socket_metadata.mode() & 0o077 != 0
        {
            return Err(
                "USB control socket must be private and owned by the requesting user".into(),
            );
        }
        Ok(metadata.uid())
    }
    pub(super) fn helper(args: &[String]) -> Result<(), String> {
        if unsafe { libc::geteuid() } != 0 || args.len() != 1 {
            return Err("USB helper requires explicit administrator authorization and one private control socket".into());
        }
        let path = Path::new(&args[0]);
        let uid = validate_socket_path(path)?;
        let mut control = UnixStream::connect(path).map_err(|e| e.to_string())?;
        if peer(&control)?.uid != uid {
            return Err("USB helper requester identity changed".into());
        }
        control
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        control
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        let request: HelperRequest = read_message(&mut control)?;
        let result = attach(&request);
        match result {
            Err(error) => {
                let _ = write_message(
                    &mut control,
                    &HelperReply {
                        port: None,
                        error: Some(error.clone()),
                    },
                );
                Err(error)
            }
            Ok((socket, owned)) => {
                let notify = write_message(
                    &mut control,
                    &HelperReply {
                        port: Some(owned.port),
                        error: None,
                    },
                );
                control
                    .set_read_timeout(Some(Duration::from_millis(200)))
                    .map_err(|e| e.to_string())?;
                if notify.is_ok() {
                    loop {
                        if now()? >= request.expires_at {
                            break;
                        }
                        let mut byte = [0u8; 1];
                        match control.read(&mut byte) {
                            Ok(_) => break,
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                                ) => {}
                            Err(_) => break,
                        }
                        match statuses()?.into_iter().find(|port| port.port == owned.port) {
                            Some(current) if same_status(&current, &owned) => (),
                            _ => break,
                        }
                    }
                }
                // Shut down the socket we hold, never a global vhci port selected
                // from a racy status tuple. The kernel tears down that import.
                let _ = socket.0.shutdown(std::net::Shutdown::Both);
                Ok(())
            }
        }
    }
    fn attach(request: &HelperRequest) -> Result<(Imported, VhciPort), String> {
        let current = now()?;
        if request.port == 0
            || !crate::remote_usb::valid_busid(&request.busid)
            || request.expires_at <= current
            || request.expires_at > current + 12 * 60 * 60
            || request.token == [0u8; 32]
        {
            return Err("USB helper request identity or lifetime is invalid".into());
        }
        let mut socket = TcpStream::connect_timeout(
            &SocketAddr::from((Ipv4Addr::LOCALHOST, request.port)),
            Duration::from_secs(5),
        )
        .map_err(|e| e.to_string())?;
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|e| e.to_string())?;
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        socket
            .write_all(&request.token)
            .and_then(|_| {
                socket.write_all(
                    &crate::remote_usb::import_preface(&request.busid)
                        .map_err(std::io::Error::other)?,
                )
            })
            .map_err(|e| e.to_string())?;
        let mut reply = vec![0u8; 320];
        socket.read_exact(&mut reply).map_err(|e| e.to_string())?;
        let (devid, speed) = crate::remote_usb::validate_import_reply(&reply, &request.busid)?;
        // The caller, lifetime, token and selected remote device have all been
        // authenticated before any privileged kernel state is changed.
        if now()? >= request.expires_at {
            return Err("USB helper request expired before driver initialization".into());
        }
        ensure_driver()?;
        if now()? >= request.expires_at {
            return Err("USB helper request expired during driver initialization".into());
        }
        socket.set_read_timeout(None).map_err(|e| e.to_string())?;
        socket.set_write_timeout(None).map_err(|e| e.to_string())?;
        let fd = socket.as_raw_fd();
        let port = statuses()?
            .into_iter()
            .find(|port| port.status == 4 && port.hub == if speed >= 5 { "ss" } else { "hs" })
            .ok_or("No free Linux vhci_hcd port is available")?;
        sysfs_write("attach", &format!("{} {fd} {devid} {speed}\n", port.port))?;
        let socket = Imported(socket);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(current) = statuses()?.into_iter().find(|current| {
                current.port == port.port
                    && current.status == 6
                    && current.devid == devid
                    && current.sockfd == fd
            }) {
                return Ok((socket, current));
            }
            if Instant::now() >= deadline {
                let _ = socket.0.shutdown(std::net::Shutdown::Both);
                return Err(
                    "Linux USB enumeration did not complete; encrypted socket closed".into(),
                );
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    pub(crate) fn authenticate_helper(control: &UnixStream, child_id: u32) -> Result<(), String> {
        let credentials = peer(control)?;
        if credentials.uid != 0 || credentials.pid as u32 != child_id {
            return Err("USB helper peer identity mismatch".into());
        }
        let executable =
            fs::read_link(format!("/proc/{child_id}/exe")).map_err(|e| e.to_string())?;
        if executable != Path::new(HELPER_PATH) {
            return Err("USB helper executable identity mismatch".into());
        }
        Ok(())
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn module_index_accepts_only_exact_vhci_kernel_objects() {
            for index in [
                "kernel/drivers/usb/usbip/vhci-hcd.ko: usbip-core.ko",
                "kernel/usb/vhci_hcd.ko.zst:",
                "kernel/usb/vhci-hcd.ko.xz\n",
            ] {
                assert!(contains_vhci_module(index));
            }
            for index in [
                "kernel/vhci-hcd.ko.other:",
                "kernel/evil-vhci-hcd.ko:",
                "kernel/usbip-core.ko: kernel/vhci-hcd.ko",
                "alias vhci_hcd",
            ] {
                assert!(!contains_vhci_module(index));
            }
        }
        #[test]
        fn invalid_request_cannot_start_a_module_loader() {
            let request = HelperRequest {
                port: 0,
                busid: "1-1".into(),
                token: [1; 32],
                expires_at: now().unwrap() + 60,
            };
            assert!(attach(&request)
                .err()
                .unwrap()
                .contains("identity or lifetime"));
            let request = HelperRequest {
                port: 9,
                expires_at: 0,
                ..request
            };
            assert!(attach(&request)
                .err()
                .unwrap()
                .contains("identity or lifetime"));
        }
        #[test]
        fn invalid_remote_identity_is_rejected_before_driver_initialization() {
            use std::net::TcpListener;
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let request = HelperRequest {
                port: listener.local_addr().unwrap().port(),
                busid: "1-1".into(),
                token: [1; 32],
                expires_at: now().unwrap() + 60,
            };
            let peer = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let mut preface = [0u8; 72];
                socket.read_exact(&mut preface).unwrap();
                socket.write_all(&[0u8; 320]).unwrap();
            });
            assert!(attach(&request).err().unwrap().contains("invalid reply"));
            peer.join().unwrap();
        }
    }
}
#[cfg(target_os = "linux")]
pub(crate) use linux::{authenticate_helper, read_message, write_message};
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn status_diagnostics_detect_socket_or_device_changes() {
        let ports=parse_status("hub port sta spd dev sockfd local_busid\nhs 0000 006 003 00010002 000007 1-1\nss 0008 004 000 00000000 000000 0-0\n").unwrap();
        assert_eq!(ports.len(), 2);
        assert!(same_status(&ports[0], &ports[0]));
        let mut changed = ports[0].clone();
        changed.sockfd = 8;
        assert!(!same_status(&changed, &ports[0]));
        changed = ports[0].clone();
        changed.devid += 1;
        assert!(!same_status(&changed, &ports[0]));
    }
    #[test]
    fn cleanup_shuts_down_only_the_owned_socket_even_if_another_reference_exists() {
        use std::{
            io::Read,
            net::{TcpListener, TcpStream},
            time::Duration,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let retained_reference = socket.try_clone().unwrap();
        drop(Imported(socket));
        assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0);
        drop(retained_reference);
    }
    #[test]
    fn privileged_binary_rejects_gui_mcp_other_helpers_and_extra_arguments() {
        let executable = std::path::Path::new("/usr/libexec/aixnn-usb-helper");
        for args in [
            vec!["helper"],
            vec!["helper", "--virtual-lan-helper", "socket"],
            vec!["helper", "mcp", "serve"],
            vec!["helper", "--usb-helper", "socket", "extra"],
        ] {
            let args = args.into_iter().map(str::to_owned).collect::<Vec<_>>();
            assert_eq!(restricted_invocation(executable, &args), Some(false));
        }
        assert_eq!(
            restricted_invocation(
                executable,
                &["helper".into(), "--usb-helper".into(), "socket".into()]
            ),
            Some(true)
        );
        assert_eq!(
            restricted_invocation(std::path::Path::new("/usr/bin/aixnn"), &[]),
            None
        );
    }
    #[test]
    fn malformed_kernel_status_is_not_treated_as_a_free_port() {
        assert!(parse_status("header\nhs unknown 004 000 0 0 0-0").is_err());
    }
}
