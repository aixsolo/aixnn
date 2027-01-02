//! Native Windows USB/IP imports using the separately installed, signed usbip-win2.
//! Authorization is for the local Windows host: its USB class drivers expose the
//! imported device according to Windows ACLs. A SYSTEM TCP owner check excludes
//! ordinary raw user sockets; it does not identify the calling Aixnn process.
//! Upstream ABI/CLI: https://github.com/vadimgrn/usbip-win2 (minimum 0.9.8.1).
use crate::remote_usb_helper::UsbImportReadiness;
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

const OUTPUT_LIMIT: usize = 16 * 1024;
const MIN_VERSION: [u16; 4] = [0, 9, 8, 1];

pub fn readiness() -> UsbImportReadiness {
    #[cfg(target_os = "windows")]
    {
        match installed_tool(None) {
            Ok(_) => UsbImportReadiness {
                supported: true,
                ready: true,
                detail: "Trusted usbip-win2 >= 0.9.8.1 and its validated Microsoft catalog-signed 0.9.8.1 Windows driver are available. An approved USB device is imported into this Windows host and exposed according to local Windows device permissions.".into(),
            },
            Err(detail) => UsbImportReadiness { supported: true, ready: false, detail },
        }
    }
    #[cfg(not(target_os = "windows"))]
    UsbImportReadiness {
        supported: false,
        ready: false,
        detail: "The native usbip-win2 importer requires Windows.".into(),
    }
}

/// Run on a blocking worker. `busid` may be a per-session opaque bridge alias.
/// The caller must close the owned TCP connection before dropping/stopping this
/// lease. Closing that connection terminates the remote authorization. Upstream
/// retry cancellation is best effort and is not a driver generation/tombstone.
/// Never reuse a session alias, including after a failed attach.
pub fn attach(
    busid: &str,
    loopback_port: u16,
    cancel: Arc<AtomicBool>,
) -> Result<WindowsImportLease, String> {
    validate_location(busid, loopback_port)?;
    if cancel.load(Ordering::Acquire) {
        return Err("Windows USB import was cancelled".into());
    }
    #[cfg(target_os = "windows")]
    {
        let tool = installed_tool(Some(&cancel))?;
        if cancel.load(Ordering::Acquire) {
            return Err("Windows USB import was cancelled".into());
        }
        // Create the cleanup guard before issuing the IOCTL through the CLI. A
        // timeout or invalid reply must also cancel this exact retry location.
        let mut lease = WindowsImportLease {
            port: 0,
            tool,
            busid: busid.into(),
            loopback_port,
            stopped: false,
        };
        let output = run_bounded(
            &lease.tool,
            &attach_args(busid, loopback_port),
            Duration::from_secs(20),
            Some(&cancel),
        )?;
        lease.port = parse_attached_port(&output)?;
        if cancel.load(Ordering::Acquire) {
            return Err("Windows USB import was cancelled".into());
        }
        Ok(lease)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = cancel;
        Err("Native Windows USB import requires Windows".into())
    }
}

pub struct WindowsImportLease {
    pub port: u32,
    tool: PathBuf,
    busid: String,
    loopback_port: u16,
    stopped: bool,
}
impl WindowsImportLease {
    /// Only stops retries for this host/service/busid tuple. No numeric-port
    /// detach: another importer can reuse that port before a detach IOCTL runs.
    /// The caller closes its owned stream first; see `attach`'s contract.
    pub fn stop(&mut self) -> Result<(), String> {
        if self.stopped {
            return Ok(());
        }
        self.stopped = true;
        #[cfg(target_os = "windows")]
        {
            run_bounded(
                &self.tool,
                &stop_args(&self.busid, self.loopback_port),
                Duration::from_secs(3),
                None,
            )
            .map(|_| ())
        }
        #[cfg(not(target_os = "windows"))]
        Ok(())
    }
}
impl Drop for WindowsImportLease {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn validate_location(busid: &str, port: u16) -> Result<(), String> {
    if !(1024..=65535).contains(&port)
        || busid.is_empty()
        || busid.len() > 31
        || !busid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("Invalid Windows USB session bus ID or loopback port".into());
    }
    Ok(())
}
fn attach_args(busid: &str, port: u16) -> Vec<String> {
    [
        "--tcp-port".into(),
        port.to_string(),
        "attach".into(),
        "--remote".into(),
        "127.0.0.1".into(),
        "--bus-id".into(),
        busid.into(),
        "--once".into(),
        "--terse".into(),
    ]
    .into()
}
fn stop_args(busid: &str, port: u16) -> Vec<String> {
    [
        "--tcp-port".into(),
        port.to_string(),
        "attach".into(),
        "--remote".into(),
        "127.0.0.1".into(),
        "--bus-id".into(),
        busid.into(),
        "--stop".into(),
    ]
    .into()
}
fn parse_attached_port(output: &str) -> Result<u32, String> {
    let text = output.trim();
    if text.is_empty() || text.len() > 3 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err("usbip-win2 did not return one native hub port number".into());
    }
    text.parse::<u32>()
        .ok()
        .filter(|n| (1..=255).contains(n))
        .ok_or_else(|| "usbip-win2 returned an invalid native hub port".into())
}
fn parse_version(text: &str) -> Result<[u16; 4], String> {
    let fields: Vec<_> = text.split('.').collect();
    if fields.len() != 4
        || fields
            .iter()
            .any(|f| f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("Invalid usbip-win2 file version".into());
    }
    let mut version = [0; 4];
    for (index, field) in fields.iter().enumerate() {
        version[index] = field
            .parse()
            .map_err(|_| "Invalid usbip-win2 file version")?;
    }
    if version < MIN_VERSION {
        return Err("Install signed usbip-win2 0.9.8.1 or later; older releases have incompatible cleanup behavior or known driver faults".into());
    }
    Ok(version)
}

// usbip2_ude.sys in the official 0.9.8.1 installers has NO PE version
// resource. INF DriverVer is an unrelated build number (12.1.30.403 for
// x64, 19.23.45.571 for ARM64). Identify supported driver releases using
// exact hashes, in addition to the installed Windows catalog trust check.
// Installer digests from the official GitHub release API, checked before
// read-only extraction:
// x64: 38cad6d4432b52d5bb9409d9ad03b72fdffc4ada4cd3a48fbeca1a2752a8518a
// ARM64: cab7ff97f79275eeb5c5b8bb2eb3111ff6b6c4eead07d9bec9be5bd1e3a35800
// https://github.com/vadimgrn/usbip-win2/releases/tag/v.0.9.8.1
fn verified_driver_release(sha256: &str) -> Result<&'static str, String> {
    match sha256.to_ascii_lowercase().as_str() {
        "abd4fc43dce40e027e4acc884cbfe92433e026206f6565c5ee5284a39441169a"
        | "38c64546938ea99b6c3ec69f3e5169ad79afc47a59faceb51cfb35d038e249a2" => Ok("0.9.8.1"),
        _ => Err("The running usbip-win2 driver build has not been validated by Aixnn. Install the official 0.9.8.1 driver package, or update Aixnn's validated driver manifest for a newer release".into()),
    }
}

/// Inspect the *client-side* entry for an accepted IPv4 loopback connection.
/// A true result means SYSTEM owns that TCP socket, not that Aixnn uniquely
/// authorized the user who asked the shared USB driver to connect.
pub fn kernel_peer_is_system(local: SocketAddr, peer: SocketAddr) -> Result<bool, String> {
    validate_loopback_pair(local, peer)?;
    #[cfg(target_os = "windows")]
    {
        tcp_table_peer_is_system(&windows_tcp_table()?, local, peer)
    }
    #[cfg(not(target_os = "windows"))]
    Err("Windows kernel TCP ownership inspection requires Windows".into())
}
fn validate_loopback_pair(local: SocketAddr, peer: SocketAddr) -> Result<(), String> {
    if local.ip() != Ipv4Addr::LOCALHOST
        || peer.ip() != Ipv4Addr::LOCALHOST
        || local.port() == 0
        || peer.port() == 0
    {
        return Err("Windows USB importer must use IPv4 127.0.0.1 at both ends".into());
    }
    Ok(())
}
// MIB_TCPTABLE_OWNER_PID: DWORD count followed by 24-byte MIB_TCPROW_OWNER_PID.
// Addresses/ports contain network-order bytes even though each field is a DWORD.
fn tcp_table_peer_is_system(
    bytes: &[u8],
    local: SocketAddr,
    peer: SocketAddr,
) -> Result<bool, String> {
    validate_loopback_pair(local, peer)?;
    let header: [u8; 4] = bytes
        .get(..4)
        .ok_or("Truncated Windows TCP ownership table")?
        .try_into()
        .map_err(|_| "Invalid Windows TCP table")?;
    let count = u32::from_ne_bytes(header) as usize;
    if count > 65536 || bytes.len() < 4 + count * 24 {
        return Err("Invalid Windows TCP ownership table size".into());
    }
    let mut found = None;
    for row in bytes[4..4 + count * 24].as_chunks::<24>().0 {
        let state = u32::from_ne_bytes(row[..4].try_into().unwrap());
        let source = Ipv4Addr::new(row[4], row[5], row[6], row[7]);
        let source_port = u16::from_be_bytes([row[8], row[9]]);
        let target = Ipv4Addr::new(row[12], row[13], row[14], row[15]);
        let target_port = u16::from_be_bytes([row[16], row[17]]);
        if state == 5
            && source == peer.ip()
            && source_port == peer.port()
            && target == local.ip()
            && target_port == local.port()
        {
            let pid = u32::from_ne_bytes(row[20..24].try_into().unwrap());
            if found.is_some() {
                return Err("Ambiguous Windows TCP socket ownership".into());
            }
            found = Some(pid == 4);
        }
    }
    Ok(found.unwrap_or(false))
}

#[cfg(target_os = "windows")]
fn windows_tcp_table() -> Result<Vec<u8>, String> {
    use std::ffi::c_void;
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            table: *mut c_void,
            size: *mut u32,
            order: i32,
            family: u32,
            class: i32,
            reserved: u32,
        ) -> u32;
    }
    let mut size = 0u32;
    // AF_INET=2, TCP_TABLE_OWNER_PID_CONNECTIONS=4.
    let status = unsafe { GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, 2, 4, 0) };
    if status != 122 && status != 0 {
        return Err(format!(
            "Windows TCP ownership inspection failed ({status})"
        ));
    }
    for _ in 0..4 {
        if !(4..=2 * 1024 * 1024).contains(&size) {
            return Err("Windows TCP ownership table exceeds limits".into());
        }
        // u32 storage keeps the Win32 structure correctly aligned.
        let mut words = vec![0u32; (size as usize).div_ceil(4)];
        let mut available = (words.len() * 4) as u32;
        let status =
            unsafe { GetExtendedTcpTable(words.as_mut_ptr().cast(), &mut available, 0, 2, 4, 0) };
        if status == 122 {
            size = available;
            continue;
        }
        if status != 0 {
            return Err(format!(
                "Windows TCP ownership inspection failed ({status})"
            ));
        }
        if available as usize > words.len() * 4 {
            return Err("Invalid Windows TCP ownership reply".into());
        }
        let bytes =
            unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), available as usize) };
        return Ok(bytes.to_vec());
    }
    Err("Windows TCP ownership table changed too frequently".into())
}

#[cfg(any(target_os = "windows", test))]
fn run_bounded(
    executable: &Path,
    args: &[String],
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<String, String> {
    use std::{
        io::Read,
        process::{Command, Stdio},
        thread,
        time::Instant,
    };
    let mut command = Command::new(executable);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("Unable to start Windows USB client: {e}"))?;
    let overflow = Arc::new(AtomicBool::new(false));
    let reader = |mut pipe: Box<dyn Read + Send>, overflow: Arc<AtomicBool>| {
        thread::spawn(move || {
            let mut output = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if output.len() + n > OUTPUT_LIMIT {
                            overflow.store(true, Ordering::Release);
                            break;
                        }
                        output.extend_from_slice(&chunk[..n]);
                    }
                    Err(_) => break,
                }
            }
            output
        })
    };
    let stdout = reader(
        Box::new(child.stdout.take().ok_or("USB client stdout unavailable")?),
        overflow.clone(),
    );
    let stderr = reader(
        Box::new(child.stderr.take().ok_or("USB client stderr unavailable")?),
        overflow.clone(),
    );
    let started = Instant::now();
    let result = loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            break Err("Windows USB operation was cancelled".to_string());
        }
        if overflow.load(Ordering::Acquire) {
            break Err("Windows USB client output exceeds limits".to_string());
        }
        if started.elapsed() >= timeout {
            break Err("Windows USB client operation timed out".to_string());
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(e) => break Err(format!("Unable to wait for Windows USB client: {e}")),
        }
    };
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let stdout = stdout
        .join()
        .map_err(|_| "USB client output reader failed")?;
    let stderr = stderr
        .join()
        .map_err(|_| "USB client error reader failed")?;
    let status = result?;
    if overflow.load(Ordering::Acquire) {
        return Err("Windows USB client output exceeds limits".into());
    }
    if !status.success() {
        return Err(format!(
            "Windows USB client failed: {}",
            String::from_utf8_lossy(&stderr).trim()
        ));
    }
    String::from_utf8(stdout).map_err(|_| "Windows USB client returned invalid UTF-8".into())
}

#[cfg(target_os = "windows")]
pub(crate) fn installation_present() -> bool {
    native_program_files().is_ok_and(|root| root.join("USBip/usbip.exe").is_file())
}

/// Ask Windows for its 64-bit installation folder, including when an x64
/// process is emulated by ARM64 Windows. Environment variables and the
/// process-specific .NET ProgramFiles folder do not select the native folder.
/// https://learn.microsoft.com/windows/win32/shell/knownfolderid
#[cfg(target_os = "windows")]
fn native_program_files() -> Result<PathBuf, String> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFilesX64, SHGetKnownFolderPath};
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(memory: *mut std::ffi::c_void);
    }
    let mut pointer = std::ptr::null_mut();
    let result = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFilesX64, 0, 0, &mut pointer) };
    if result < 0 || pointer.is_null() {
        if !pointer.is_null() {
            unsafe {
                CoTaskMemFree(pointer.cast());
            }
        }
        return Err("Windows native Program Files directory unavailable".into());
    }
    let path = unsafe {
        let mut length = 0;
        while length < 32768 && *pointer.add(length) != 0 {
            length += 1;
        }
        let path = if length == 32768 {
            Err("Windows native Program Files path exceeds limits".to_owned())
        } else {
            Ok(PathBuf::from(std::ffi::OsString::from_wide(
                std::slice::from_raw_parts(pointer, length),
            )))
        };
        CoTaskMemFree(pointer.cast());
        path
    }?;
    if !path.is_absolute() {
        return Err("Windows native Program Files path is not absolute".into());
    }
    Ok(path)
}

#[cfg(any(target_os = "windows", test))]
fn native_probe_script(root: &str) -> String {
    // This is a Windows-known folder, never remote input. Quote it as a
    // PowerShell literal even if the configured directory contains an apostrophe.
    PROBE_SCRIPT.replace("__AIXNN_NATIVE_PROGRAM_FILES__", &root.replace('\'', "''"))
}

#[cfg(target_os = "windows")]
fn installed_tool(cancel: Option<&AtomicBool>) -> Result<PathBuf, String> {
    use std::os::windows::ffi::OsStringExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut system = [0u16; 32768];
    let length = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
    if length == 0 || length >= system.len() {
        return Err("Windows system directory unavailable".into());
    }
    let powershell = PathBuf::from(std::ffi::OsString::from_wide(&system[..length]))
        .join("WindowsPowerShell/v1.0/powershell.exe");
    let script = native_probe_script(&native_program_files()?.to_string_lossy());
    let args = [
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        script.as_str(),
    ]
    .map(String::from)
    .to_vec();
    let output = run_bounded(&powershell, &args, Duration::from_secs(12), cancel)?;
    let value: serde_json::Value = serde_json::from_str(&output)
        .map_err(|_| "Invalid signed Windows USB client probe reply")?;
    let path = value
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or("Missing Windows USB client path")?;
    parse_version(
        value
            .get("client_version")
            .and_then(|v| v.as_str())
            .ok_or("Missing Windows USB client version")?,
    )?;
    verified_driver_release(
        value
            .get("driver_sha256")
            .and_then(|v| v.as_str())
            .ok_or("Missing Windows USB driver identity")?,
    )?;
    Ok(PathBuf::from(path))
}

// Static script: no busid, port, remote data, environment-selected command or
// downloaded executable is evaluated. Authenticode checks happen before usbip
// can run. Protect the installation and DLL search directory against reparse
// points, unprivileged owners and writable allow ACEs. An administrator remains
// inside the Windows host trust boundary.
#[cfg(any(target_os = "windows", test))]
const PROBE_SCRIPT: &str = r#"
$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
try {
  $trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
  function Check-Path([string]$p) {
    $item=Get-Item -LiteralPath $p -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {throw 'USBip installation must not contain reparse points'}
    $acl=Get-Acl -LiteralPath $p
    $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($trusted -notcontains $owner) {throw 'USBip installation requires an administrator-owned standard directory'}
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
      if (($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) {continue}
      if ($rule.AccessControlType -eq 'Allow' -and ($rule.FileSystemRights -band 0x000D0156) -ne 0 -and $trusted -notcontains $rule.IdentityReference.Value) {throw 'USBip installation must not be writable by ordinary users'}
    }
  }
  $root='__AIXNN_NATIVE_PROGRAM_FILES__'
  $directory=Join-Path $root 'USBip'; $tool=Join-Path $directory 'usbip.exe'
  Check-Path $root; Check-Path $directory; Check-Path $tool
  foreach($dll in Get-ChildItem -LiteralPath $directory -Filter '*.dll' -File) {Check-Path $dll.FullName}
  if ((Get-AuthenticodeSignature -LiteralPath $tool).Status -ne 'Valid') {throw 'Install the official EV-signed usbip-win2 release'}
  $version=[Diagnostics.FileVersionInfo]::GetVersionInfo($tool)
  if ($version.CompanyName -ne 'usbip-win2' -or $version.OriginalFilename -ne 'usbip.exe') {throw 'The installed client is not usbip-win2'}
  $driver=Get-CimInstance Win32_SystemDriver -Filter "Name='usbip2_ude'"
  if ($null -eq $driver -or $driver.State -ne 'Running') {throw 'The separately installed usbip-win2 USB driver is not running'}
  $driverPath=$driver.PathName.Trim('"')
  if ($driverPath.StartsWith('\??\')) {$driverPath=$driverPath.Substring(4)}
  if ($driverPath.StartsWith('\SystemRoot\',[StringComparison]::OrdinalIgnoreCase)) {$driverPath=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)) $driverPath.Substring(12)}
  Check-Path $driverPath
  # Windows uses an installed catalog signature before an embedded signature.
  # Official .sys files embed WDKTestCert, but their installed catalogs are
  # signed by Microsoft Windows Hardware Compatibility Publisher.
  $signature=Get-AuthenticodeSignature -LiteralPath $driverPath
  if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|,\s*)CN=Microsoft Windows Hardware Compatibility Publisher(,|$)') {throw 'The installed USB/IP driver must have a valid Microsoft hardware catalog signature'}
  $driverHash=(Get-FileHash -LiteralPath $driverPath -Algorithm SHA256).Hash
  @{path=$tool;client_version=('{0}.{1}.{2}.{3}' -f $version.FileMajorPart,$version.FileMinorPart,$version.FileBuildPart,$version.FilePrivatePart);driver_sha256=$driverHash} | ConvertTo-Json -Compress
} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
"#;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_installation_probe_uses_the_windows_known_folder_literal() {
        let script = native_probe_script("C:\\Vendor's Programs");
        assert!(script.contains("$root='C:\\Vendor''s Programs'"));
        assert!(!script.contains("SpecialFolder]::ProgramFiles"));
        assert!(!script.contains("__AIXNN_NATIVE_PROGRAM_FILES__"));
        assert!(!script.contains("$env:Program"));
    }
    fn addresses() -> (SocketAddr, SocketAddr) {
        (
            "127.0.0.1:45454".parse().unwrap(),
            "127.0.0.1:50001".parse().unwrap(),
        )
    }
    fn row(source: SocketAddr, destination: SocketAddr, pid: u32) -> Vec<u8> {
        let mut row = vec![0; 24];
        row[..4].copy_from_slice(&5u32.to_ne_bytes());
        let SocketAddr::V4(source) = source else {
            unreachable!()
        };
        let SocketAddr::V4(destination) = destination else {
            unreachable!()
        };
        row[4..8].copy_from_slice(&source.ip().octets());
        row[8..10].copy_from_slice(&source.port().to_be_bytes());
        row[12..16].copy_from_slice(&destination.ip().octets());
        row[16..18].copy_from_slice(&destination.port().to_be_bytes());
        row[20..24].copy_from_slice(&pid.to_ne_bytes());
        row
    }
    #[test]
    fn tcp_owner_requires_reverse_exact_tuple_and_system() {
        let (local, peer) = addresses();
        let table = |r: Vec<u8>| [1u32.to_ne_bytes().to_vec(), r].concat();
        assert!(tcp_table_peer_is_system(&table(row(peer, local, 4)), local, peer).unwrap());
        assert!(!tcp_table_peer_is_system(&table(row(peer, local, 999)), local, peer).unwrap());
        assert!(!tcp_table_peer_is_system(&table(row(local, peer, 4)), local, peer).unwrap());
        assert!(!tcp_table_peer_is_system(
            &table(row("127.0.0.1:50002".parse().unwrap(), local, 4)),
            local,
            peer
        )
        .unwrap());
    }
    #[test]
    fn tcp_owner_rejects_truncation_duplicates_and_nonloopback() {
        let (local, peer) = addresses();
        let r = row(peer, local, 4);
        assert!(tcp_table_peer_is_system(&[1, 0, 0], local, peer).is_err());
        assert!(tcp_table_peer_is_system(&1u32.to_ne_bytes(), local, peer).is_err());
        assert!(tcp_table_peer_is_system(
            &[2u32.to_ne_bytes().to_vec(), r.clone(), r].concat(),
            local,
            peer
        )
        .is_err());
        assert!(validate_loopback_pair("0.0.0.0:45454".parse().unwrap(), peer).is_err());
        assert!(validate_loopback_pair("[::1]:45454".parse().unwrap(), peer).is_err());
    }
    #[test]
    fn cli_is_exact_scoped_and_terse() {
        let args = attach_args("session_alias", 45454);
        assert_eq!(
            args,
            [
                "--tcp-port",
                "45454",
                "attach",
                "--remote",
                "127.0.0.1",
                "--bus-id",
                "session_alias",
                "--once",
                "--terse"
            ]
        );
        let stop = stop_args("session_alias", 45454);
        assert_eq!(stop.last().unwrap(), "--stop");
        assert!(!stop
            .iter()
            .any(|s| s == "--all" || s == "--stop-all" || s == "detach"));
        for s in [
            "",
            "0",
            "256",
            "1\n2",
            "successfully attached to port 1",
            "-1",
        ] {
            assert!(parse_attached_port(s).is_err());
        }
        assert_eq!(parse_attached_port("255\r\n").unwrap(), 255);
        assert!(validate_location("a;whoami", 45454).is_err());
        assert!(validate_location("safe_alias", 1023).is_err());
    }
    #[test]
    fn minimum_excludes_known_faulty_driver_releases() {
        assert!(parse_version("0.9.7.8").is_err());
        assert!(parse_version("0.9.8.0").is_err());
        assert!(parse_version("0.9.8.1").is_ok());
        for value in ["0.9.8", "v.0.9.8.1", "0.9.8.1 extra", "0.9.8.65536"] {
            assert!(parse_version(value).is_err());
        }
    }
    #[test]
    fn official_driver_identity_does_not_depend_on_nonexistent_pe_versions() {
        for digest in [
            "abd4fc43dce40e027e4acc884cbfe92433e026206f6565c5ee5284a39441169a",
            "38C64546938EA99B6C3EC69F3E5169AD79AFC47A59FACEB51CFB35D038E249A2",
        ] {
            assert_eq!(verified_driver_release(digest).unwrap(), "0.9.8.1");
        }
        assert!(verified_driver_release(&"0".repeat(64)).is_err());
        assert!(verified_driver_release("0.9.8.1").is_err());
    }
    #[cfg(unix)]
    #[test]
    fn worker_bounds_output_timeout_and_cancellation() {
        let command = |s: &str| vec!["-c".into(), s.into()];
        assert_eq!(
            run_bounded(
                Path::new("/bin/sh"),
                &command("printf '7\\n'"),
                Duration::from_secs(1),
                None
            )
            .unwrap(),
            "7\n"
        );
        assert!(run_bounded(
            Path::new("/bin/sh"),
            &command("while :; do printf '0123456789'; done"),
            Duration::from_secs(2),
            None
        )
        .unwrap_err()
        .contains("exceeds"));
        assert!(run_bounded(
            Path::new("/bin/sh"),
            &command("while :; do :; done"),
            Duration::from_millis(40),
            None
        )
        .unwrap_err()
        .contains("timed out"));
        let cancelled = AtomicBool::new(true);
        assert!(run_bounded(
            Path::new("/bin/sh"),
            &command("while :; do :; done"),
            Duration::from_secs(1),
            Some(&cancelled)
        )
        .unwrap_err()
        .contains("cancelled"));
    }
}
