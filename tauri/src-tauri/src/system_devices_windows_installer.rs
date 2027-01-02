//! User-requested, pinned usbip-win2 setup. Never executes on a non-Windows host.
//! Sources: official v.0.9.8.1 release assets/digests (2026-10-27), and
//! https://learn.microsoft.com/windows/win32/api/shellapi/ns-shellapi-shellexecuteinfow
//! https://learn.microsoft.com/windows/win32/api/wow64apiset/nf-wow64apiset-iswow64process2
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

const MAX_BYTES: u64 = 32 * 1024 * 1024;
const MAX_REDIRECTS: usize = 4;
#[cfg(target_os = "windows")]
static INSTALLING: AtomicBool = AtomicBool::new(false);

struct InstallGuard(&'static AtomicBool);
impl InstallGuard {
    fn acquire(state: &'static AtomicBool) -> Result<Self, String> {
        state
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| "Windows USB setup is already in progress".to_owned())?;
        Ok(Self(state))
    }
}
impl Drop for InstallGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct Package {
    filename: &'static str,
    url: &'static str,
    bytes: u64,
    sha256: &'static str,
}
// The native OS machine value, not the executable target or environment.
fn package_for_machine(native_machine: u16) -> Result<Package, String> {
    match native_machine {
        0x8664 => Ok(Package {
            filename: "USBip-0.9.8.1-x64.exe",
            url: "https://github.com/vadimgrn/usbip-win2/releases/download/v.0.9.8.1/USBip-0.9.8.1-x64.exe",
            bytes: 26_083_632,
            sha256: "38cad6d4432b52d5bb9409d9ad03b72fdffc4ada4cd3a48fbeca1a2752a8518a",
        }),
        0xaa64 => Ok(Package {
            filename: "USBip-0.9.8.1-arm64.exe",
            url: "https://github.com/vadimgrn/usbip-win2/releases/download/v.0.9.8.1/USBip-0.9.8.1-arm64.exe",
            bytes: 19_060_408,
            sha256: "cab7ff97f79275eeb5c5b8bb2eb3111ff6b6c4eead07d9bec9be5bd1e3a35800",
        }),
        _ => Err("Native Windows USB receiving requires an x64 or ARM64 Windows system. No compatible installer was selected.".into()),
    }
}

fn allowed_download_url(url: &reqwest::Url) -> bool {
    url.scheme() == "https"
        && matches!(
            url.host_str(),
            Some("github.com" | "release-assets.githubusercontent.com")
        )
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}
fn redirect_allowed(url: &reqwest::Url, previous: usize) -> bool {
    previous < MAX_REDIRECTS && allowed_download_url(url)
}

struct StagingDirectory(PathBuf);
impl StagingDirectory {
    fn create() -> Result<Self, String> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|e| e.to_string())?;
        let token: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("aixnn-usb-setup-{token}"));
        let builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        let mut builder = builder;
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&path)
            .map_err(|e| format!("Unable to stage Windows USB setup: {e}"))?;
        Ok(Self(path))
    }
}
impl Drop for StagingDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn check_size(size: u64, expected: u64) -> Result<(), String> {
    if size > MAX_BYTES || size > expected {
        return Err("Windows USB installer exceeds the verified size limit. Try again.".into());
    }
    Ok(())
}

/// Verify the final locked file, rather than trusting Content-Length or a
/// digest computed before another writer could replace the staged payload.
fn verify_file(file: &mut File, package: &Package) -> Result<(), String> {
    let mut hasher = Sha256::new();
    let mut length = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buffer)
            .map_err(|e| format!("Unable to verify USB installer: {e}"))?;
        if n == 0 {
            break;
        }
        length += n as u64;
        check_size(length, package.bytes)?;
        hasher.update(&buffer[..n]);
    }
    let hash = format!("{:x}", hasher.finalize());
    if length != package.bytes || hash != package.sha256 {
        return Err("Windows USB installer verification failed. Nothing was installed; try downloading again.".into());
    }
    Ok(())
}

async fn download(package: &Package, path: &Path) -> Result<File, String> {
    let url = reqwest::Url::parse(package.url).map_err(|_| "Invalid pinned USB installer URL")?;
    if !allowed_download_url(&url) {
        return Err("Unexpected USB installer source".into());
    }
    let client = reqwest::Client::builder()
        .https_only(true)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(180))
        .user_agent("Aixnn-driver-setup")
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if redirect_allowed(attempt.url(), attempt.previous().len()) {
                attempt.follow()
            } else {
                attempt.error("USB installer redirect was blocked")
            }
        }))
        .build()
        .map_err(|e| format!("Unable to download USB setup: {e}"))?;
    let response = client
        .get(url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        // Do not disclose signed asset redirect URLs in an error message.
        .map_err(|e| {
            format!(
                "Unable to download USB setup. Check your connection and retry: {}",
                e.without_url()
            )
        })?;
    if response.status() != reqwest::StatusCode::OK || !allowed_download_url(response.url()) {
        return Err("Unexpected USB installer response. Try again.".into());
    }
    save_response(response, package, path).await
}

async fn save_response(
    mut response: reqwest::Response,
    package: &Package,
    path: &Path,
) -> Result<File, String> {
    if response
        .content_length()
        .is_some_and(|n| n != package.bytes || n > MAX_BYTES)
    {
        return Err("Windows USB installer has an unexpected download size. Try again.".into());
    }
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut output = options
        .open(path)
        .map_err(|e| format!("Unable to save USB installer: {e}"))?;
    let mut length = 0u64;
    while let Some(chunk) = response.chunk().await.map_err(|e| {
        format!(
            "USB installer download interrupted. Retry: {}",
            e.without_url()
        )
    })? {
        length += chunk.len() as u64;
        check_size(length, package.bytes)?;
        output
            .write_all(&chunk)
            .map_err(|e| format!("Unable to save USB installer: {e}"))?;
    }
    output
        .sync_all()
        .map_err(|e| format!("Unable to save USB installer: {e}"))?;
    drop(output);
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Preserve the exact verified bytes through execution/UAC. No other
        // handle may modify, replace or delete the executable while held.
        options.share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ);
    }
    let mut locked = options
        .open(path)
        .map_err(|e| format!("Unable to lock USB installer for verification: {e}"))?;
    verify_file(&mut locked, package)?;
    Ok(locked)
}

#[cfg(target_os = "windows")]
pub(super) fn open() -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, WAIT_OBJECT_0},
        System::Threading::{GetCurrentProcess, WaitForSingleObject, INFINITE},
        UI::Shell::{
            ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
        },
    };
    // windows-sys gates this API on a feature the application does not need
    // otherwise. Its ABI is stable on all supported Windows versions (>=1903).
    #[link(name = "kernel32")]
    extern "system" {
        fn IsWow64Process2(
            process: isize,
            process_machine: *mut u16,
            native_machine: *mut u16,
        ) -> i32;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(reserved: *mut std::ffi::c_void, flags: u32) -> i32;
        fn CoUninitialize();
    }
    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }
    let guard = InstallGuard::acquire(&INSTALLING)?;
    let mut process_machine = 0;
    let mut native_machine = 0;
    if unsafe {
        IsWow64Process2(
            GetCurrentProcess(),
            &mut process_machine,
            &mut native_machine,
        )
    } == 0
    {
        return Err(format!(
            "Unable to determine native Windows architecture ({}). No installer was selected.",
            unsafe { GetLastError() }
        ));
    }
    let package = package_for_machine(native_machine)?;
    let stage = StagingDirectory::create()?;
    let path = stage.0.join(package.filename);
    // `act` runs on the command's blocking worker, never on the WebView thread.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Unable to start USB setup download: {e}"))?;
    let locked = runtime.block_on(download(&package, &path))?;
    drop(runtime);
    // ShellExecuteEx may use COM extensions. Balance both S_OK and S_FALSE;
    // RPC_E_CHANGED_MODE means this worker already has a different apartment.
    let com_result = unsafe { CoInitializeEx(std::ptr::null_mut(), 2 | 4) };
    if com_result < 0 && com_result != 0x80010106u32 as i32 {
        return Err(format!(
            "Unable to initialize Windows setup ({com_result:#x}). Try again."
        ));
    }
    let _com = ComGuard(com_result >= 0);

    // Create the monitor before launching: a thread creation failure must not
    // orphan a running installer or release its operation guard/source file.
    let (send, receive) = std::sync::mpsc::channel::<isize>();
    let monitor = std::thread::Builder::new()
        .name("usb-setup-monitor".into())
        .spawn(move || {
            if let Ok(process) = receive.recv() {
                // No timeout/kill for a user-controlled installation wizard.
                let result = unsafe { WaitForSingleObject(process, INFINITE) };
                unsafe {
                    CloseHandle(process);
                }
                if result != WAIT_OBJECT_0 {
                    // Do not delete an installer's source while its exit is
                    // unconfirmed. Restarting Aixnn allows another attempt.
                    std::mem::forget(locked);
                    std::mem::forget(stage);
                    std::mem::forget(guard);
                    return;
                }
            }
            drop(locked);
            drop(stage);
            drop(guard);
        })
        .map_err(|e| format!("Unable to monitor USB setup: {e}"))?;

    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let directory: Vec<u16> = path
        .parent()
        .ok_or("Missing installer directory")?
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpDirectory = directory.as_ptr();
    info.nShow = 1; // SW_SHOWNORMAL. No silent switches, command shell or GUI elevation.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let code = unsafe { GetLastError() };
        drop(send);
        let _ = monitor.join(); // cancellation/failure is immediately retryable
        return Err(if code == ERROR_CANCELLED {
            "Windows USB installation was cancelled. You can click Install to try again.".into()
        } else {
            format!("Unable to open Windows USB setup ({code}). You can retry installation.")
        });
    }
    if info.hProcess == 0 {
        // Direct .exe/runas launches supply a process handle. If Windows ever
        // violates this expectation, retain the payload rather than deleting
        // a source file a bootstrapper might still need.
        std::mem::forget(send);
        return Err("Windows opened USB setup without a monitor handle. Complete setup and restart Aixnn before trying again.".into());
    }
    send.send(info.hProcess)
        .map_err(|_| "USB setup monitor stopped unexpectedly")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn uses_native_os_machine_and_fixed_verified_packages() {
        let x64 = package_for_machine(0x8664).unwrap();
        let arm = package_for_machine(0xaa64).unwrap();
        assert!(x64.url.ends_with(x64.filename));
        assert!(arm.url.ends_with(arm.filename));
        assert!(x64.filename.ends_with("-x64.exe"));
        assert!(arm.filename.ends_with("-arm64.exe"));
        assert_eq!(
            x64.sha256,
            "38cad6d4432b52d5bb9409d9ad03b72fdffc4ada4cd3a48fbeca1a2752a8518a"
        );
        assert_eq!(
            arm.sha256,
            "cab7ff97f79275eeb5c5b8bb2eb3111ff6b6c4eead07d9bec9be5bd1e3a35800"
        );
        for machine in [0, 0x014c, 0x01c4, 0xffff] {
            assert!(package_for_machine(machine).is_err());
        }
    }
    #[test]
    fn rejects_untrusted_hosts_schemes_ports_credentials_and_redirect_loops() {
        for url in [
            "http://github.com/a",
            "https://github.com.evil.test/a",
            "https://objects.githubusercontent.com/a",
            "https://evil.test/a",
            "https://github.com:444/a",
            "https://user:secret@github.com/a",
            "https://github.com/a#fragment",
        ] {
            assert!(!allowed_download_url(&url.parse().unwrap()), "{url}");
        }
        for url in [
            "https://github.com/a",
            "https://release-assets.githubusercontent.com/a?signature=123",
        ] {
            let url = url.parse().unwrap();
            assert!(redirect_allowed(&url, 1));
            assert!(!redirect_allowed(&url, MAX_REDIRECTS));
        }
    }
    #[test]
    fn rejects_corrupt_truncated_or_oversized_files_and_cleans_staging() {
        let stage = StagingDirectory::create().unwrap();
        let root = stage.0.clone();
        let path = root.join("fixture.exe");
        let package = Package {
            filename: "fixture.exe",
            url: "https://github.com/fixture",
            bytes: 3,
            sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        };
        for (bytes, valid) in [
            (b"abc".as_slice(), true),
            (b"abd".as_slice(), false),
            (b"ab".as_slice(), false),
            (b"abcd".as_slice(), false),
        ] {
            std::fs::write(&path, bytes).unwrap();
            assert_eq!(
                verify_file(&mut File::open(&path).unwrap(), &package).is_ok(),
                valid
            );
        }
        assert!(check_size(MAX_BYTES + 1, MAX_BYTES + 2).is_err());
        drop(stage);
        assert!(!root.exists());
    }
    #[test]
    fn global_guard_spans_workers_and_releases_for_retry_after_failure_or_exit() {
        let state: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let guard = InstallGuard::acquire(state).unwrap();
        assert!(InstallGuard::acquire(state).is_err());
        std::thread::spawn(move || {
            assert!(InstallGuard::acquire(state).is_err());
            drop(guard);
        })
        .join()
        .unwrap();
        assert!(InstallGuard::acquire(state).is_ok());
    }
    #[tokio::test]
    async fn verifies_streamed_download_and_rejects_disconnect_corruption_and_chunked_overflow() {
        let package = Package {
            filename: "fixture.exe",
            url: "https://github.com/fixture",
            bytes: 3,
            sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        };
        for (reply, valid) in [
            ("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc", true),
            ("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabd", false),
            ("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nab", false),
            ("HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nabc", false),
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nabcd\r\n0\r\n\r\n", false),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut request = [0; 4096];
                assert!(stream.read(&mut request).unwrap() > 0);
                stream.write_all(reply.as_bytes()).unwrap();
            });
            // Only the body saver is given the local test response. The
            // production downloader always enforces its HTTPS/host policy.
            let response = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(3)).build().unwrap()
                .get(format!("http://{address}/fixture")).send().await.unwrap();
            let stage = StagingDirectory::create().unwrap();
            let root = stage.0.clone();
            let result = save_response(response, &package, &root.join(package.filename)).await;
            assert_eq!(result.is_ok(), valid, "{reply}");
            drop(result);
            drop(stage);
            assert!(!root.exists());
            server.join().unwrap();
        }
        let stage = StagingDirectory::create().unwrap();
        let untrusted = Package {
            url: "http://localhost/never-requested",
            ..package
        };
        assert!(download(&untrusted, &stage.0.join("blocked.exe"))
            .await
            .unwrap_err()
            .contains("Unexpected USB installer source"));
        assert!(!stage.0.join("blocked.exe").exists());
    }
}
