//! Windows Wintun adapter owned by a short-lived elevated helper. The desktop
//! process retains all account credentials and end-to-end encryption keys.
use super::frame::{
    read_frame, write_frame, ERROR as FRAME_ERROR, PACKET as FRAME_PACKET, READY as FRAME_READY,
};
use super::{validate_overlay_address, VirtualLanConfig, MAX_PACKET};
use ipnet::Ipv4Net;
use sha2::{Digest, Sha256};
use std::ffi::{c_void, OsStr, OsString};
use std::io;
use std::io::Read;
use std::net::Ipv4Addr;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::process::Command;
use std::ptr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
use tokio::sync::{mpsc, oneshot, Mutex};
use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, HANDLE};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, TokenElevation, TokenUser, TOKEN_ELEVATION, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetProcessId, OpenProcess, OpenProcessToken,
    WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

const WINTUN_SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
const ERROR_NO_MORE_ITEMS: i32 = 259;
const ERROR_HANDLE_EOF: i32 = 38;
const PIPE_PREFIX: &str = r"\\.\pipe\aixnn-vlan-";

#[link(name = "Iphlpapi")]
extern "system" {
    fn ConvertInterfaceLuidToIndex(luid: *const u64, index: *mut u32) -> u32;
    fn GetBestInterface(destination: u32, index: *mut u32) -> u32;
}
#[link(name = "Kernel32")]
extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, length: u32) -> u32;
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(Some(0)).collect()
}

fn same_user_process(pid: u32) -> Result<bool, String> {
    unsafe fn token_user(process: HANDLE) -> Result<Vec<usize>, String> {
        let mut token = 0;
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return Err(format!("OpenProcessToken: {}", io::Error::last_os_error()));
        }
        let mut length = 0;
        GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut length);
        if (length as usize) < std::mem::size_of::<TOKEN_USER>() {
            CloseHandle(token);
            return Err("Windows did not return a complete user token".into());
        }
        // TOKEN_USER contains a pointer, so byte storage must be pointer-aligned.
        let words = (length as usize).div_ceil(std::mem::size_of::<usize>());
        let mut result = vec![0usize; words];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            result.as_mut_ptr().cast(),
            length,
            &mut length,
        );
        CloseHandle(token);
        if ok == 0 {
            return Err(format!(
                "GetTokenInformation: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(result)
    }
    unsafe {
        let other = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if other == 0 {
            return Err(format!("OpenProcess peer: {}", io::Error::last_os_error()));
        }
        let own = token_user(GetCurrentProcess());
        let their = token_user(other);
        CloseHandle(other);
        let own = own?;
        let their = their?;
        let own_sid = (*(own.as_ptr() as *const TOKEN_USER)).User.Sid;
        let their_sid = (*(their.as_ptr() as *const TOKEN_USER)).User.Sid;
        if own_sid.is_null() || their_sid.is_null() {
            return Err("Windows user SID missing".into());
        }
        Ok(EqualSid(own_sid, their_sid) != 0)
    }
}

fn is_elevated() -> Result<bool, String> {
    unsafe {
        let mut token = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut size = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        );
        CloseHandle(token);
        if ok == 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        Ok(elevation.TokenIsElevated != 0)
    }
}

struct ProcessHandle(HANDLE);
impl Drop for ProcessHandle {
    fn drop(&mut self) {
        unsafe {
            if self.0 != 0 {
                CloseHandle(self.0);
            }
        }
    }
}

fn launch_helper(pipe: &str, config: &VirtualLanConfig) -> Result<ProcessHandle, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let file = wide(exe.as_os_str());
    let verb = wide(OsStr::new("runas"));
    let args = format!(
        "--virtual-lan-helper {pipe} {} {} {}",
        config.virtual_ip,
        config.cidr,
        unsafe { GetCurrentProcessId() }
    );
    let parameters = wide(OsStr::new(&args));
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = parameters.as_ptr();
    info.nShow = SW_HIDE;
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return Err(format!(
            "Administrator authorization for the virtual adapter was denied or failed: {}",
            io::Error::last_os_error()
        ));
    }
    if info.hProcess == 0 {
        return Err("Windows did not return the helper process handle".into());
    }
    Ok(ProcessHandle(info.hProcess))
}

pub struct Tun {
    packet_rx: Mutex<mpsc::Receiver<io::Result<Vec<u8>>>>,
    packet_tx: mpsc::Sender<(Vec<u8>, oneshot::Sender<io::Result<()>>)>,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
    pub name: String,
    _helper: ProcessHandle,
}

impl Tun {
    pub fn open(config: &VirtualLanConfig) -> Result<Self, String> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|e| e.to_string())?;
        let suffix = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let pipe_name = format!("{PIPE_PREFIX}{suffix}");
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&pipe_name)
            .map_err(|e| e.to_string())?;
        let helper = launch_helper(&pipe_name, config)?;
        let expected_pid = unsafe { GetProcessId(helper.0) };
        if expected_pid == 0 {
            return Err("cannot identify elevated helper".into());
        }
        let runtime = tokio::runtime::Handle::current();
        let (server, name) = runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(60), async {
                server.connect().await.map_err(|e| e.to_string())?;
                let mut actual_pid = 0;
                let ok = unsafe {
                    GetNamedPipeClientProcessId(server.as_raw_handle() as HANDLE, &mut actual_pid)
                };
                if ok == 0 || actual_pid != expected_pid || !same_user_process(actual_pid)? {
                    return Err(
                        "elevated virtual LAN helper identity did not match this Windows user"
                            .into(),
                    );
                }
                let mut server = server;
                let (kind, data) = read_frame(&mut server).await.map_err(|e| e.to_string())?;
                if kind == FRAME_ERROR {
                    return Err(format!(
                        "virtual LAN helper: {}",
                        String::from_utf8_lossy(&data)
                    ));
                }
                if kind != FRAME_READY {
                    return Err("virtual LAN helper did not confirm adapter setup".into());
                }
                let name = String::from_utf8(data).map_err(|_| "invalid adapter name")?;
                if !name.starts_with("aixnn-") || name.len() > 64 {
                    return Err("invalid adapter name from helper".into());
                }
                Ok((server, name))
            })
            .await
            .map_err(|_| "administrator authorization or adapter setup timed out".to_string())?
        })?;
        let (mut reader, mut writer) = tokio::io::split(server);
        let (reader_tx, packet_rx) = mpsc::channel(64);
        let reader_task = tokio::spawn(async move {
            loop {
                let frame = read_frame(&mut reader).await;
                let terminal = frame.is_err();
                let message = match frame {
                    Ok((FRAME_PACKET, packet))
                        if !packet.is_empty() && packet.len() <= MAX_PACKET =>
                    {
                        Ok(packet)
                    }
                    Ok((FRAME_ERROR, message)) => Err(io::Error::other(
                        String::from_utf8_lossy(&message).to_string(),
                    )),
                    Ok(_) => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected helper frame",
                    )),
                    Err(error) => Err(error),
                };
                let terminal = terminal || message.is_err();
                if reader_tx.send(message).await.is_err() || terminal {
                    break;
                }
            }
        });
        let (packet_tx, mut writer_rx) =
            mpsc::channel::<(Vec<u8>, oneshot::Sender<io::Result<()>>)>(64);
        let writer_task = tokio::spawn(async move {
            while let Some((packet, acknowledgement)) = writer_rx.recv().await {
                let result = write_frame(&mut writer, FRAME_PACKET, &packet).await;
                let failed = result.is_err();
                let _ = acknowledgement.send(result);
                if failed {
                    break;
                }
            }
        });
        Ok(Self {
            packet_rx: Mutex::new(packet_rx),
            packet_tx,
            reader_task,
            writer_task,
            name,
            _helper: helper,
        })
    }

    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let packet = self.packet_rx.lock().await.recv().await.ok_or_else(|| {
            io::Error::new(io::ErrorKind::BrokenPipe, "virtual LAN helper closed")
        })??;
        if packet.len() > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "helper packet exceeds receive buffer",
            ));
        }
        buf[..packet.len()].copy_from_slice(&packet);
        Ok(packet.len())
    }

    pub async fn write(&self, packet: &[u8]) -> io::Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.packet_tx
            .send((packet.to_vec(), ack_tx))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "virtual LAN helper writer closed",
                )
            })?;
        ack_rx.await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "virtual LAN helper writer stopped",
            )
        })?
    }
}

impl Drop for Tun {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

type AdapterHandle = *mut c_void;
type SessionHandle = *mut c_void;
type CreateAdapter =
    unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> AdapterHandle;
type CloseAdapter = unsafe extern "system" fn(AdapterHandle);
type GetAdapterLuid = unsafe extern "system" fn(AdapterHandle, *mut u64);
type StartSession = unsafe extern "system" fn(AdapterHandle, u32) -> SessionHandle;
type EndSession = unsafe extern "system" fn(SessionHandle);
type GetReadWaitEvent = unsafe extern "system" fn(SessionHandle) -> HANDLE;
type ReceivePacket = unsafe extern "system" fn(SessionHandle, *mut u32) -> *mut u8;
type ReleaseReceivePacket = unsafe extern "system" fn(SessionHandle, *const u8);
type AllocateSendPacket = unsafe extern "system" fn(SessionHandle, u32) -> *mut u8;
type SendPacket = unsafe extern "system" fn(SessionHandle, *const u8);

struct Wintun {
    _locked_dll: std::fs::File,
    module: isize,
    adapter: AdapterHandle,
    session: SessionHandle,
    close_adapter: CloseAdapter,
    end_session: EndSession,
    wait_event: HANDLE,
    receive: ReceivePacket,
    release_receive: ReleaseReceivePacket,
    allocate_send: AllocateSendPacket,
    send: SendPacket,
    name: String,
    ip: Ipv4Addr,
    cidr: Ipv4Net,
    configured: bool,
    route_owned: bool,
}
unsafe impl Send for Wintun {}
unsafe impl Sync for Wintun {}

fn run_netsh(args: &[&str]) -> Result<(), String> {
    // A privileged helper must not search a user-controlled PATH for netsh.
    let mut directory = [0u16; 32768];
    let size =
        unsafe { GetSystemDirectoryW(directory.as_mut_ptr(), directory.len() as u32) } as usize;
    if size == 0 || size >= directory.len() {
        return Err("cannot resolve protected Windows system directory".into());
    }
    let program =
        std::path::PathBuf::from(OsString::from_wide(&directory[..size])).join("netsh.exe");
    let mut command = Command::new(&program);
    command.args(args);
    // Avoid flashing a console window when running netsh.exe from the GUI host.
    crate::configure_background_command(&mut command);
    let output = command.output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        // netsh often writes Windows configuration errors to stdout.
        // Bound both streams; this command contains only local adapter settings.
        let bounded_output = |bytes: &[u8]| {
            let mut result = String::new();
            for character in String::from_utf8_lossy(bytes).chars() {
                if result.len() + character.len_utf8() > 500 {
                    break;
                }
                result.push(character);
            }
            result
        };
        let stdout = bounded_output(&output.stdout);
        let stderr = bounded_output(&output.stderr);
        return Err(format!(
            "netsh {:?} failed ({}): stdout={stdout}; stderr={stderr}",
            args, output.status,
        ));
    }
    Ok(())
}

// A newly connected adapter and its on-link route may become usable after
// Windows finishes link notification/DAD. Never report READY until it wins.
unsafe fn wait_for_overlay_route(destination: u32, expected: u32, timeout: Duration) -> (u32, u32) {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let mut best = 0u32;
        let result = GetBestInterface(destination, &mut best);
        if (result == 0 && best == expected) || std::time::Instant::now() >= deadline {
            return (result, best);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

impl Wintun {
    unsafe fn symbol<T: Copy>(module: isize, name: &'static [u8]) -> Result<T, String> {
        let value = GetProcAddress(module, name.as_ptr());
        if value.is_none() {
            return Err(format!(
                "Wintun export {} is missing",
                String::from_utf8_lossy(name)
            ));
        }
        Ok(std::mem::transmute_copy(&value))
    }

    fn open(name: &str, ip: Ipv4Addr, cidr: Ipv4Net) -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let dll = exe
            .parent()
            .ok_or("cannot locate application directory")?
            .join("wintun.dll");
        let metadata = std::fs::symlink_metadata(&dll)
            .map_err(|e| format!("bundled Wintun DLL missing: {e}"))?;
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            return Err("Wintun DLL must be a regular bundled file".into());
        }
        let mut locked_dll = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&dll)
            .map_err(|e| format!("cannot lock bundled Wintun DLL against replacement: {e}"))?;
        let mut bytes = Vec::new();
        locked_dll
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if format!("{:x}", Sha256::digest(&bytes)) != WINTUN_SHA256 {
            return Err("bundled Wintun DLL hash differs from the official 0.14.1 binary".into());
        }
        let path = wide(dll.as_os_str());
        let module = unsafe {
            LoadLibraryExW(
                path.as_ptr(),
                0,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
            )
        };
        if module == 0 {
            return Err(format!(
                "Wintun load failed: {}",
                io::Error::last_os_error()
            ));
        }
        let exports = (|| unsafe {
            let create: CreateAdapter = Self::symbol(module, b"WintunCreateAdapter\0")?;
            let close_adapter: CloseAdapter = Self::symbol(module, b"WintunCloseAdapter\0")?;
            let get_luid: GetAdapterLuid = Self::symbol(module, b"WintunGetAdapterLUID\0")?;
            let start: StartSession = Self::symbol(module, b"WintunStartSession\0")?;
            let end_session: EndSession = Self::symbol(module, b"WintunEndSession\0")?;
            let get_event: GetReadWaitEvent = Self::symbol(module, b"WintunGetReadWaitEvent\0")?;
            let receive: ReceivePacket = Self::symbol(module, b"WintunReceivePacket\0")?;
            let release_receive: ReleaseReceivePacket =
                Self::symbol(module, b"WintunReleaseReceivePacket\0")?;
            let allocate_send: AllocateSendPacket =
                Self::symbol(module, b"WintunAllocateSendPacket\0")?;
            let send: SendPacket = Self::symbol(module, b"WintunSendPacket\0")?;
            Ok::<_, String>((
                create,
                close_adapter,
                get_luid,
                start,
                end_session,
                get_event,
                receive,
                release_receive,
                allocate_send,
                send,
            ))
        })();
        let (
            create,
            close_adapter,
            get_luid,
            start,
            end_session,
            get_event,
            receive,
            release_receive,
            allocate_send,
            send,
        ) = match exports {
            Ok(exports) => exports,
            Err(error) => {
                unsafe {
                    FreeLibrary(module);
                }
                return Err(error);
            }
        };
        unsafe {
            let adapter_name = wide(OsStr::new(name));
            let type_name = wide(OsStr::new("aixnn virtual LAN"));
            let adapter = create(adapter_name.as_ptr(), type_name.as_ptr(), ptr::null());
            if adapter.is_null() {
                let error = io::Error::last_os_error();
                FreeLibrary(module);
                return Err(format!("Wintun adapter creation failed: {error}"));
            }
            let mut device = Self {
                _locked_dll: locked_dll,
                module,
                adapter,
                session: ptr::null_mut(),
                close_adapter,
                end_session,
                wait_event: 0,
                receive,
                release_receive,
                allocate_send,
                send,
                name: name.into(),
                ip,
                cidr,
                configured: false,
                route_owned: false,
            };
            // Wintun stays media-disconnected until a session registers its rings.
            // Start it before checking whether Windows selects the overlay route.
            device.session = start(device.adapter, 0x400000);
            if device.session.is_null() {
                return Err(format!(
                    "Wintun session failed: {}",
                    io::Error::last_os_error()
                ));
            }
            device.wait_event = get_event(device.session);
            if device.wait_event == 0 {
                return Err("Wintun read wait event is missing".into());
            }
            device.configure(get_luid)?;
            Ok(device)
        }
    }

    unsafe fn configure(&mut self, get_luid: GetAdapterLuid) -> Result<(), String> {
        let mut luid = 0u64;
        get_luid(self.adapter, &mut luid);
        let mut index = 0u32;
        let result = ConvertInterfaceLuidToIndex(&luid, &mut index);
        if result != 0 || index == 0 {
            return Err(format!("Wintun interface index unavailable: {result}"));
        }
        let ip_text = self.ip.to_string();
        let address = format!("name={}", self.name);
        run_netsh(&[
            "interface",
            "ipv4",
            "add",
            "address",
            &address,
            &format!("address={ip_text}"),
            "mask=255.255.255.0",
            "store=active",
        ])?;
        self.configured = true;
        run_netsh(&[
            "interface",
            "ipv4",
            "set",
            "subinterface",
            &self.name,
            "mtu=1160",
            "store=active",
        ])?;
        let probe = Ipv4Addr::from(u32::from(self.cidr.network()) + 1);
        let destination = u32::from_ne_bytes(probe.octets());
        // Windows DAD can delay the automatic on-link route for several seconds.
        let (mut route_result, mut best) =
            wait_for_overlay_route(destination, index, Duration::from_secs(10));
        let mut route_add_error = None;
        if route_result != 0 || best != index {
            let added = run_netsh(&[
                "interface",
                "ipv4",
                "add",
                "route",
                &format!("prefix={}", self.cidr),
                &format!("interface={}", self.name),
                "nexthop=0.0.0.0",
                "store=active",
            ]);
            self.route_owned = added.is_ok();
            route_add_error = added.err();
            // The automatic route can appear between the probe and netsh add.
            // Accept that race only when Windows now selects this exact adapter.
            (route_result, best) =
                wait_for_overlay_route(destination, index, Duration::from_secs(3));
        }
        if route_result != 0 || best != index {
            let detail = route_add_error
                .map(|error| format!(": {error}"))
                .unwrap_or_default();
            return Err(format!(
                "virtual LAN route conflict: best interface {best}, expected {index}{detail}"
            ));
        }
        Ok(())
    }

    fn receive_packet(&self) -> Result<Option<Vec<u8>>, String> {
        let mut length = 0u32;
        let ptr = unsafe { (self.receive)(self.session, &mut length) };
        if ptr.is_null() {
            let code = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or_default();
            if code == ERROR_NO_MORE_ITEMS {
                return Ok(None);
            }
            if code == ERROR_HANDLE_EOF {
                return Err("Wintun adapter stopped".into());
            }
            return Err(format!("Wintun receive failed: {code}"));
        }
        let packet = unsafe { std::slice::from_raw_parts(ptr, length as usize) }.to_vec();
        unsafe {
            (self.release_receive)(self.session, ptr);
        }
        Ok(Some(packet))
    }

    fn send_packet(&self, packet: &[u8]) -> Result<(), String> {
        if packet.len() > MAX_PACKET || packet.is_empty() {
            return Err("invalid virtual LAN packet size".into());
        }
        let destination = unsafe { (self.allocate_send)(self.session, packet.len() as u32) };
        if destination.is_null() {
            return Err(format!(
                "Wintun send ring full or unavailable: {}",
                io::Error::last_os_error()
            ));
        }
        unsafe {
            ptr::copy_nonoverlapping(packet.as_ptr(), destination, packet.len());
            (self.send)(self.session, destination);
        }
        Ok(())
    }
}

impl Drop for Wintun {
    fn drop(&mut self) {
        if self.route_owned {
            let _ = run_netsh(&[
                "interface",
                "ipv4",
                "delete",
                "route",
                &format!("prefix={}", self.cidr),
                &format!("interface={}", self.name),
                "nexthop=0.0.0.0",
                "store=active",
            ]);
        }
        if self.configured {
            let _ = run_netsh(&[
                "interface",
                "ipv4",
                "delete",
                "address",
                &format!("name={}", self.name),
                &format!("address={}", self.ip),
                "store=active",
            ]);
        }
        unsafe {
            if !self.session.is_null() {
                (self.end_session)(self.session);
            }
            if !self.adapter.is_null() {
                (self.close_adapter)(self.adapter);
            }
            if self.module != 0 {
                FreeLibrary(self.module);
            }
        }
    }
}

pub fn run_helper(args: &[String]) -> i32 {
    match helper_main(args) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("virtual LAN Windows helper: {error}");
            1
        }
    }
}

fn helper_main(args: &[String]) -> Result<(), String> {
    if args.len() != 4 || !is_elevated()? {
        return Err("virtual LAN helper requires administrator authorization".into());
    }
    let pipe = &args[0];
    let suffix = pipe
        .strip_prefix(PIPE_PREFIX)
        .ok_or("invalid private pipe name")?;
    if suffix.len() != 32
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("invalid private pipe nonce".into());
    }
    let ip: Ipv4Addr = args[1].parse().map_err(|_| "invalid helper IPv4 address")?;
    let cidr: Ipv4Net = args[2].parse().map_err(|_| "invalid helper CIDR")?;
    validate_overlay_address(ip, cidr)?;
    let parent_pid: u32 = args[3].parse().map_err(|_| "invalid parent process ID")?;
    if parent_pid == 0 || !same_user_process(parent_pid)? {
        return Err("helper parent is not the same Windows user".into());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async {
        let mut pipe_client = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                match ClientOptions::new().open(pipe) {
                    Ok(client) => break Ok::<_, String>(client),
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                }
            }
        })
        .await
        .map_err(|_| "private helper pipe timed out".to_string())??;
        let mut actual_parent = 0u32;
        let ok = unsafe {
            GetNamedPipeServerProcessId(pipe_client.as_raw_handle() as HANDLE, &mut actual_parent)
        };
        if ok == 0 || actual_parent != parent_pid {
            return Err("helper pipe owner process mismatch".into());
        }
        let name = format!("aixnn-{}", &suffix[..12]);
        let device = match Wintun::open(&name, ip, cidr) {
            Ok(device) => Arc::new(device),
            Err(error) => {
                let _ = write_frame(&mut pipe_client, FRAME_ERROR, error.as_bytes()).await;
                return Err(error);
            }
        };
        write_frame(&mut pipe_client, FRAME_READY, name.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let reader_device = device.clone();
        let reader_stop = stop.clone();
        let reader = std::thread::spawn(move || {
            while !reader_stop.load(Ordering::Acquire) {
                match reader_device.receive_packet() {
                    Ok(Some(packet)) => {
                        if packet.len() <= MAX_PACKET {
                            let _ = tx.try_send(packet);
                        }
                    }
                    Ok(None) => unsafe {
                        WaitForSingleObject(reader_device.wait_event, 100);
                    },
                    Err(_) => break,
                }
            }
        });
        let (mut inbound, mut outbound) = tokio::io::split(pipe_client);
        let (incoming_tx, mut incoming_rx) = mpsc::channel::<io::Result<(u8, Vec<u8>)>>(64);
        let incoming_task = tokio::spawn(async move {
            loop {
                let frame = read_frame(&mut inbound).await;
                let terminal = frame.is_err();
                if incoming_tx.send(frame).await.is_err() || terminal {
                    break;
                }
            }
        });
        loop {
            tokio::select! {
                next = rx.recv() => {
                    let Some(packet) = next else { break; };
                    if write_frame(&mut outbound, FRAME_PACKET, &packet).await.is_err() { break; }
                }
                frame = incoming_rx.recv() => {
                    let Some(Ok((FRAME_PACKET, packet))) = frame else { break; };
                    if device.send_packet(&packet).is_err() { break; }
                }
            }
        }
        incoming_task.abort();
        let _ = incoming_task.await;
        stop.store(true, Ordering::Release);
        let _ = reader.join();
        drop(device);
        Ok(())
    })
}
