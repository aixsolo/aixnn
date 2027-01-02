//! Physical USB/IP export through the installed libusb ABI. Ordinary USB data
//! uses asynchronous transfers; a dedicated event thread owns each device.
//! No public listener, driver installation, elevation, or SIP changes occur here.
use crate::remote_usb_protocol::{self as wire, Direction, Request, Submit, SubmitCompletion};
use libloading::Library;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
use std::{
    collections::{HashMap, HashSet},
    ffi::{c_int, c_void},
    path::Path,
    ptr,
    sync::{mpsc, Arc},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_PENDING: usize = 64;
const MAX_PENDING_BYTES: usize = 8 * 1024 * 1024;
#[repr(C)]
struct Device {
    _private: [u8; 0],
}
#[repr(C)]
struct Context {
    _private: [u8; 0],
}
#[repr(C)]
struct Handle {
    _private: [u8; 0],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct DeviceDescriptor {
    length: u8,
    kind: u8,
    usb: u16,
    class: u8,
    subclass: u8,
    protocol: u8,
    packet: u8,
    vendor: u16,
    product: u16,
    version: u16,
    manufacturer: u8,
    product_string: u8,
    serial: u8,
    configurations: u8,
}
#[repr(C)]
struct EndpointDescriptor {
    length: u8,
    kind: u8,
    address: u8,
    attributes: u8,
    packet: u16,
    interval: u8,
    refresh: u8,
    synch: u8,
    extra: *const u8,
    extra_length: c_int,
}
#[repr(C)]
struct InterfaceDescriptor {
    length: u8,
    kind: u8,
    number: u8,
    alternate: u8,
    endpoints: u8,
    class: u8,
    subclass: u8,
    protocol: u8,
    string: u8,
    endpoint: *const EndpointDescriptor,
    extra: *const u8,
    extra_length: c_int,
}
#[repr(C)]
struct Interface {
    alternate: *const InterfaceDescriptor,
    count: c_int,
}
#[repr(C)]
struct ConfigDescriptor {
    length: u8,
    kind: u8,
    total: u16,
    interfaces: u8,
    value: u8,
    string: u8,
    attributes: u8,
    power: u8,
    interface: *const Interface,
    extra: *const u8,
    extra_length: c_int,
}
#[repr(C)]
struct IsoDescriptor {
    length: u32,
    actual_length: u32,
    status: c_int,
}
#[repr(C)]
struct Transfer {
    handle: *mut Handle,
    flags: u8,
    endpoint: u8,
    kind: u8,
    timeout: u32,
    status: c_int,
    length: c_int,
    actual_length: c_int,
    callback: Option<unsafe extern "system" fn(*mut Transfer)>,
    user_data: *mut c_void,
    buffer: *mut u8,
    num_iso_packets: c_int,
    iso: [IsoDescriptor; 0],
}
#[repr(C)]
struct Version {
    major: u16,
    minor: u16,
    micro: u16,
    nano: u16,
    rc: *const u8,
    description: *const u8,
}
#[repr(C)]
struct Timeval {
    seconds: libc::c_long,
    microseconds: libc::c_long,
}

macro_rules! api { ($($name:ident : $ty:ty),* $(,)?) => {
    struct Api { _library:Option<Library>, $($name:$ty,)* }
    impl Api { unsafe fn open(path:&Path)->Result<Self,String> {
        #[cfg(not(target_os="windows"))]
        let library=unsafe { Library::new(path) }.map_err(|e|format!("Cannot load installed libusb: {e}"))?;
        #[cfg(target_os="windows")]
        let library:Library=unsafe { libloading::os::windows::Library::load_with_flags(path,0x00000100|0x00000800) }.map_err(|e|format!("Cannot load installed libusb: {e}"))?.into();
        $(let $name=*unsafe { library.get::<$ty>(concat!("libusb_",stringify!($name),"\0").as_bytes()) }.map_err(|e|format!("Installed libusb ABI is incomplete: {e}"))?;)*
        Ok(Self { _library:Some(library), $($name,)* })
    } }
}; }
api! {
    get_version:unsafe extern "system" fn()->*const Version,
    init:unsafe extern "system" fn(*mut *mut Context)->c_int,
    exit:unsafe extern "system" fn(*mut Context),
    get_device_list:unsafe extern "system" fn(*mut Context,*mut *const *mut Device)->isize,
    free_device_list:unsafe extern "system" fn(*const *mut Device,c_int),
    get_bus_number:unsafe extern "system" fn(*mut Device)->u8,
    get_device_address:unsafe extern "system" fn(*mut Device)->u8,
    get_device:unsafe extern "system" fn(*mut Handle)->*mut Device,
    get_port_numbers:unsafe extern "system" fn(*mut Device,*mut u8,c_int)->c_int,
    get_device_speed:unsafe extern "system" fn(*mut Device)->c_int,
    get_device_descriptor:unsafe extern "system" fn(*mut Device,*mut DeviceDescriptor)->c_int,
    get_active_config_descriptor:unsafe extern "system" fn(*mut Device,*mut *const ConfigDescriptor)->c_int,
    get_config_descriptor:unsafe extern "system" fn(*mut Device,u8,*mut *const ConfigDescriptor)->c_int,
    free_config_descriptor:unsafe extern "system" fn(*const ConfigDescriptor),
    open:unsafe extern "system" fn(*mut Device,*mut *mut Handle)->c_int,
    close:unsafe extern "system" fn(*mut Handle),
    kernel_driver_active:unsafe extern "system" fn(*mut Handle,c_int)->c_int,
    detach_kernel_driver:unsafe extern "system" fn(*mut Handle,c_int)->c_int,
    attach_kernel_driver:unsafe extern "system" fn(*mut Handle,c_int)->c_int,
    claim_interface:unsafe extern "system" fn(*mut Handle,c_int)->c_int,
    set_configuration:unsafe extern "system" fn(*mut Handle,c_int)->c_int,
    release_interface:unsafe extern "system" fn(*mut Handle,c_int)->c_int,
    set_interface_alt_setting:unsafe extern "system" fn(*mut Handle,c_int,c_int)->c_int,
    clear_halt:unsafe extern "system" fn(*mut Handle,u8)->c_int,
    alloc_transfer:unsafe extern "system" fn(c_int)->*mut Transfer,
    free_transfer:unsafe extern "system" fn(*mut Transfer),
    submit_transfer:unsafe extern "system" fn(*mut Transfer)->c_int,
    cancel_transfer:unsafe extern "system" fn(*mut Transfer)->c_int,
    handle_events_timeout_completed:unsafe extern "system" fn(*mut Context,*const Timeval,*mut c_int)->c_int,
}

/// Inventory contains the actual descriptor and USB/IP interface records.
#[derive(Clone, Debug)]
pub struct ExportDevice {
    pub busid: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub speed: u32,
    pub device_class: u8,
    pub interfaces: u8,
    pub record: Vec<u8>,
    pub interface_records: Vec<[u8; 4]>,
}
impl ExportDevice {
    pub fn import_reply(&self) -> Vec<u8> {
        let mut reply = vec![1, 17, 0, 3, 0, 0, 0, 0];
        reply.extend_from_slice(&self.record);
        reply
    }
    pub fn devid(&self) -> u32 {
        let bus = u32::from_be_bytes(self.record[288..292].try_into().unwrap());
        let address = u32::from_be_bytes(self.record[292..296].try_into().unwrap());
        (bus << 16) | address
    }
}
#[derive(Clone)]
pub struct ExportBackend {
    api: Arc<Api>,
}
impl ExportBackend {
    pub fn load() -> Result<Self, String> {
        let mut errors = vec![];
        #[cfg(target_os = "macos")]
        let paths = {
            let mut paths = Vec::new();
            match std::env::current_exe()
                .map_err(|e| e.to_string())
                .and_then(|executable| bundled_library(&executable))
            {
                Ok(Some(path)) => paths.push(path),
                Ok(None) => {}
                Err(error) => errors.push(error),
            }
            paths.extend([
                PathBuf::from("/opt/homebrew/lib/libusb-1.0.dylib"),
                PathBuf::from("/usr/local/lib/libusb-1.0.dylib"),
            ]);
            paths
        };
        #[cfg(target_os = "linux")]
        let paths = &[
            "/usr/lib/x86_64-linux-gnu/libusb-1.0.so.0",
            "/usr/lib/aarch64-linux-gnu/libusb-1.0.so.0",
            "/usr/lib64/libusb-1.0.so.0",
            "/usr/lib/libusb-1.0.so.0",
            "/lib/x86_64-linux-gnu/libusb-1.0.so.0",
            "/lib/aarch64-linux-gnu/libusb-1.0.so.0",
        ];
        #[cfg(target_os = "windows")]
        let paths = &["C:\\Windows\\System32\\libusb-1.0.dll"];
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        let paths: &[&str] = &[];
        for path in paths {
            let path = Path::new(&path);
            if !path.exists() {
                continue;
            }
            match trusted_library(path).and_then(|p| unsafe { Api::open(&p) }) {
                Ok(api) => {
                    validate_runtime(&api)?;
                    return Ok(Self { api: Arc::new(api) });
                }
                Err(e) => errors.push(e),
            }
        }
        Err(if errors.is_empty() {
            "Install the operating system's libusb 1.0 runtime before enabling native USB export"
                .into()
        } else {
            errors.join("; ")
        })
    }
    /// Read-only local-owner inventory. Hubs and devices without a physical
    /// port path are excluded. A descriptor error fails the inventory with its
    /// bus ID, so permission failures cannot masquerade as an empty result.
    pub fn devices(&self) -> Result<Vec<ExportDevice>, String> {
        let context = ContextGuard::new(self.api.clone())?;
        let list = DeviceList::new(&context)?;
        let mut result = vec![];
        for &device in list.devices() {
            let Some(id) = physical_id(&self.api, device) else {
                continue;
            };
            let mut descriptor: DeviceDescriptor = unsafe { std::mem::zeroed() };
            check(
                unsafe { (self.api.get_device_descriptor)(device, &mut descriptor) },
                &format!("read local USB descriptor for {id}"),
            )?;
            if descriptor.class == 9 {
                continue;
            }
            if result.len() >= 256 {
                return Err("Local USB inventory exceeds 256 devices".into());
            }
            result.push(
                describe(&self.api, device, id.clone())
                    .map_err(|e| format!("Cannot inspect local USB device {id}: {e}"))?
                    .0,
            );
        }
        Ok(result)
    }
    /// Read-only enumeration; only explicitly owner-approved physical paths return.
    pub fn inventory(&self, approved: &[String]) -> Result<Vec<ExportDevice>, String> {
        if approved.len() > 16
            || approved
                .iter()
                .any(|id| !crate::remote_usb::valid_busid(id))
        {
            return Err(
                "USB export inventory requires at most 16 approved physical bus IDs".into(),
            );
        }
        let context = ContextGuard::new(self.api.clone())?;
        let list = DeviceList::new(&context)?;
        let mut result = vec![];
        for &device in list.devices() {
            if let Some(id) = physical_id(&self.api, device) {
                if approved.contains(&id) {
                    result.push(describe(&self.api, device, id)?.0);
                }
            }
        }
        Ok(result)
    }
    /// Opens/claims on an isolated worker. Run this call in spawn_blocking.
    pub fn attach(&self, busid: &str, approved: &[String]) -> Result<ExportSession, String> {
        if !crate::remote_usb::valid_busid(busid) || !approved.iter().any(|id| id == busid) {
            return Err("Physical USB bus ID is not explicitly approved by its owner".into());
        }
        let api = self.api.clone();
        let busid = busid.to_string();
        let (commands, rx) = mpsc::sync_channel(MAX_PENDING);
        let (tx, replies) = tokio::sync::mpsc::channel(MAX_PENDING * 2);
        let (started, start) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("aixnn-usb-export".into())
            .spawn(move || match Worker::open(api, &busid, rx, tx) {
                Ok(mut worker) => {
                    let _ = started.send(Ok(worker.device.clone()));
                    worker.run();
                }
                Err(e) => {
                    let _ = started.send(Err(e));
                }
            })
            .map_err(|e| e.to_string())?;
        let device = start
            .recv()
            .map_err(|_| "USB export worker failed to initialize")??;
        Ok(ExportSession {
            device,
            commands,
            replies,
        })
    }
}

/// Only the Frameworks directory of this executable's own .app is eligible.
/// Canonicalization must not turn a bundled symlink into an external library.
#[cfg(target_os = "macos")]
fn bundled_library(executable: &Path) -> Result<Option<PathBuf>, String> {
    let executable = executable.canonicalize().map_err(|e| e.to_string())?;
    let Some(macos) = executable
        .parent()
        .filter(|p| p.file_name().is_some_and(|n| n == "MacOS"))
    else {
        return Ok(None);
    };
    let Some(contents) = macos
        .parent()
        .filter(|p| p.file_name().is_some_and(|n| n == "Contents"))
    else {
        return Ok(None);
    };
    let Some(bundle) = contents
        .parent()
        .filter(|p| p.extension().is_some_and(|n| n == "app"))
    else {
        return Ok(None);
    };
    let frameworks = contents.join("Frameworks");
    let path = frameworks.join("libusb-1.0.dylib");
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Cannot inspect bundled libusb: {e}")),
    }
    let resolved = path
        .canonicalize()
        .map_err(|e| format!("Cannot resolve bundled libusb: {e}"))?;
    let resolved_frameworks = frameworks.canonicalize().map_err(|e| e.to_string())?;
    if !resolved.starts_with(bundle)
        || !resolved.starts_with(&resolved_frameworks)
        || !resolved_frameworks.starts_with(bundle)
        || !resolved.is_file()
    {
        return Err(
            "Bundled libusb must remain inside this application's Frameworks directory".into(),
        );
    }
    Ok(Some(resolved))
}

#[cfg(unix)]
fn trusted_unix_entry(
    entry: &Path,
    owner: u32,
    group: u32,
    mode: u32,
    directory: bool,
    uid: u32,
) -> bool {
    let owned = owner == 0 || (uid != 0 && owner == uid);
    // /Applications normally belongs to root:admin and permits that trusted
    // administrator group to install apps. This exact exception applies only
    // to an ordinary user's process, never a privileged capture helper.
    let applications = cfg!(target_os = "macos")
        && uid != 0
        && entry == Path::new("/Applications")
        && directory
        && owner == 0
        && group == 80
        && mode & 0o7777 == 0o775;
    owned && (mode & 0o022 == 0 || applications)
}

fn validate_runtime(api: &Api) -> Result<(), String> {
    let version = unsafe { (api.get_version)() };
    if version.is_null() {
        return Err("Installed libusb did not provide its ABI version".into());
    }
    let version = unsafe { &*version };
    // Earlier Darwin libusb versions clear endpoint halts during cancellation,
    // which can silently desynchronize data toggles on real peripherals.
    if cfg!(target_os = "macos") && (version.major, version.minor, version.micro) < (1, 0, 27) {
        return Err(
            "Native macOS USB export requires libusb 1.0.27 or later for safe cancellation".into(),
        );
    }
    Ok(())
}
fn trusted_library(path: &Path) -> Result<std::path::PathBuf, String> {
    let path = path.canonicalize().map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = unsafe { libc::geteuid() };
        for entry in path.ancestors() {
            let meta = std::fs::metadata(entry).map_err(|e| e.to_string())?;
            if !trusted_unix_entry(
                entry,
                meta.uid(),
                meta.gid(),
                meta.mode(),
                meta.is_dir(),
                uid,
            ) {
                return Err(format!("libusb library and parent directories must be owned by the administrator{} and not writable by others: {}",if uid==0{""}else{" or current user"},entry.display()));
            }
        }
    }
    Ok(path)
}
struct ContextGuard {
    api: Arc<Api>,
    raw: *mut Context,
}
impl ContextGuard {
    fn new(api: Arc<Api>) -> Result<Self, String> {
        let mut raw = ptr::null_mut();
        check(unsafe { (api.init)(&mut raw) }, "initialize libusb")?;
        if raw.is_null() {
            return Err("libusb returned no context".into());
        }
        Ok(Self { api, raw })
    }
}
impl Drop for ContextGuard {
    fn drop(&mut self) {
        unsafe { (self.api.exit)(self.raw) }
    }
}
struct DeviceList<'a> {
    context: &'a ContextGuard,
    raw: *const *mut Device,
    count: usize,
}
impl<'a> DeviceList<'a> {
    fn new(context: &'a ContextGuard) -> Result<Self, String> {
        let mut raw = ptr::null();
        let count = unsafe { (context.api.get_device_list)(context.raw, &mut raw) };
        if count < 0 {
            return Err(format!("Cannot enumerate physical USB devices ({count})"));
        }
        if count > 4096 || raw.is_null() {
            if !raw.is_null() {
                unsafe { (context.api.free_device_list)(raw, 1) }
            }
            return Err("Invalid libusb device inventory".into());
        }
        Ok(Self {
            context,
            raw,
            count: count as usize,
        })
    }
    fn devices(&self) -> &[*mut Device] {
        unsafe { std::slice::from_raw_parts(self.raw, self.count) }
    }
}
impl Drop for DeviceList<'_> {
    fn drop(&mut self) {
        unsafe { (self.context.api.free_device_list)(self.raw, 1) }
    }
}
fn physical_id(api: &Api, device: *mut Device) -> Option<String> {
    let mut ports = [0u8; 8];
    let count = unsafe { (api.get_port_numbers)(device, ports.as_mut_ptr(), 8) };
    let bus = unsafe { (api.get_bus_number)(device) };
    if !(1..=8).contains(&count) || bus == 0 || ports[..count as usize].contains(&0) {
        return None;
    }
    let id = format!(
        "{bus}-{}",
        ports[..count as usize]
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(".")
    );
    crate::remote_usb::valid_busid(&id).then_some(id)
}
#[derive(Clone)]
struct Alternate {
    interface: u8,
    alternate: u8,
    endpoints: Vec<(u8, u8)>,
}
struct Config {
    api: Arc<Api>,
    raw: *const ConfigDescriptor,
}
impl Drop for Config {
    fn drop(&mut self) {
        unsafe { (self.api.free_config_descriptor)(self.raw) }
    }
}
fn config(api: &Arc<Api>, device: *mut Device) -> Result<Config, String> {
    let mut raw = ptr::null();
    let mut r = unsafe { (api.get_active_config_descriptor)(device, &mut raw) };
    if r == -5 {
        r = unsafe { (api.get_config_descriptor)(device, 0, &mut raw) }
    }
    check(r, "read USB configuration")?;
    if raw.is_null() {
        return Err("Missing USB configuration".into());
    }
    Ok(Config {
        api: api.clone(),
        raw,
    })
}
fn describe(
    api: &Arc<Api>,
    device: *mut Device,
    busid: String,
) -> Result<(ExportDevice, Vec<Alternate>, u8), String> {
    let mut desc: DeviceDescriptor = unsafe { std::mem::zeroed() };
    check(
        unsafe { (api.get_device_descriptor)(device, &mut desc) },
        "read USB device descriptor",
    )?;
    if desc.class == 9 {
        return Err("USB hubs cannot be exported as peripheral devices".into());
    }
    let config = config(api, device)?;
    let cfg = unsafe { &*config.raw };
    if cfg.interfaces > 32 || (cfg.interfaces != 0 && cfg.interface.is_null()) {
        return Err("USB configuration has invalid interface descriptors".into());
    }
    let mut alternates = vec![];
    let mut interface_records = vec![];
    for iface in if cfg.interfaces == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(cfg.interface, cfg.interfaces as usize) }
    } {
        if iface.count <= 0 || iface.count > 256 || iface.alternate.is_null() {
            return Err("Invalid USB alternate settings".into());
        }
        let settings = unsafe { std::slice::from_raw_parts(iface.alternate, iface.count as usize) };
        let default = settings
            .iter()
            .find(|d| d.alternate == 0)
            .ok_or("USB interface has no default alternate setting")?;
        interface_records.push([default.class, default.subclass, default.protocol, 0]);
        for alt in settings {
            if alt.endpoints > 30 || (alt.endpoints != 0 && alt.endpoint.is_null()) {
                return Err("Invalid USB endpoint descriptors".into());
            }
            let endpoints = if alt.endpoints == 0 {
                vec![]
            } else {
                unsafe { std::slice::from_raw_parts(alt.endpoint, alt.endpoints as usize) }
                    .iter()
                    .map(|ep| (ep.address, ep.attributes & 3))
                    .collect()
            };
            alternates.push(Alternate {
                interface: alt.number,
                alternate: alt.alternate,
                endpoints,
            });
        }
    }
    let bus = unsafe { (api.get_bus_number)(device) } as u32;
    let address = unsafe { (api.get_device_address)(device) } as u32;
    let speed = usbip_speed(unsafe { (api.get_device_speed)(device) })
        .ok_or("USB device has an unsupported link speed")?;
    if address == 0 || !(1..=6).contains(&speed) {
        return Err("USB device has no usable address or speed".into());
    }
    let mut record = vec![0u8; 312];
    let path = format!("libusb/{busid}");
    record[..path.len()].copy_from_slice(path.as_bytes());
    record[256..256 + busid.len()].copy_from_slice(busid.as_bytes());
    for (offset, value) in [(288, bus), (292, address), (296, speed)] {
        record[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }
    for (offset, value) in [(300, desc.vendor), (302, desc.product), (304, desc.version)] {
        record[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
    }
    record[306..312].copy_from_slice(&[
        desc.class,
        desc.subclass,
        desc.protocol,
        cfg.value,
        desc.configurations,
        cfg.interfaces,
    ]);
    Ok((
        ExportDevice {
            busid,
            vendor_id: desc.vendor,
            product_id: desc.product,
            speed,
            device_class: desc.class,
            interfaces: cfg.interfaces,
            record,
            interface_records,
        },
        alternates,
        cfg.value,
    ))
}
fn usbip_speed(speed: c_int) -> Option<u32> {
    match speed {
        1..=3 => Some(speed as u32),
        4 => Some(5),
        5 | 6 => Some(6),
        _ => None,
    }
}
fn check(code: c_int, action: &str) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!(
            "Cannot {action}: libusb error {code}{}",
            if code == -3 {
                " (device ownership requires administrator authorization on macOS)"
            } else {
                ""
            }
        ))
    }
}
fn errno(code: c_int) -> i32 {
    match code {
        -2 => -22,
        -3 => -13,
        -4 => -19,
        -5 => -2,
        -6 => -16,
        -7 => -110,
        -8 => -75,
        -9 => -32,
        -10 => -4,
        -11 => -12,
        -12 => -95,
        _ => -5,
    }
}
fn transfer_errno(status: c_int) -> i32 {
    match status {
        0 => 0,
        2 => -110,
        3 => -104,
        4 => -32,
        5 => -19,
        6 => -75,
        _ => -71,
    }
}

enum Command {
    Request(Request),
}
pub struct ExportSession {
    pub device: ExportDevice,
    commands: mpsc::SyncSender<Command>,
    replies: tokio::sync::mpsc::Receiver<Result<Vec<u8>, String>>,
}
impl ExportSession {
    /// Consume a raw USB/IP URB stream after the caller sent import_reply().
    pub async fn serve<S>(mut self, stream: S) -> Result<(), String>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let mut decoder = wire::RequestDecoder::new(self.device.devid());
        let mut bytes = [0; 32 * 1024];
        loop {
            tokio::select! {
                read=reader.read(&mut bytes)=>{let n=read.map_err(|e|e.to_string())?;if n==0{return decoder.finish()}for request in decoder.push(&bytes[..n])? {self.commands.try_send(Command::Request(request)).map_err(|_|"USB export request queue is full or closed")?;}},
                reply=self.replies.recv()=>{match reply {Some(Ok(bytes))=>writer.write_all(&bytes).await.map_err(|e|e.to_string())?,Some(Err(error))=>return Err(error),None=>return Err("Physical USB export ended".into())}}
            }
        }
    }
}
// Dropping the sender disconnects the command channel. The worker then cancels
// and drains every callback before freeing transfers and releasing the device.
struct Pending {
    request: Submit,
    buffer: Vec<u8>,
    raw: *mut Transfer,
    done: bool,
    unlinks: Vec<u32>,
}
unsafe extern "system" fn completed(transfer: *mut Transfer) {
    if !transfer.is_null() {
        let state = unsafe { &mut *((*transfer).user_data as *mut Pending) };
        state.done = true;
    }
}
struct Worker {
    context: ContextGuard,
    handle: *mut Handle,
    device: ExportDevice,
    alternates: Vec<Alternate>,
    selected: HashMap<u8, u8>,
    configuration: u8,
    original_configuration: u8,
    claimed: Vec<u8>,
    detached: Vec<u8>,
    pending: HashMap<u32, Box<Pending>>,
    commands: mpsc::Receiver<Command>,
    replies: tokio::sync::mpsc::Sender<Result<Vec<u8>, String>>,
}
impl Worker {
    fn open(
        api: Arc<Api>,
        busid: &str,
        commands: mpsc::Receiver<Command>,
        replies: tokio::sync::mpsc::Sender<Result<Vec<u8>, String>>,
    ) -> Result<Self, String> {
        let context = ContextGuard::new(api)?;
        let list = DeviceList::new(&context)?;
        let raw = list
            .devices()
            .iter()
            .copied()
            .find(|d| physical_id(&context.api, *d).as_deref() == Some(busid))
            .ok_or("Approved physical USB device is no longer connected")?;
        let (device, alternates, configuration) = describe(&context.api, raw, busid.into())?;
        let mut handle = ptr::null_mut();
        check(
            unsafe { (context.api.open)(raw, &mut handle) },
            "open approved USB device",
        )?;
        if handle.is_null() {
            return Err("libusb returned no device handle".into());
        }
        drop(list);
        let mut worker = Self {
            context,
            handle,
            device,
            alternates,
            selected: HashMap::new(),
            configuration,
            original_configuration: configuration,
            claimed: vec![],
            detached: vec![],
            pending: HashMap::new(),
            commands,
            replies,
        };
        let interfaces: HashSet<_> = worker.alternates.iter().map(|a| a.interface).collect();
        for interface in interfaces {
            let active =
                unsafe { (worker.context.api.kernel_driver_active)(handle, interface.into()) };
            if active == 1 {
                check(
                    unsafe { (worker.context.api.detach_kernel_driver)(handle, interface.into()) },
                    "capture USB device from its local driver",
                )?;
                worker.detached.push(interface);
            } else if active < 0 && active != -12 {
                return Err(format!("Cannot inspect USB interface ownership ({active})"));
            }
            check(
                unsafe { (worker.context.api.claim_interface)(handle, interface.into()) },
                "claim all USB interfaces",
            )?;
            worker.claimed.push(interface);
            // Make endpoint selection explicit after taking ownership from a local
            // driver, which may have selected another alternate setting.
            check(
                unsafe {
                    (worker.context.api.set_interface_alt_setting)(handle, interface.into(), 0)
                },
                "select default USB alternate setting",
            )?;
            worker.selected.insert(interface, 0);
        }
        // Darwin capture can re-enumerate the physical device. The handle is
        // authoritative after ownership changes; do not send its old address.
        let current = unsafe { (worker.context.api.get_device)(handle) };
        if current.is_null() || physical_id(&worker.context.api, current).as_deref() != Some(busid)
        {
            return Err("USB device identity changed while taking ownership".into());
        }
        let (device, alternates, configuration) =
            describe(&worker.context.api, current, busid.into())?;
        worker.device = device;
        worker.alternates = alternates;
        worker.configuration = configuration;
        Ok(worker)
    }
    fn send(&self, reply: Result<Vec<u8>, String>) -> bool {
        self.replies.try_send(reply).is_ok()
    }
    fn run(&mut self) {
        let mut stopping = false;
        loop {
            if !stopping {
                for _ in 0..MAX_PENDING {
                    match self.commands.try_recv() {
                        Ok(Command::Request(request)) => {
                            if let Err(error) = self.request(request) {
                                let _ = self.send(Err(error));
                                stopping = true;
                                break;
                            }
                        }
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => {
                            stopping = true;
                            break;
                        }
                    }
                }
            }
            if stopping {
                for p in self.pending.values_mut() {
                    if !p.done {
                        unsafe { (self.context.api.cancel_transfer)(p.raw) };
                    }
                }
            }
            let timeout = Timeval {
                seconds: 0,
                microseconds: 10_000,
            };
            let result = unsafe {
                (self.context.api.handle_events_timeout_completed)(
                    self.context.raw,
                    &timeout,
                    ptr::null_mut(),
                )
            };
            if result < 0 && result != -10 {
                if !stopping {
                    let _ = self.send(Err(format!("USB event processing failed ({result})")));
                }
                stopping = true;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let done: Vec<_> = self
                .pending
                .iter()
                .filter(|(_, p)| p.done)
                .map(|(seq, _)| *seq)
                .collect();
            for seq in done {
                let p = self.pending.remove(&seq).unwrap();
                if !stopping {
                    match completion(&p) {
                        Ok(reply) => {
                            if !self.send(Ok(reply)) {
                                stopping = true;
                            }
                        }
                        Err(error) => {
                            let _ = self.send(Err(error));
                            stopping = true;
                        }
                    }
                }
                unsafe { (self.context.api.free_transfer)(p.raw) };
            }
            if stopping && self.pending.is_empty() {
                break;
            }
        }
    }
    fn request(&mut self, request: Request) -> Result<(), String> {
        match request {
            Request::Unlink {
                seqnum,
                unlink_seqnum,
            } => {
                if let Some(p) = self.pending.get_mut(&unlink_seqnum) {
                    if p.unlinks.len() >= 8 {
                        return Err("Too many cancellation requests for one USB transfer".into());
                    }
                    if p.done {
                        if !self.send(Ok(wire::encode_unlink_completion(seqnum, false).to_vec())) {
                            return Err("USB reply queue closed".into());
                        }
                    } else {
                        let result = unsafe { (self.context.api.cancel_transfer)(p.raw) };
                        if result == 0 {
                            p.unlinks.push(seqnum);
                        } else if result == -5 {
                            if !self
                                .send(Ok(wire::encode_unlink_completion(seqnum, false).to_vec()))
                            {
                                return Err("USB reply queue closed".into());
                            }
                        } else {
                            return Err(format!("Cannot cancel USB transfer ({result})"));
                        }
                    }
                } else if !self.send(Ok(wire::encode_unlink_completion(seqnum, false).to_vec())) {
                    return Err("USB reply queue closed".into());
                }
                Ok(())
            }
            Request::Submit(request) => self.submit(request),
        }
    }
    fn submit(&mut self, request: Submit) -> Result<(), String> {
        if self.pending.contains_key(&request.header.seqnum) {
            return Err("USB/IP transfer sequence is already in flight".into());
        }
        if self.pending.len() >= MAX_PENDING
            || self.pending.values().map(|p| p.buffer.len()).sum::<usize>()
                + request.header.transfer_buffer_length
                > MAX_PENDING_BYTES
        {
            return Err("USB in-flight transfers exceed resource limits".into());
        }
        let address = request.header.endpoint
            | if request.header.direction == Direction::In {
                0x80
            } else {
                0
            };
        let kind = if request.header.endpoint == 0 {
            0
        } else {
            match self
                .alternates
                .iter()
                .filter(|a| self.selected.get(&a.interface) == Some(&a.alternate))
                .flat_map(|a| &a.endpoints)
                .find(|(ep, _)| *ep == address)
            {
                Some((_, kind)) => *kind,
                None => return self.reject(&request, -2),
            }
        };
        if kind == 0 && request.header.endpoint != 0 {
            return self.reject(&request, -95);
        }
        if (kind == 1) == request.iso_packets.is_empty() {
            return self.reject(&request, -22);
        }
        // libusb schedules ISO ASAP and has no start-frame API. Report this
        // protocol limitation rather than silently changing scheduled transfers.
        if kind == 1 && request.header.transfer_flags & 2 == 0 {
            return self.reject(&request, -95);
        }
        // Linux USB/IP UAPI flags include remote allocation/DMA bookkeeping.
        // Those hints never control ownership of this process's libusb buffers.
        // https://github.com/torvalds/linux/blob/master/include/uapi/linux/usbip.h
        if request.header.transfer_flags & !0x00ff_03c7 != 0 {
            return self.reject(&request, -95);
        }
        if kind == 0 {
            if let Some(status) = self.special_control(&request)? {
                return self.reject(&request, status);
            }
        }
        let iso_count = request.iso_packets.len();
        let raw = unsafe { (self.context.api.alloc_transfer)(iso_count as c_int) };
        if raw.is_null() {
            return self.reject(&request, -12);
        }
        let length = if kind == 1 {
            request.iso_packets.iter().map(|p| p.length as usize).sum()
        } else {
            request.header.transfer_buffer_length
        };
        let mut buffer = vec![0u8; length + if kind == 0 { 8 } else { 0 }];
        if kind == 0 {
            buffer[..8].copy_from_slice(&request.header.setup);
        }
        if request.header.direction == Direction::Out {
            if kind == 1 {
                let mut at = 0;
                for packet in &request.iso_packets {
                    let n = packet.length as usize;
                    buffer[at..at + n].copy_from_slice(
                        &request.data[packet.offset as usize..packet.offset as usize + n],
                    );
                    at += n;
                }
            } else {
                let offset = if kind == 0 { 8 } else { 0 };
                buffer[offset..].copy_from_slice(&request.data);
            }
        }
        let mut pending = Box::new(Pending {
            request,
            buffer,
            raw,
            done: false,
            unlinks: vec![],
        });
        unsafe {
            (*raw).handle = self.handle;
            (*raw).endpoint = if kind == 0 { 0 } else { address };
            (*raw).kind = kind;
            (*raw).timeout = 0;
            (*raw).length = pending.buffer.len() as c_int;
            (*raw).buffer = pending.buffer.as_mut_ptr();
            (*raw).callback = Some(completed);
            (*raw).user_data = (&mut *pending as *mut Pending).cast();
            (*raw).num_iso_packets = iso_count as c_int;
            (*raw).flags = if pending.request.header.transfer_flags & 1 != 0 {
                1
            } else {
                0
            } | if pending.request.header.transfer_flags & 0x40 != 0 {
                8
            } else {
                0
            };
            let desc = ptr::addr_of_mut!((*raw).iso).cast::<IsoDescriptor>();
            for (i, packet) in pending.request.iso_packets.iter().enumerate() {
                (*desc.add(i)).length = packet.length;
            }
        }
        let result = unsafe { (self.context.api.submit_transfer)(raw) };
        if result != 0 {
            unsafe { (self.context.api.free_transfer)(raw) };
            return self.reject(&pending.request, errno(result));
        }
        self.pending.insert(pending.request.header.seqnum, pending);
        Ok(())
    }
    fn reject(&self, request: &Submit, status: i32) -> Result<(), String> {
        let mut iso = request.iso_packets.clone();
        for p in &mut iso {
            p.status = status;
            p.actual_length = 0;
        }
        let result = SubmitCompletion {
            status,
            actual_length: 0,
            start_frame: 0,
            error_count: iso.len() as u32,
            data: vec![],
            iso_packets: iso,
        };
        if self.send(wire::encode_submit_completion(request, &result)) {
            Ok(())
        } else {
            Err("USB reply queue is full or closed".into())
        }
    }
    fn special_control(&mut self, request: &Submit) -> Result<Option<i32>, String> {
        let s = request.header.setup;
        let value = u16::from_le_bytes([s[2], s[3]]);
        let index = u16::from_le_bytes([s[4], s[5]]);
        if s[0] == 0 && s[1] == 9 {
            if value == 0 || value > 255 {
                return Ok(Some(-95));
            }
            if index != 0 || request.header.transfer_buffer_length != 0 {
                return Ok(Some(-22));
            }
            if !self.pending.is_empty() {
                return Ok(Some(-16));
            }
            // Re-applying even the current configuration resets alternates and
            // endpoint toggles. libusb owns the OS state and must perform it.
            while let Some(&interface) = self.claimed.last() {
                check(
                    unsafe { (self.context.api.release_interface)(self.handle, interface.into()) },
                    "release USB interface for configuration change",
                )?;
                self.claimed.pop();
            }
            let result = unsafe { (self.context.api.set_configuration)(self.handle, value.into()) };
            if result != 0 {
                return Err(format!("USB configuration change failed ({result}); export closed to release ownership"));
            }
            self.configuration = value as u8;
            let raw = unsafe { (self.context.api.get_device)(self.handle) };
            if raw.is_null() {
                return Err("USB device disappeared during configuration change".into());
            }
            let (device, alternates, configuration) =
                describe(&self.context.api, raw, self.device.busid.clone())?;
            self.device = device;
            self.alternates = alternates;
            self.configuration = configuration;
            self.selected.clear();
            let interfaces: HashSet<_> = self.alternates.iter().map(|a| a.interface).collect();
            for interface in interfaces {
                let active = unsafe {
                    (self.context.api.kernel_driver_active)(self.handle, interface.into())
                };
                if active == 1 {
                    check(
                        unsafe {
                            (self.context.api.detach_kernel_driver)(self.handle, interface.into())
                        },
                        "capture reconfigured USB interface",
                    )?;
                    self.detached.push(interface);
                } else if active < 0 && active != -12 {
                    return Err(format!(
                        "Cannot inspect reconfigured USB ownership ({active})"
                    ));
                }
                check(
                    unsafe { (self.context.api.claim_interface)(self.handle, interface.into()) },
                    "claim reconfigured USB interface",
                )?;
                self.claimed.push(interface);
                check(
                    unsafe {
                        (self.context.api.set_interface_alt_setting)(
                            self.handle,
                            interface.into(),
                            0,
                        )
                    },
                    "select reconfigured USB alternate setting",
                )?;
                self.selected.insert(interface, 0);
            }
            return Ok(Some(0));
        }
        if s[0] == 0 && s[1] == 5 {
            return Ok(Some(-95));
        }
        if s[0] == 1 && s[1] == 11 {
            if request.header.transfer_buffer_length != 0 {
                return Ok(Some(-22));
            }
            if !self.pending.is_empty() {
                return Ok(Some(-16));
            }
            if index > 255
                || value > 255
                || !self
                    .alternates
                    .iter()
                    .any(|a| a.interface == index as u8 && a.alternate == value as u8)
            {
                return Ok(Some(-22));
            }
            let result = unsafe {
                (self.context.api.set_interface_alt_setting)(
                    self.handle,
                    index as c_int,
                    value as c_int,
                )
            };
            if result == 0 {
                self.selected.insert(index as u8, value as u8);
            }
            return Ok(Some(if result == 0 { 0 } else { errno(result) }));
        }
        if s[0] == 2 && s[1] == 1 && value == 0 {
            if request.header.transfer_buffer_length != 0 {
                return Ok(Some(-22));
            }
            if index > 255
                || !self
                    .alternates
                    .iter()
                    .filter(|a| self.selected.get(&a.interface) == Some(&a.alternate))
                    .flat_map(|a| &a.endpoints)
                    .any(|(ep, _)| *ep == index as u8)
            {
                return Ok(Some(-22));
            }
            if self
                .pending
                .values()
                .any(|p| unsafe { (*p.raw).endpoint } == index as u8)
            {
                return Ok(Some(-16));
            }
            let result = unsafe { (self.context.api.clear_halt)(self.handle, index as u8) };
            return Ok(Some(if result == 0 { 0 } else { errno(result) }));
        }
        Ok(None)
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        debug_assert!(self.pending.is_empty());
        for interface in self.claimed.iter().rev() {
            unsafe { (self.context.api.release_interface)(self.handle, (*interface).into()) };
        }
        if self.configuration != self.original_configuration {
            // Best effort after all claims are released; unplugged devices may
            // already be gone. Preserve the configuration the local driver used.
            unsafe {
                (self.context.api.set_configuration)(
                    self.handle,
                    self.original_configuration.into(),
                )
            };
        }
        let mut restored = HashSet::new();
        for interface in self.detached.iter().rev() {
            // Darwin capture is reference counted for the whole device, so
            // balance every successful detach. Other platforms rebind once.
            if !cfg!(target_os = "macos") && !restored.insert(*interface) {
                continue;
            }
            unsafe { (self.context.api.attach_kernel_driver)(self.handle, (*interface).into()) };
        }
        unsafe { (self.context.api.close)(self.handle) };
    }
}
fn completion(p: &Pending) -> Result<Vec<u8>, String> {
    let transfer = unsafe { &*p.raw };
    if !p.unlinks.is_empty() && transfer.status == 3 {
        // A successful cancel is acknowledged only after its callback.
        let mut bytes = vec![];
        for (seq_index, seq) in p.unlinks.iter().enumerate() {
            bytes.extend(wire::encode_unlink_completion(
                *seq,
                seq_index == 0 && transfer.status == 3,
            ));
        }
        return Ok(bytes);
    }
    let status = if transfer.status == 1
        && p.request.header.transfer_flags & 1 != 0
        && transfer.actual_length >= 0
        && (transfer.actual_length as usize) < p.request.header.transfer_buffer_length
    {
        -121
    } else {
        transfer_errno(transfer.status)
    };
    let mut data = vec![];
    let mut iso = p.request.iso_packets.clone();
    let mut actual = 0;
    let mut errors = 0;
    if !iso.is_empty() {
        let descriptors = unsafe {
            std::slice::from_raw_parts(
                ptr::addr_of!(transfer.iso).cast::<IsoDescriptor>(),
                iso.len(),
            )
        };
        let mut at = 0;
        for (packet, desc) in iso.iter_mut().zip(descriptors) {
            if desc.actual_length > desc.length
                || desc.length != packet.length
                || at + desc.length as usize > p.buffer.len()
            {
                return Err("libusb ISO completion exceeds its allocated buffer".into());
            }
            packet.actual_length = desc.actual_length;
            packet.status = transfer_errno(desc.status);
            if packet.status != 0 {
                errors += 1;
            }
            actual += desc.actual_length as usize;
            if p.request.header.direction == Direction::In {
                data.extend_from_slice(&p.buffer[at..at + desc.actual_length as usize]);
            }
            at += desc.length as usize;
        }
    } else {
        if transfer.actual_length < 0
            || transfer.actual_length as usize > p.request.header.transfer_buffer_length
        {
            return Err("libusb completion exceeds its allocated buffer".into());
        }
        actual = transfer.actual_length as usize;
        if p.request.header.direction == Direction::In {
            let offset = if transfer.kind == 0 { 8 } else { 0 };
            data.extend_from_slice(&p.buffer[offset..offset + actual]);
        }
    }
    let mut bytes = wire::encode_submit_completion(
        &p.request,
        &SubmitCompletion {
            status,
            actual_length: actual,
            start_frame: 0,
            error_count: errors,
            data,
            iso_packets: iso,
        },
    )?;
    for seq in &p.unlinks {
        bytes.extend(wire::encode_unlink_completion(*seq, false));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "macos")]
    struct TestBundle(PathBuf);
    #[cfg(target_os = "macos")]
    impl TestBundle {
        fn new() -> Self {
            let mut random = [0; 12];
            getrandom::fill(&mut random).unwrap();
            let token: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let root = std::env::temp_dir().join(format!("aixnn-usb-bundle-{token}"));
            std::fs::create_dir_all(root.join("Aixnn.app/Contents/MacOS")).unwrap();
            std::fs::create_dir_all(root.join("Aixnn.app/Contents/Frameworks")).unwrap();
            std::fs::write(root.join("Aixnn.app/Contents/MacOS/aixnn"), b"fixture").unwrap();
            Self(root)
        }
        fn executable(&self) -> PathBuf {
            self.0.join("Aixnn.app/Contents/MacOS/aixnn")
        }
        fn library(&self) -> PathBuf {
            self.0
                .join("Aixnn.app/Contents/Frameworks/libusb-1.0.dylib")
        }
    }
    #[cfg(target_os = "macos")]
    impl Drop for TestBundle {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn bundled_runtime_is_selected_from_this_executables_app_only() {
        let bundle = TestBundle::new();
        assert!(bundled_library(&bundle.executable()).unwrap().is_none());
        std::fs::write(bundle.library(), b"fixture").unwrap();
        assert_eq!(
            bundled_library(&bundle.executable()).unwrap().unwrap(),
            bundle.library().canonicalize().unwrap()
        );
        let standalone = bundle.0.join("standalone");
        std::fs::write(&standalone, b"fixture").unwrap();
        assert!(bundled_library(&standalone).unwrap().is_none());
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn bundled_runtime_cannot_escape_through_a_file_or_frameworks_symlink() {
        use std::os::unix::fs::symlink;
        let bundle = TestBundle::new();
        let external = bundle.0.join("external.dylib");
        std::fs::write(&external, b"fixture").unwrap();
        symlink(&external, bundle.library()).unwrap();
        assert!(bundled_library(&bundle.executable()).is_err());
        std::fs::remove_file(bundle.library()).unwrap();
        let frameworks = bundle.library().parent().unwrap().to_path_buf();
        std::fs::remove_dir(&frameworks).unwrap();
        let outside = bundle.0.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("libusb-1.0.dylib"), b"fixture").unwrap();
        symlink(outside, frameworks).unwrap();
        assert!(bundled_library(&bundle.executable()).is_err());
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn applications_exception_never_weakens_other_ancestors_or_privileged_loading() {
        let applications = Path::new("/Applications");
        assert!(trusted_unix_entry(applications, 0, 80, 0o40775, true, 501));
        assert!(!trusted_unix_entry(applications, 0, 80, 0o40775, true, 0));
        for (path, owner, group, mode, directory) in [
            ("/Applications/Evil.app", 0, 80, 0o40775, true),
            ("/Applications", 501, 80, 0o40775, true),
            ("/Applications", 0, 20, 0o40775, true),
            ("/Applications", 0, 80, 0o40777, true),
            ("/Applications", 0, 80, 0o42775, true),
            ("/Applications", 0, 80, 0o100775, false),
        ] {
            assert!(!trusted_unix_entry(
                Path::new(path),
                owner,
                group,
                mode,
                directory,
                501
            ));
        }
        assert!(trusted_unix_entry(
            Path::new("/private"),
            0,
            0,
            0o40755,
            true,
            501
        ));
        assert!(trusted_unix_entry(
            Path::new("/Users/me"),
            501,
            20,
            0o40700,
            true,
            501
        ));
        assert!(!trusted_unix_entry(
            Path::new("/Users/me"),
            502,
            20,
            0o40700,
            true,
            501
        ));
        assert!(!trusted_unix_entry(
            Path::new("/Users/me"),
            501,
            20,
            0o40700,
            true,
            0
        ));
    }
    use std::sync::{Mutex, OnceLock};
    static LOCK: Mutex<()> = Mutex::new(());
    static TRANSFERS: Mutex<Vec<(usize, bool)>> = Mutex::new(vec![]);
    static SUBMIT_FAILURE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    static CLOSED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    static LAST_CONFIGURATION: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    static CONFIGURED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    unsafe extern "system" fn version() -> *const Version {
        static VERSION: OnceLock<usize> = OnceLock::new();
        *VERSION.get_or_init(|| {
            Box::into_raw(Box::new(Version {
                major: 1,
                minor: 0,
                micro: 30,
                nano: 0,
                rc: ptr::null(),
                description: ptr::null(),
            })) as usize
        }) as *const Version
    }
    unsafe extern "system" fn init(out: *mut *mut Context) -> c_int {
        unsafe { *out = ptr::NonNull::dangling().as_ptr() };
        0
    }
    unsafe extern "system" fn exit(_: *mut Context) {}
    unsafe extern "system" fn list(_: *mut Context, out: *mut *const *mut Device) -> isize {
        static DEVICES: [usize; 2] = [1, 0];
        unsafe { *out = DEVICES.as_ptr().cast() };
        1
    }
    unsafe extern "system" fn free_list(_: *const *mut Device, _: c_int) {}
    unsafe extern "system" fn bus(_: *mut Device) -> u8 {
        1
    }
    unsafe extern "system" fn get_device(_: *mut Handle) -> *mut Device {
        ptr::NonNull::dangling().as_ptr()
    }
    unsafe extern "system" fn address(_: *mut Device) -> u8 {
        7
    }
    unsafe extern "system" fn ports(_: *mut Device, out: *mut u8, _: c_int) -> c_int {
        unsafe { *out = 2 };
        1
    }
    unsafe extern "system" fn speed(_: *mut Device) -> c_int {
        3
    }
    unsafe extern "system" fn descriptor(_: *mut Device, out: *mut DeviceDescriptor) -> c_int {
        unsafe {
            *out = DeviceDescriptor {
                length: 18,
                kind: 1,
                usb: 0x200,
                class: 0,
                subclass: 0,
                protocol: 0,
                packet: 64,
                vendor: 0x1234,
                product: 0xabcd,
                version: 0x102,
                manufacturer: 1,
                product_string: 2,
                serial: 3,
                configurations: 1,
            }
        };
        0
    }
    fn configuration() -> *const ConfigDescriptor {
        static CONFIG: OnceLock<usize> = OnceLock::new();
        *CONFIG.get_or_init(|| {
            let endpoints = Box::leak(Box::new([(1, 2), (0x81, 2), (0x82, 3), (0x83, 1)].map(
                |(address, attributes)| EndpointDescriptor {
                    length: 7,
                    kind: 5,
                    address,
                    attributes,
                    packet: 64,
                    interval: 1,
                    refresh: 0,
                    synch: 0,
                    extra: ptr::null(),
                    extra_length: 0,
                },
            )));
            let alt = Box::leak(Box::new(InterfaceDescriptor {
                length: 9,
                kind: 4,
                number: 0,
                alternate: 0,
                endpoints: 4,
                class: 0xff,
                subclass: 1,
                protocol: 2,
                string: 0,
                endpoint: endpoints.as_ptr(),
                extra: ptr::null(),
                extra_length: 0,
            }));
            let interface = Box::leak(Box::new(Interface {
                alternate: alt,
                count: 1,
            }));
            Box::into_raw(Box::new(ConfigDescriptor {
                length: 9,
                kind: 2,
                total: 46,
                interfaces: 1,
                value: 1,
                string: 0,
                attributes: 0x80,
                power: 50,
                interface,
                extra: ptr::null(),
                extra_length: 0,
            })) as usize
        }) as *const ConfigDescriptor
    }
    unsafe extern "system" fn config(_: *mut Device, out: *mut *const ConfigDescriptor) -> c_int {
        unsafe { *out = configuration() };
        0
    }
    unsafe extern "system" fn config_index(
        d: *mut Device,
        _: u8,
        out: *mut *const ConfigDescriptor,
    ) -> c_int {
        unsafe { config(d, out) }
    }
    unsafe extern "system" fn free_config(_: *const ConfigDescriptor) {}
    unsafe extern "system" fn open(_: *mut Device, out: *mut *mut Handle) -> c_int {
        unsafe { *out = ptr::NonNull::dangling().as_ptr() };
        0
    }
    unsafe extern "system" fn close(_: *mut Handle) {
        CLOSED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    unsafe extern "system" fn configure(_: *mut Handle, value: c_int) -> c_int {
        LAST_CONFIGURATION.store(value, std::sync::atomic::Ordering::SeqCst);
        CONFIGURED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        0
    }
    unsafe extern "system" fn interface(_: *mut Handle, _: c_int) -> c_int {
        0
    }
    unsafe extern "system" fn alternate(_: *mut Handle, _: c_int, _: c_int) -> c_int {
        0
    }
    unsafe extern "system" fn halt(_: *mut Handle, _: u8) -> c_int {
        0
    }
    unsafe extern "system" fn alloc(count: c_int) -> *mut Transfer {
        unsafe {
            libc::calloc(
                1,
                std::mem::size_of::<Transfer>()
                    + count as usize * std::mem::size_of::<IsoDescriptor>(),
            )
            .cast()
        }
    }
    unsafe extern "system" fn free(raw: *mut Transfer) {
        unsafe { libc::free(raw.cast()) }
    }
    unsafe extern "system" fn submit(raw: *mut Transfer) -> c_int {
        let result = SUBMIT_FAILURE.swap(0, std::sync::atomic::Ordering::SeqCst);
        if result != 0 {
            return result;
        }
        TRANSFERS.lock().unwrap().push((raw as usize, false));
        0
    }
    unsafe extern "system" fn cancel(raw: *mut Transfer) -> c_int {
        let mut all = TRANSFERS.lock().unwrap();
        if let Some(p) = all.iter_mut().find(|(p, _)| *p == raw as usize) {
            p.1 = true;
            0
        } else {
            -5
        }
    }
    unsafe extern "system" fn events(_: *mut Context, _: *const Timeval, _: *mut c_int) -> c_int {
        std::thread::sleep(std::time::Duration::from_millis(1));
        let pending = std::mem::take(&mut *TRANSFERS.lock().unwrap());
        for (address, cancelled) in pending {
            let raw = address as *mut Transfer;
            unsafe {
                (*raw).status = if cancelled { 3 } else { 0 };
                (*raw).actual_length = if cancelled { 0 } else { 3.min((*raw).length) };
                if !cancelled && (*raw).endpoint & 0x80 != 0 {
                    for i in 0..(*raw).actual_length {
                        *(*raw).buffer.add(i as usize) = 0xa0 + i as u8;
                    }
                }
                ((*raw).callback.unwrap())(raw);
            }
        }
        0
    }
    fn api() -> Arc<Api> {
        Arc::new(Api {
            _library: None,
            get_version: version,
            init,
            exit,
            get_device_list: list,
            free_device_list: free_list,
            get_bus_number: bus,
            get_device_address: address,
            get_device,
            get_port_numbers: ports,
            get_device_speed: speed,
            get_device_descriptor: descriptor,
            get_active_config_descriptor: config,
            get_config_descriptor: config_index,
            free_config_descriptor: free_config,
            open,
            close,
            kernel_driver_active: interface,
            detach_kernel_driver: interface,
            attach_kernel_driver: interface,
            claim_interface: interface,
            set_configuration: configure,
            release_interface: interface,
            set_interface_alt_setting: alternate,
            clear_halt: halt,
            alloc_transfer: alloc,
            free_transfer: free,
            submit_transfer: submit,
            cancel_transfer: cancel,
            handle_events_timeout_completed: events,
        })
    }
    fn request(endpoint: u8, direction: Direction, length: usize) -> Submit {
        Submit {
            header: wire::SubmitHeader {
                seqnum: 42,
                devid: 0x10007,
                direction,
                endpoint,
                transfer_flags: 0,
                transfer_buffer_length: length,
                start_frame: 0,
                number_of_packets: 0,
                interval: 1,
                setup: [0; 8],
            },
            data: if direction == Direction::Out {
                vec![0x5a; length]
            } else {
                vec![]
            },
            iso_packets: vec![],
        }
    }
    type TestWorker = (
        Worker,
        mpsc::SyncSender<Command>,
        tokio::sync::mpsc::Receiver<Result<Vec<u8>, String>>,
    );
    fn worker() -> TestWorker {
        let (tx, rx) = mpsc::sync_channel(8);
        let (replies, output) = tokio::sync::mpsc::channel(8);
        (Worker::open(api(), "1-2", rx, replies).unwrap(), tx, output)
    }
    fn finish(worker: &mut Worker) -> Vec<u8> {
        unsafe { events(worker.context.raw, ptr::null(), ptr::null_mut()) };
        let p = worker.pending.remove(&42).unwrap();
        assert!(p.done);
        let result = completion(&p).unwrap();
        unsafe { free(p.raw) };
        result
    }
    fn word(bytes: &[u8], at: usize) -> u32 {
        u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
    }
    // A process-global fake ABI registry must remain isolated from other tests;
    // no runtime task takes LOCK, so this guard cannot block the async exchange.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn fake_abi_session_serves_duplex_without_a_loopback_listener() {
        let _guard = LOCK.lock().unwrap();
        let backend = ExportBackend { api: api() };
        let closed_before = CLOSED.load(std::sync::atomic::Ordering::SeqCst);
        let session = backend.attach("1-2", &["1-2".into()]).unwrap();
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(session.serve(server));
        let mut header = [0u8; 48];
        for (at, value) in [(0, 1u32), (4, 42), (8, 0x10007), (12, 1), (16, 1), (24, 8)] {
            header[at..at + 4].copy_from_slice(&value.to_be_bytes());
        }
        client.write_all(&header).await.unwrap();
        let mut reply = [0; 51];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.read_exact(&mut reply),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(word(&reply, 0), 3);
        assert_eq!(&reply[48..], &[0xa0, 0xa1, 0xa2]);
        drop(client);
        task.await.unwrap().unwrap();
        // Session drop closes the command channel; worker eventually releases
        // the interfaces after all callbacks have completed.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while CLOSED.load(std::sync::atomic::Ordering::SeqCst) == closed_before {
            assert!(std::time::Instant::now() < deadline);
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    }
    #[test]
    fn fake_abi_configuration_and_halt_use_libusb_state_operations() {
        let _guard = LOCK.lock().unwrap();
        let (mut w, _tx, mut output) = worker();
        let before = CONFIGURED.load(std::sync::atomic::Ordering::SeqCst);
        let mut req = request(0, Direction::Out, 0);
        req.header.setup = [0, 9, 1, 0, 0, 0, 0, 0];
        w.submit(req).unwrap();
        assert_eq!(
            CONFIGURED.load(std::sync::atomic::Ordering::SeqCst),
            before + 1
        );
        assert_eq!(word(&output.try_recv().unwrap().unwrap(), 20), 0);
        assert_eq!(w.claimed, vec![0]);
        let mut req = request(0, Direction::Out, 0);
        req.header.setup = [2, 1, 0, 0, 0x81, 0, 0, 0];
        w.submit(req).unwrap();
        assert_eq!(word(&output.try_recv().unwrap().unwrap(), 20), 0);
    }
    #[test]
    fn fake_abi_rejects_iso_scheduled_frames_without_submitting_wrong_io() {
        let _guard = LOCK.lock().unwrap();
        let (mut w, _tx, mut output) = worker();
        let mut req = request(3, Direction::In, 4);
        req.header.number_of_packets = 1;
        req.iso_packets = vec![wire::IsoPacket {
            offset: 0,
            length: 4,
            actual_length: 0,
            status: 0,
        }];
        w.submit(req).unwrap();
        assert!(w.pending.is_empty());
        assert_eq!(word(&output.try_recv().unwrap().unwrap(), 20) as i32, -95);
    }
    #[test]
    fn fake_abi_remote_memory_flags_never_free_owned_transfer_buffers() {
        let _guard = LOCK.lock().unwrap();
        let (mut w, _tx, _output) = worker();
        let mut req = request(1, Direction::Out, 8);
        req.header.transfer_flags = 0x00ff_01c5;
        w.submit(req).unwrap();
        let p = &w.pending[&42];
        // Only SHORT_NOT_OK and ADD_ZERO_PACKET are libusb transfer flags;
        // USBIP FREE_BUFFER must never become LIBUSB_TRANSFER_FREE_BUFFER.
        assert_eq!(unsafe { (*p.raw).flags }, 9);
        finish(&mut w);
    }
    #[test]
    fn fake_abi_submit_failures_preserve_errno_without_a_fake_success() {
        let _guard = LOCK.lock().unwrap();
        let (mut w, _tx, mut output) = worker();
        SUBMIT_FAILURE.store(-3, std::sync::atomic::Ordering::SeqCst);
        w.submit(request(1, Direction::In, 8)).unwrap();
        assert!(w.pending.is_empty());
        assert_eq!(word(&output.try_recv().unwrap().unwrap(), 20) as i32, -13);
    }
    #[test]
    fn fake_abi_drop_restores_original_configuration_before_driver_reattach() {
        let _guard = LOCK.lock().unwrap();
        let (mut w, _tx, _output) = worker();
        let before = CONFIGURED.load(std::sync::atomic::Ordering::SeqCst);
        w.configuration = 2;
        drop(w);
        assert_eq!(
            CONFIGURED.load(std::sync::atomic::Ordering::SeqCst),
            before + 1
        );
        assert_eq!(
            LAST_CONFIGURATION.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }
    #[test]
    fn fake_abi_shutdown_drains_cancellation_callbacks_before_release() {
        let _guard = LOCK.lock().unwrap();
        let (mut w, tx, _output) = worker();
        w.submit(request(1, Direction::In, 8)).unwrap();
        assert!(!w.pending[&42].done);
        drop(tx);
        w.run();
        assert!(w.pending.is_empty());
        assert!(TRANSFERS.lock().unwrap().is_empty());
    }
    #[test]
    fn fake_abi_collateral_endpoint_cancellation_is_reported_for_other_urbs() {
        let _guard = LOCK.lock().unwrap();
        let (mut w, _tx, _output) = worker();
        w.submit(request(1, Direction::In, 8)).unwrap();
        let mut other = request(1, Direction::In, 8);
        other.header.seqnum = 44;
        w.submit(other).unwrap();
        w.request(Request::Unlink {
            seqnum: 43,
            unlink_seqnum: 42,
        })
        .unwrap();
        // Darwin cancels the other URB on this endpoint too. Reproduce its
        // callback, without falsely reporting that it was explicitly unlinked.
        for p in w.pending.values_mut() {
            unsafe {
                (*p.raw).status = 3;
                (*p.raw).actual_length = 0;
                completed(p.raw);
            }
        }
        TRANSFERS.lock().unwrap().clear();
        let target = w.pending.remove(&42).unwrap();
        let peer = w.pending.remove(&44).unwrap();
        let target_reply = completion(&target).unwrap();
        let peer_reply = completion(&peer).unwrap();
        assert_eq!(word(&target_reply, 0), 4);
        assert_eq!(word(&target_reply, 4), 43);
        assert_eq!(word(&peer_reply, 0), 3);
        assert_eq!(word(&peer_reply, 4), 44);
        assert_eq!(word(&peer_reply, 20) as i32, -104);
        unsafe {
            free(target.raw);
            free(peer.raw)
        };
    }
    #[test]
    fn ffi_layout_matches_libusb_public_64_bit_abi() {
        assert_eq!(
            (
                usbip_speed(3),
                usbip_speed(4),
                usbip_speed(5),
                usbip_speed(6)
            ),
            (Some(3), Some(5), Some(6), Some(6))
        );
        if std::mem::size_of::<usize>() == 8 {
            assert_eq!(std::mem::size_of::<DeviceDescriptor>(), 18);
            assert_eq!(std::mem::size_of::<EndpointDescriptor>(), 32);
            assert_eq!(std::mem::size_of::<InterfaceDescriptor>(), 40);
            assert_eq!(std::mem::size_of::<ConfigDescriptor>(), 40);
            assert_eq!(std::mem::offset_of!(Transfer, callback), 32);
            assert_eq!(std::mem::offset_of!(Transfer, iso), 60);
            assert_eq!(std::mem::size_of::<IsoDescriptor>(), 12);
        }
    }
    #[test]
    fn fake_abi_inventory_filters_approved_physical_path_and_encodes_real_descriptor() {
        let _guard = LOCK.lock().unwrap();
        let backend = ExportBackend { api: api() };
        validate_runtime(&backend.api).unwrap();
        assert!(backend.inventory(&[]).unwrap().is_empty());
        assert_eq!(backend.devices().unwrap().len(), 1);
        assert!(backend.inventory(&vec!["1-2".into(); 17]).is_err());
        let devices = backend.inventory(&["1-2".into()]).unwrap();
        assert_eq!(devices.len(), 1);
        let d = &devices[0];
        assert_eq!(d.vendor_id, 0x1234);
        assert_eq!(d.interface_records, vec![[0xff, 1, 2, 0]]);
        assert_eq!(d.devid(), 0x10007);
        assert_eq!(d.import_reply().len(), 320);
        assert!(backend.attach("1-3", &["1-2".into()]).is_err());
    }
    #[test]
    fn fake_abi_bulk_interrupt_and_control_submit_are_real_async_calls() {
        let _guard = LOCK.lock().unwrap();
        let (mut w, _tx, _output) = worker();
        for (endpoint, kind) in [(1, 2), (2, 3), (0, 0)] {
            let mut req = request(endpoint, Direction::In, 8);
            if endpoint == 0 {
                req.header.setup = [0x80, 6, 0, 1, 0, 0, 8, 0];
            }
            w.submit(req).unwrap();
            let p = &w.pending[&42];
            assert!(!p.done);
            unsafe {
                assert_eq!((*p.raw).kind, kind);
                assert_eq!((*p.raw).length, if endpoint == 0 { 16 } else { 8 });
            }
            let reply = finish(&mut w);
            assert_eq!(word(&reply, 24), 3);
            assert_eq!(reply.len(), 51);
        }
    }
    #[test]
    fn fake_abi_unlink_waits_for_callback_then_suppresses_submit() {
        let _guard = LOCK.lock().unwrap();
        let (mut w, _tx, mut output) = worker();
        w.submit(request(1, Direction::In, 8)).unwrap();
        w.request(Request::Unlink {
            seqnum: 43,
            unlink_seqnum: 42,
        })
        .unwrap();
        assert!(output.try_recv().is_err());
        assert!(!w.pending[&42].done);
        let reply = finish(&mut w);
        assert_eq!(reply.len(), 48);
        assert_eq!(word(&reply, 0), 4);
        assert_eq!(word(&reply, 4), 43);
        assert_eq!(word(&reply, 20) as i32, -104);
    }
    #[test]
    fn fake_abi_iso_buffers_pack_gaps_and_return_per_packet_lengths() {
        let _guard = LOCK.lock().unwrap();
        let (mut w, _tx, _output) = worker();
        let mut req = request(3, Direction::In, 12);
        req.header.transfer_flags = 2;
        req.header.number_of_packets = 2;
        req.iso_packets = vec![
            wire::IsoPacket {
                offset: 0,
                length: 4,
                actual_length: 0,
                status: 0,
            },
            wire::IsoPacket {
                offset: 8,
                length: 4,
                actual_length: 0,
                status: 0,
            },
        ];
        w.submit(req).unwrap();
        let p = w.pending.get_mut(&42).unwrap();
        assert_eq!(p.buffer.len(), 8);
        p.buffer.copy_from_slice(&[1, 2, 0, 0, 3, 0, 0, 0]);
        unsafe {
            let d = ptr::addr_of_mut!((*p.raw).iso).cast::<IsoDescriptor>();
            (*d).actual_length = 2;
            (*d.add(1)).actual_length = 1;
            (*p.raw).status = 0;
        }
        p.done = true;
        TRANSFERS.lock().unwrap().clear();
        let p = w.pending.remove(&42).unwrap();
        let reply = completion(&p).unwrap();
        assert_eq!(&reply[48..51], &[1, 2, 3]);
        assert_eq!(word(&reply, 24), 3);
        assert_eq!(word(&reply, 32), 2);
        unsafe { free(p.raw) };
    }
    #[test]
    fn fake_abi_submit_race_preserves_completion_and_failed_unlink() {
        let _guard = LOCK.lock().unwrap();
        let (mut w, _tx, _output) = worker();
        w.submit(request(1, Direction::In, 8)).unwrap();
        w.pending.get_mut(&42).unwrap().unlinks.push(43);
        let reply = finish(&mut w);
        assert_eq!(word(&reply, 0), 3);
        assert_eq!(word(&reply, 51), 4);
        assert_eq!(word(&reply, 71), 0);
    }
}
