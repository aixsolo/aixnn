//! Dedicated grant-scoped USB/IP transport over encrypted CTUN Usb frames.
//! The target uses an existing loopback exporter or its owner-approved native
//! backend. Only approved physical bus IDs can enter the encrypted stream.
//! https://www.kernel.org/doc/html/latest/usb/usbip_protocol.html
use crate::ctun::{CtunConnection, CtunFrame, CtunStreamKind, GrantBinding};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
};
pub const PREFIX: &[u8] = b"AIXUSB1\n";
/// 结构化 USB 错误载荷前缀：便于控制端 Tauri 命令与前端在不改动错误字符串协议的前提下解析具体锁盘原因。
pub const USB_ERROR_PREFIX: &str = "USB_ERROR_JSON:";
const MAX_ERROR_JSON_BYTES: usize = 2048;
const CHUNK: usize = 32 * 1024;
const DEVICE_BYTES: usize = 312;
const IMPORT_REQUEST_BYTES: usize = 40;
const VERSION: u16 = 0x0111;
#[derive(Clone, Default, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UsbPolicy {
    pub enabled: bool,
    pub allowed_busids: Vec<String>,
}
impl UsbPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.allowed_busids.len() > 16
            || self.allowed_busids.iter().any(|id| !valid_busid(id))
            || self.allowed_busids.iter().collect::<HashSet<_>>().len() != self.allowed_busids.len()
        {
            return Err("USB policy requires up to 16 unique physical bus IDs".into());
        }
        if self.enabled && self.allowed_busids.is_empty() {
            return Err("Select at least one explicitly approved USB bus ID".into());
        }
        Ok(())
    }
    fn permits(&self, busid: &str) -> bool {
        self.enabled && self.allowed_busids.iter().any(|id| id == busid)
    }
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UsbDevice {
    pub busid: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub speed: u32,
    pub device_class: u8,
    pub interfaces: u8,
}
/// 仅用于本机 Tauri 管理面板展示的扩展 USB 设备信息。
/// 不改动 `UsbDevice`（带有 `deny_unknown_fields` 且直接用于 CTUN 协议帧），确保跨版本线协议 100% 兼容。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LocalUsbDevice {
    #[serde(flatten)]
    pub device: UsbDevice,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// 指示设备在导出器侧是否已执行绑定（Windows 下对应 `usbipd state` 中的 `PersistedGuid` 非空或已出现在 3240）。
    pub exporter_bound: bool,
    /// 指示设备当前是否已被某客户端挂载（Windows 下对应 `ClientIPAddress` 非空）。
    pub exporter_attached: bool,
}
/// 结构化 USB 错误通知：通过 CTUN `Wire::Error` (opcode 8) 回传给控制端，携带锁盘进程名、盘符与被控端通知状态。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UsbErrorNotice {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub busid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocker_process: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_letter: Option<String>,
    #[serde(default)]
    pub host_notified: bool,
    #[serde(default)]
    pub reboot_required: bool,
}

/// 被控端对锁盘（`status=2` / `CR_REMOVE_VETOED`）的只读诊断结果。
#[derive(Clone, Debug, Default, Serialize)]
pub struct UsbLockDiagnostic {
    pub busid: String,
    pub device_instance_id: Option<String>,
    pub drive_letter: Option<String>,
    pub blocker_process: Option<String>,
    pub blocker_pid: Option<u32>,
    pub reboot_required: bool,
}

/// 被控端用户确认“解除锁盘”后的执行结果，明确反馈是否真正解锁或需要人工介入。
#[derive(Clone, Debug, Serialize)]
pub struct UsbLockResolution {
    pub resolved: bool,
    pub detail_code: String,
    pub blocker_process: Option<String>,
    pub needs_replug: bool,
    pub message: String,
}

/// 可选的被控端会话上下文，用于在锁盘发生时向右下角悬浮连接窗写入用户可确认的告警条目。
#[derive(Clone, Debug)]
pub struct UsbHostContext {
    pub session_id: String,
    pub requester: Option<String>,
}

/// 导出器导入失败分类：区分“设备被本地软件/卷锁定”与其他传输或超时错误。
enum ImportFailure {
    DeviceLocked(UsbLockDiagnostic),
    Unavailable(String),
    Other(String),
}

#[derive(Debug)]
enum Wire {
    List,
    Devices(Vec<UsbDevice>),
    Import(String),
    Imported(Vec<u8>),
    Data(Vec<u8>),
    Close,
    Denied,
    Error(UsbErrorNotice),
}
pub fn valid_busid(value: &str) -> bool {
    if value.is_empty() || value.len() > 31 {
        return false;
    }
    let Some((bus, ports)) = value.split_once('-') else {
        return false;
    };
    let number = |part: &str| {
        !part.is_empty()
            && part.len() <= 3
            && part.bytes().all(|b| b.is_ascii_digit())
            && part.parse::<u16>().is_ok_and(|n| n > 0 && n <= 255)
    };
    number(bus) && ports.split('.').all(number)
}
fn c_string(bytes: &[u8]) -> Result<String, String> {
    let end = bytes
        .iter()
        .position(|b| *b == 0)
        .ok_or("USB/IP bus ID is not terminated")?;
    if bytes[end..].iter().any(|b| *b != 0) {
        return Err("USB/IP bus ID padding is invalid".into());
    }
    String::from_utf8(bytes[..end].to_vec()).map_err(|_| "USB/IP bus ID encoding is invalid".into())
}
fn common(op: u16) -> [u8; 8] {
    let mut bytes = [0u8; 8];
    bytes[..2].copy_from_slice(&VERSION.to_be_bytes());
    bytes[2..4].copy_from_slice(&op.to_be_bytes());
    bytes
}
fn check_common(bytes: &[u8], op: u16) -> Result<(), String> {
    if bytes.len() < 8
        || u16::from_be_bytes([bytes[0], bytes[1]]) != VERSION
        || u16::from_be_bytes([bytes[2], bytes[3]]) != op
        || bytes[4..8] != [0, 0, 0, 0]
    {
        return Err("USB/IP exporter denied request or returned an invalid reply".into());
    }
    Ok(())
}
pub fn import_preface(busid: &str) -> Result<Vec<u8>, String> {
    if !valid_busid(busid) {
        return Err("Invalid USB bus ID".into());
    }
    let mut bytes = common(0x8003).to_vec();
    bytes.resize(IMPORT_REQUEST_BYTES, 0);
    bytes[8..8 + busid.len()].copy_from_slice(busid.as_bytes());
    Ok(bytes)
}
fn parse_import_preface(bytes: &[u8], expected: &str) -> Result<(), String> {
    if bytes.len() != IMPORT_REQUEST_BYTES {
        return Err("Invalid USB/IP import request size".into());
    }
    check_common(bytes, 0x8003)?;
    if c_string(&bytes[8..])? != expected {
        return Err("USB/IP import is restricted to the explicitly selected bus ID".into());
    }
    Ok(())
}
fn parse_device(bytes: &[u8]) -> Result<UsbDevice, String> {
    if bytes.len() != DEVICE_BYTES {
        return Err("Invalid USB/IP device record".into());
    }
    let busid = c_string(&bytes[256..288])?;
    if !valid_busid(&busid) {
        return Err("USB/IP exporter returned an invalid physical bus ID".into());
    }
    let speed = u32::from_be_bytes(bytes[296..300].try_into().map_err(|_| "Invalid speed")?);
    if !(1..=6).contains(&speed) || bytes[311] > 32 {
        return Err("USB/IP device exceeds supported limits".into());
    }
    Ok(UsbDevice {
        busid,
        vendor_id: u16::from_be_bytes([bytes[300], bytes[301]]),
        product_id: u16::from_be_bytes([bytes[302], bytes[303]]),
        speed,
        device_class: bytes[306],
        interfaces: bytes[311],
    })
}
pub fn validate_import_reply(reply: &[u8], busid: &str) -> Result<(u32, u32), String> {
    if reply.len() != 8 + DEVICE_BYTES {
        return Err("Invalid USB/IP import reply size".into());
    }
    check_common(reply, 0x0003)?;
    let device = parse_device(&reply[8..])?;
    if device.busid != busid {
        return Err("USB/IP exporter returned a different bus ID".into());
    }
    let busnum = u32::from_be_bytes(
        reply[296..300]
            .try_into()
            .map_err(|_| "Invalid bus number")?,
    );
    let devnum = u32::from_be_bytes(
        reply[300..304]
            .try_into()
            .map_err(|_| "Invalid device number")?,
    );
    if busnum == 0 || busnum > 65535 || devnum == 0 || devnum > 65535 {
        return Err("USB/IP device identity is invalid".into());
    }
    Ok(((busnum << 16) | devnum, device.speed))
}

/// 从 `OP_REP_IMPORT`（8 字节通用头 + 312 字节设备结构）提取 `idVendor`、`idProduct` 和 `bcdDevice`。
/// 对应 `usbip_usb_device` 内部偏移 300..306（全响应偏移 308..314）。
fn parse_import_device_ids(reply: &[u8]) -> Option<(u16, u16, u16)> {
    if reply.len() != 8 + DEVICE_BYTES {
        return None;
    }
    let vid = u16::from_be_bytes([reply[308], reply[309]]);
    let pid = u16::from_be_bytes([reply[310], reply[311]]);
    let bcd = u16::from_be_bytes([reply[312], reply[313]]);
    Some((vid, pid, bcd))
}

/// 查询宿主机 Windows 注册表 `usbflags\{VID}{PID}{BCD}\osvc`；
/// 若本机 Windows 已记录该设备不支持 Microsoft OS Descriptor 1.0（`osvc[0] == 0x00`），
/// 转发 `0x03EE` 字符串描述符请求给 usbipd-win + VBoxUSB 可能造成部分读卡器（如 14cd:1212）EP0 永久挂死。
fn host_ms_os_descriptor_disabled(vid: u16, pid: u16, bcd_device: u16) -> bool {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE,
            REG_BINARY,
        };
        let subkey: Vec<u16> = format!(
            "SYSTEM\\CurrentControlSet\\Control\\usbflags\\{vid:04X}{pid:04X}{bcd_device:04X}\0"
        )
        .encode_utf16()
        .collect();
        let value_name: Vec<u16> = "osvc\0".encode_utf16().collect();
        let mut key = 0;
        // Safety: subkey 与 value_name 均以 '\0' 结尾，且无论查询成败都会在返回前关闭打开的句柄。
        let open_rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut key,
            )
        };
        if open_rc != 0 {
            return false;
        }
        let mut reg_type = 0_u32;
        let mut buf = [0_u8; 8];
        let mut buf_len = buf.len() as u32;
        let query_rc = unsafe {
            RegQueryValueExW(
                key,
                value_name.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr(),
                &mut buf_len,
            )
        };
        unsafe {
            RegCloseKey(key);
        }
        query_rc == 0 && reg_type == REG_BINARY && buf_len >= 1 && buf[0] == 0x00
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (vid, pid, bcd_device);
        false
    }
}

/// 识别 USB/IP 控制端点 0 上的 `GET_DESCRIPTOR(STRING, index=0xEE)`（Microsoft OS String Descriptor 1.0）。
fn is_ep0_ms_os_string_request(header: &[u8; 48]) -> bool {
    let cmd = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let direction = u32::from_be_bytes([header[12], header[13], header[14], header[15]]);
    let ep = u32::from_be_bytes([header[16], header[17], header[18], header[19]]);
    let num_pkts = i32::from_be_bytes([header[32], header[33], header[34], header[35]]);
    cmd == 1
        && direction == 1
        && ep == 0
        && num_pkts <= 0
        && header[40..44] == [0x80, 0x06, 0xEE, 0x03]
}

/// 构造标准 48 字节 `USBIP_RET_SUBMIT`（含可选 IN 数据体）。
/// 所有合成应答（0x03EE STALL 或描述符缓存命中）共用同一套大端头部格式。
fn build_ret_submit(seqnum: u32, status: i32, payload: &[u8]) -> Vec<u8> {
    let mut reply = Vec::with_capacity(48 + payload.len());
    reply.resize(48, 0);
    reply[0..4].copy_from_slice(&3_u32.to_be_bytes());
    reply[4..8].copy_from_slice(&seqnum.to_be_bytes());
    reply[20..24].copy_from_slice(&status.to_be_bytes());
    reply[24..28].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    reply[32..36].copy_from_slice(&0xFFFF_FFFF_u32.to_be_bytes());
    reply.extend_from_slice(payload);
    reply
}

/// 构造标准 48 字节 `USBIP_RET_UNLINK`，用于取消尚在本地延迟队列中未发出给导出器的 URB。
fn build_ret_unlink(seqnum: u32, status: i32) -> [u8; 48] {
    let mut reply = [0_u8; 48];
    reply[0..4].copy_from_slice(&4_u32.to_be_bytes());
    reply[4..8].copy_from_slice(&seqnum.to_be_bytes());
    reply[20..24].copy_from_slice(&status.to_be_bytes());
    reply
}

/// 构造返回 `-EPIPE` (-32) STALL 状态的 48 字节 `USBIP_RET_SUBMIT`，符合 USB 2.0 对无 0xEE 描述符设备的标准应答。
fn stall_ret_submit(seqnum: u32) -> [u8; 48] {
    build_ret_submit(seqnum, -32, &[])
        .try_into()
        .expect("48-byte RET_SUBMIT header")
}

/// 判断 `OP_REP_IMPORT` 是否指向真实物理 USB 设备（存在接口且 VID 非零）。
/// 这样既能对所有真实设备启用按需 BOT 互斥保护，也避免影响使用全零合成记录的纯透传单元测试。
fn is_bot_guard_candidate(reply: &[u8]) -> bool {
    reply.len() == 8 + DEVICE_BYTES
        && reply[8 + 311] > 0
        && (reply[308] != 0 || reply[309] != 0)
}

/// 解析标准控制传输 `GET_DESCRIPTOR`（`bmRequestType == 0x80 && bRequest == 0x06`）。
/// 返回 `(desc_type, wValue, wIndex, wLength)`，供不可变描述符缓存与 BOT 延迟队列判定使用。
fn parse_get_descriptor_setup(setup: &[u8; 8]) -> Option<(u8, u16, u16, u16)> {
    if setup[0] != 0x80 || setup[1] != 0x06 {
        return None;
    }
    let w_value = u16::from_le_bytes([setup[2], setup[3]]);
    let desc_type = setup[3];
    let w_index = u16::from_le_bytes([setup[4], setup[5]]);
    let w_length = u16::from_le_bytes([setup[6], setup[7]]);
    Some((desc_type, w_value, w_index, w_length))
}

/// 遍历 USB 配置描述符，检查是否包含 Mass Storage SCSI Bulk-Only Transport (`08:06:50`) 接口。
/// 实测 `14cd:1212` 等 BOT 读卡器/U盘在 Bulk 事务期间穿插 EP0 `GET_DESCRIPTOR` 会污染 Bulk IN FIFO。
fn config_has_mass_storage_bot(desc: &[u8]) -> bool {
    let mut offset = 0;
    while offset + 2 <= desc.len() {
        let len = usize::from(desc[offset]);
        if len < 2 || offset + len > desc.len() {
            break;
        }
        // Interface Descriptor: bDescriptorType=0x04, length>=9, class=0x08, subclass=0x06, protocol=0x50.
        if desc[offset + 1] == 0x04
            && len >= 9
            && desc[offset + 5] == 0x08
            && desc[offset + 6] == 0x06
            && desc[offset + 7] == 0x50
        {
            return true;
        }
        offset += len;
    }
    false
}

/// 判断返回的 USB 描述符是否为完整载荷（短读或满足描述符自身声明的总长度）。
/// 只有完整描述符才能写入会话缓存，防止把 Windows 先探测 2/9 字节头部的截断结果当成完整描述符回放。
fn is_full_usb_descriptor(desc_type: u8, data: &[u8], w_length: u16) -> bool {
    if data.is_empty() {
        return false;
    }
    if data.len() < usize::from(w_length) {
        return true;
    }
    match desc_type {
        0x03 => data.len() >= 2 && usize::from(data[0]) >= 2 && usize::from(data[0]) <= data.len(),
        0x02 => {
            data.len() >= 4 && {
                let total = usize::from(u16::from_le_bytes([data[2], data[3]]));
                total >= 4 && total <= data.len()
            }
        }
        _ => false,
    }
}

/// 识别会终止当前 BOT 事务状态的 EP0 恢复请求（Mass Storage Reset / SET_CONFIGURATION / SET_INTERFACE）。
/// 注意 `CLEAR_FEATURE(ENDPOINT_HALT)` (`02 01`) 不属于此类：BOT STALL 恢复后仍需继续读完 CSW。
fn is_bot_control_recovery(setup: &[u8; 8]) -> bool {
    (setup[0] == 0x21 && setup[1] == 0xFF)
        || (setup[0] == 0x00 && setup[1] == 0x09)
        || (setup[0] == 0x01 && setup[1] == 0x0B)
}
fn encode(wire: Wire) -> Result<Vec<u8>, String> {
    let (op, body) = match wire {
        Wire::List => (1, vec![]),
        Wire::Devices(devices) => {
            if devices.len() > 16 {
                return Err("Too many USB devices".into());
            }
            (2, serde_json::to_vec(&devices).map_err(|e| e.to_string())?)
        }
        Wire::Import(id) => {
            if !valid_busid(&id) {
                return Err("Invalid USB bus ID".into());
            }
            (3, id.into_bytes())
        }
        Wire::Imported(reply) => (4, reply),
        Wire::Data(bytes) => {
            if bytes.is_empty() || bytes.len() > CHUNK {
                return Err("USB packet exceeds limits".into());
            }
            (5, bytes)
        }
        Wire::Close => (6, vec![]),
        Wire::Denied => (7, vec![]),
        Wire::Error(notice) => {
            let body = serde_json::to_vec(&notice).map_err(|e| e.to_string())?;
            if body.len() > MAX_ERROR_JSON_BYTES {
                return Err("USB error notice exceeds limits".into());
            }
            (8, body)
        }
    };
    let mut bytes = PREFIX.to_vec();
    bytes.push(op);
    bytes.extend(body);
    if bytes.len() > CHUNK + PREFIX.len() + 1 {
        return Err("USB frame exceeds limits".into());
    }
    Ok(bytes)
}
fn decode(frame: CtunFrame) -> Result<Wire, String> {
    if frame.kind != CtunStreamKind::Usb
        || frame.payload.len() > CHUNK + PREFIX.len() + 1
        || !frame.payload.starts_with(PREFIX)
    {
        return Err("Invalid USB CTUN frame".into());
    }
    let body = frame
        .payload
        .get(PREFIX.len() + 1..)
        .ok_or("Missing USB operation")?;
    match frame.payload[PREFIX.len()] {
        1 if body.is_empty() => Ok(Wire::List),
        2 => {
            let devices: Vec<UsbDevice> =
                serde_json::from_slice(body).map_err(|_| "Invalid USB device list")?;
            if devices.len() > 16 || devices.iter().any(|d| !valid_busid(&d.busid)) {
                return Err("USB device list exceeds limits".into());
            }
            Ok(Wire::Devices(devices))
        }
        3 => {
            let id = std::str::from_utf8(body).map_err(|_| "Invalid USB bus ID")?;
            if !valid_busid(id) {
                return Err("Invalid USB bus ID".into());
            }
            Ok(Wire::Import(id.into()))
        }
        4 if body.len() == 8 + DEVICE_BYTES => Ok(Wire::Imported(body.to_vec())),
        5 if !body.is_empty() => Ok(Wire::Data(body.to_vec())),
        6 if body.is_empty() => Ok(Wire::Close),
        7 if body.is_empty() => Ok(Wire::Denied),
        8 if !body.is_empty() && body.len() <= MAX_ERROR_JSON_BYTES => {
            let notice: UsbErrorNotice =
                serde_json::from_slice(body).map_err(|_| "Invalid USB error notice")?;
            Ok(Wire::Error(notice))
        }
        _ => Err("Unknown USB operation".into()),
    }
}
async fn send(
    connection: &CtunConnection,
    binding: &GrantBinding,
    wire: Wire,
) -> Result<(), String> {
    connection
        .send(CtunFrame {
            kind: CtunStreamKind::Usb,
            binding: binding.clone(),
            payload: encode(wire)?,
        })
        .await
        .map_err(|e| e.to_string())
}
async fn recv(connection: &CtunConnection, binding: &GrantBinding) -> Result<Wire, String> {
    decode(
        connection
            .recv_bound(binding)
            .await
            .map_err(|e| e.to_string())?,
    )
}
async fn exporter_inventory_at(exporter: std::net::SocketAddr) -> Result<Vec<UsbDevice>, String> {
    let mut socket = TcpStream::connect(exporter)
        .await
        .map_err(|_| "Existing loopback USB/IP exporter unavailable")?;
    socket
        .write_all(&common(0x8005))
        .await
        .map_err(|e| e.to_string())?;
    let mut header = [0u8; 12];
    socket
        .read_exact(&mut header)
        .await
        .map_err(|e| e.to_string())?;
    check_common(&header, 0x0005)?;
    let count = u32::from_be_bytes(
        header[8..12]
            .try_into()
            .map_err(|_| "Invalid USB/IP count")?,
    );
    if count > 256 {
        return Err("USB/IP exporter device count exceeds limit".into());
    }
    let mut devices = vec![];
    for _ in 0..count {
        let mut bytes = [0u8; DEVICE_BYTES];
        socket
            .read_exact(&mut bytes)
            .await
            .map_err(|e| e.to_string())?;
        let device = parse_device(&bytes)?;
        let mut interfaces = vec![0u8; device.interfaces as usize * 4];
        socket
            .read_exact(&mut interfaces)
            .await
            .map_err(|e| e.to_string())?;
        devices.push(device);
    }
    Ok(devices)
}
async fn list_exporter_at(
    policy: &UsbPolicy,
    exporter: std::net::SocketAddr,
) -> Result<Vec<UsbDevice>, String> {
    let mut devices = exporter_inventory_at(exporter).await?;
    devices.retain(|device| policy.permits(&device.busid));
    Ok(devices)
}

trait UsbIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> UsbIo for T {}
type UsbSocket = Box<dyn UsbIo>;
#[derive(Clone)]
enum Exporter {
    Loopback(std::net::SocketAddr),
    #[cfg(target_os = "macos")]
    Native(crate::remote_usb_libusb::ExportBackend),
}
impl Exporter {
    async fn list(&self, policy: &UsbPolicy) -> Result<Vec<UsbDevice>, String> {
        match self {
            Self::Loopback(address) => list_exporter_at(policy, *address).await,
            #[cfg(target_os = "macos")]
            Self::Native(backend) => {
                let backend = backend.clone();
                let approved = policy.allowed_busids.clone();
                tokio::task::spawn_blocking(move || {
                    backend
                        .inventory(&approved)
                        .map(|devices| devices.into_iter().map(native_device).collect())
                })
                .await
                .map_err(|error| error.to_string())?
            }
        }
    }
    async fn import(
        &self,
        policy: &UsbPolicy,
        busid: &str,
    ) -> Result<(UsbSocket, Vec<u8>), ImportFailure> {
        if !policy.permits(busid) {
            return Err(ImportFailure::Other(
                "USB bus ID is not locally approved".into(),
            ));
        }
        match self {
            Self::Loopback(address) => {
                let mut socket = TcpStream::connect(address).await.map_err(|_| {
                    ImportFailure::Unavailable(
                        "Existing loopback USB/IP exporter unavailable".into(),
                    )
                })?;
                let preface = import_preface(busid).map_err(ImportFailure::Other)?;
                socket
                    .write_all(&preface)
                    .await
                    .map_err(|e| ImportFailure::Other(e.to_string()))?;
                let mut reply = vec![0; 8 + DEVICE_BYTES];
                socket
                    .read_exact(&mut reply[..8])
                    .await
                    .map_err(|e| ImportFailure::Other(e.to_string()))?;
                // 服务端若仅返回 8 字节 OP_REP_IMPORT 错误头（如 usbipd-win 在 U 盘被资源管理器或安全软件锁定
                // 导致 CR_REMOVE_VETOED 时返回 status=2 / ST_DEV_BUSY），先校验头与状态码再读取设备结构体，避免误报 early eof。
                let version = u16::from_be_bytes([reply[0], reply[1]]);
                let op = u16::from_be_bytes([reply[2], reply[3]]);
                if version != VERSION || op != 0x0003 {
                    return Err(ImportFailure::Other(
                        "USB/IP exporter denied request or returned an invalid reply".into(),
                    ));
                }
                let status = u32::from_be_bytes([reply[4], reply[5], reply[6], reply[7]]);
                if status == 2 {
                    let diag = diagnose_usb_lock_blocking(busid.to_owned()).await;
                    return Err(ImportFailure::DeviceLocked(diag));
                }
                if status != 0 {
                    return Err(ImportFailure::Other(
                        "USB/IP exporter denied request or returned an invalid reply".into(),
                    ));
                }
                socket
                    .read_exact(&mut reply[8..])
                    .await
                    .map_err(|e| ImportFailure::Other(e.to_string()))?;
                validate_import_reply(&reply, busid).map_err(ImportFailure::Other)?;
                socket
                    .set_nodelay(true)
                    .map_err(|e| ImportFailure::Other(e.to_string()))?;
                Ok((Box::new(socket), reply))
            }
            #[cfg(target_os = "macos")]
            Self::Native(backend) => {
                let backend = backend.clone();
                let approved = policy.allowed_busids.clone();
                let busid = busid.to_owned();
                let session =
                    tokio::task::spawn_blocking(move || backend.attach(&busid, &approved))
                        .await
                        .map_err(|error| ImportFailure::Other(error.to_string()))?
                        .map_err(ImportFailure::Other)?;
                let reply = session.device.import_reply();
                let (socket, physical) = tokio::io::duplex(CHUNK * 2);
                // No local TCP port: only this grant-bound CTUN stream owns the
                // physical device. Dropping either end cancels/drains its URBs.
                tokio::spawn(async move {
                    let _ = session.serve(physical).await;
                });
                Ok((Box::new(socket), reply))
            }
        }
    }
}
#[cfg(target_os = "macos")]
fn native_device(device: crate::remote_usb_libusb::ExportDevice) -> UsbDevice {
    debug_assert_eq!(device.interface_records.len(), device.interfaces as usize);
    UsbDevice {
        busid: device.busid,
        vendor_id: device.vendor_id,
        product_id: device.product_id,
        speed: device.speed,
        device_class: device.device_class,
        interfaces: device.interfaces,
    }
}
fn local_exporter() -> Result<Exporter, String> {
    #[cfg(target_os = "macos")]
    {
        crate::remote_usb_libusb::ExportBackend::load().map(Exporter::Native)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(Exporter::Loopback(std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            3240,
        ))))
    }
}
/// Read-only local owner inventory. This is never sent directly to a remote
/// peer; the remote List operation always filters the explicit sharing policy.
pub async fn local_devices() -> Result<Vec<UsbDevice>, String> {
    #[cfg(target_os = "macos")]
    {
        tokio::task::spawn_blocking(|| {
            crate::remote_usb_libusb::ExportBackend::load()?
                .devices()
                .map(|devices| devices.into_iter().map(native_device).collect())
        })
        .await
        .map_err(|error| error.to_string())?
    }
    #[cfg(not(target_os = "macos"))]
    {
        tokio::time::timeout(
            Duration::from_secs(5),
            exporter_inventory_at(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                3240,
            ))),
        )
        .await
        .map_err(|_| "Local USB/IP inventory timed out")?
    }
}

/// 定位本机 `usbipd.exe`：优先使用官方默认安装路径，不存在时回退到 PATH 中的 `usbipd.exe`。
#[cfg(target_os = "windows")]
fn usbipd_executable() -> &'static str {
    let default_path = r"C:\Program Files\usbipd-win\usbipd.exe";
    if std::path::Path::new(default_path).is_file() {
        default_path
    } else {
        "usbipd.exe"
    }
}

/// 从 Windows PnP InstanceId（例如 `USB\VID_14CD&PID_1212\TEST00000001`）大小写不敏感地解析 VID/PID。
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn parse_vid_pid_from_instance_id(instance_id: &str) -> (u16, u16) {
    let parse_tag = |tag: &str| -> u16 {
        let upper = instance_id.to_ascii_uppercase();
        let Some(idx) = upper.find(tag) else {
            return 0;
        };
        let rest = &upper[idx + tag.len()..];
        let hex: String = rest
            .chars()
            .take(4)
            .take_while(|ch| ch.is_ascii_hexdigit())
            .collect();
        if hex.len() == 4 {
            u16::from_str_radix(&hex, 16).unwrap_or(0)
        } else {
            0
        }
    };
    (parse_tag("VID_"), parse_tag("PID_"))
}

/// `usbipd state` JSON 输出结构（只反序列化本机发现所需的字段，忽略未来版本新增字段）。
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
#[derive(Deserialize)]
struct UsbipdStateJson {
    #[serde(default, rename = "Devices")]
    devices: Vec<UsbipdStateDevice>,
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
#[derive(Deserialize)]
struct UsbipdStateDevice {
    #[serde(default, rename = "BusId")]
    bus_id: Option<String>,
    #[serde(default, rename = "ClientIPAddress")]
    client_ip_address: Option<String>,
    #[serde(default, rename = "Description")]
    description: Option<String>,
    #[serde(default, rename = "InstanceId")]
    instance_id: Option<String>,
    #[serde(default, rename = "PersistedGuid")]
    persisted_guid: Option<String>,
}

/// 解析 `usbipd state` 输出的完整物理设备列表（含尚未 `bind` 的鼠标/键盘/HID 等设备）。
/// 跳过 `BusId` 为空（已拔出但仍持久化的历史条目）或非法总线号的记录。
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn parse_usbipd_state_json(json: &str) -> Result<Vec<LocalUsbDevice>, String> {
    let parsed: UsbipdStateJson =
        serde_json::from_str(json).map_err(|_| "Invalid usbipd state JSON output")?;
    let mut devices = Vec::new();
    for entry in parsed.devices {
        let Some(busid) = entry.bus_id.as_deref().map(str::trim) else {
            continue;
        };
        if !valid_busid(busid) {
            continue;
        }
        let (vendor_id, product_id) = entry
            .instance_id
            .as_deref()
            .map(parse_vid_pid_from_instance_id)
            .unwrap_or((0, 0));
        let description = entry.description.and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.chars().take(160).collect::<String>())
            }
        });
        let exporter_bound = entry
            .persisted_guid
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let exporter_attached = entry
            .client_ip_address
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        devices.push(LocalUsbDevice {
            device: UsbDevice {
                busid: busid.to_owned(),
                vendor_id,
                product_id,
                speed: 0,
                device_class: 0,
                interfaces: 0,
            },
            description,
            exporter_bound,
            exporter_attached,
        });
    }
    Ok(devices)
}

/// 将总线号（如 `3-3`、`3-10`、`1-2.4`）拆分为数值元组以实现自然排序。
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn busid_sort_key(busid: &str) -> Vec<u16> {
    busid
        .split(['-', '.'])
        .map(|part| part.parse::<u16>().unwrap_or(u16::MAX))
        .collect()
}

/// 合并 `usbipd state`（全量物理设备）与 `127.0.0.1:3240`（已绑定导出的设备元数据）：
/// 保留未绑定设备（如鼠标/HID）以便本机用户直接在 UI 中一键共享绑定，同时去重并优先展示已绑定设备。
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn merge_windows_local_devices(
    state_devices: Vec<LocalUsbDevice>,
    exported: Vec<UsbDevice>,
) -> Vec<LocalUsbDevice> {
    let mut by_busid: HashMap<String, LocalUsbDevice> = HashMap::new();
    for item in state_devices {
        by_busid
            .entry(item.device.busid.clone())
            .or_insert(item);
    }
    for exp in exported {
        if let Some(existing) = by_busid.get_mut(&exp.busid) {
            existing.device.speed = exp.speed;
            existing.device.device_class = exp.device_class;
            existing.device.interfaces = exp.interfaces;
            if existing.device.vendor_id == 0 {
                existing.device.vendor_id = exp.vendor_id;
            }
            if existing.device.product_id == 0 {
                existing.device.product_id = exp.product_id;
            }
            existing.exporter_bound = true;
        } else {
            let busid = exp.busid.clone();
            by_busid.insert(
                busid,
                LocalUsbDevice {
                    device: exp,
                    description: None,
                    exporter_bound: true,
                    exporter_attached: false,
                },
            );
        }
    }
    let mut merged: Vec<LocalUsbDevice> = by_busid.into_values().collect();
    merged.sort_by(|a, b| {
        b.exporter_bound
            .cmp(&a.exporter_bound)
            .then_with(|| busid_sort_key(&a.device.busid).cmp(&busid_sort_key(&b.device.busid)))
            .then_with(|| a.device.busid.cmp(&b.device.busid))
    });
    merged.truncate(64);
    merged
}

/// 读取本机可见 USB 设备详细信息。
/// Windows 端合并 `usbipd state`（免提权、包含未共享的鼠标/键盘/HID）与 `127.0.0.1:3240` 导出列表，
/// 解决仅查询 3240 端口时未绑定设备完全从「本机 USB 设备」列表中隐身的问题。
pub async fn local_devices_detailed() -> (Vec<LocalUsbDevice>, Option<String>) {
    #[cfg(target_os = "windows")]
    {
        let (exported_res, state_res) = tokio::join!(local_devices(), async {
            tokio::task::spawn_blocking(|| {
                let Some((true, stdout, _)) = run_hidden_command(
                    usbipd_executable(),
                    &["state"],
                    Duration::from_secs(3),
                ) else {
                    return Err("usbipd state unavailable".to_string());
                };
                parse_usbipd_state_json(&stdout)
            })
            .await
            .map_err(|e| e.to_string())
            .and_then(|inner| inner)
        });
        let export_err = exported_res.as_ref().err().cloned();
        let exported = exported_res.unwrap_or_default();
        match state_res {
            Ok(state_devices) => (merge_windows_local_devices(state_devices, exported), export_err),
            Err(_) if !exported.is_empty() => (
                exported
                    .into_iter()
                    .map(|device| LocalUsbDevice {
                        device,
                        description: None,
                        exporter_bound: true,
                        exporter_attached: false,
                    })
                    .collect(),
                export_err,
            ),
            Err(_) => (vec![], export_err),
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        match local_devices().await {
            Ok(devices) => (
                devices
                    .into_iter()
                    .map(|device| LocalUsbDevice {
                        device,
                        description: None,
                        exporter_bound: true,
                        exporter_attached: false,
                    })
                    .collect(),
                None,
            ),
            Err(detail) => (vec![], Some(detail)),
        }
    }
}

/// 在 Windows 上确保用户明确开启共享的设备已完成 `usbipd bind`（不加 `--force`，以免在尚未远控挂载时就断开被控端本地鼠标）。
/// 若当前进程权限不足，通过 Windows 原生 UAC `Start-Process -Verb RunAs -Wait` 弹出官方提权确认并复检绑定结果。
pub async fn ensure_windows_usbipd_bound(busids: &[String]) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        for busid in busids {
            if !valid_busid(busid) {
                return Err("Invalid USB bus ID".into());
            }
        }
        let requested = busids.to_vec();
        tokio::task::spawn_blocking(move || {
            let exe = usbipd_executable();
            let read_state = || -> Option<Vec<LocalUsbDevice>> {
                let (true, stdout, _) =
                    run_hidden_command(exe, &["state"], Duration::from_secs(3))?
                else {
                    return None;
                };
                parse_usbipd_state_json(&stdout).ok()
            };
            let Some(initial_devices) = read_state() else {
                // 若无法读取 usbipd state（例如未安装 usbipd-win），不在此阻断纯策略保存。
                return Ok(());
            };
            let to_bind: Vec<String> = requested
                .into_iter()
                .filter(|id| {
                    initial_devices
                        .iter()
                        .any(|d| d.device.busid == *id && !d.exporter_bound)
                })
                .collect();
            for busid in to_bind {
                let direct =
                    run_hidden_command(exe, &["bind", "--busid", &busid], Duration::from_secs(8));
                let mut need_uac = false;
                let mut direct_ok = false;
                if let Some((ok, stdout, stderr)) = direct {
                    direct_ok = ok;
                    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
                    if !ok
                        && (combined.contains("access is denied")
                            || combined.contains("administrator")
                            || combined.contains("elevat")
                            || combined.contains("permission")
                            || combined.contains("requires"))
                    {
                        need_uac = true;
                    }
                } else {
                    need_uac = true;
                }
                let bound_after_direct = direct_ok
                    && read_state().is_some_and(|list| {
                        list.iter()
                            .any(|d| d.device.busid == busid && d.exporter_bound)
                    });
                if bound_after_direct {
                    continue;
                }
                if need_uac || !direct_ok {
                    let escaped_exe = exe.replace('\'', "''");
                    let ps_script = format!(
                        "Start-Process -FilePath '{escaped_exe}' -ArgumentList 'bind','--busid','{busid}' -Verb RunAs -Wait"
                    );
                    let _ = run_hidden_command(
                        "powershell.exe",
                        &["-NoProfile", "-Command", &ps_script],
                        Duration::from_secs(35),
                    );
                }
                let bound_final = read_state().is_some_and(|list| {
                    list.iter()
                        .any(|d| d.device.busid == busid && d.exporter_bound)
                });
                if !bound_final {
                    return Err(format!(
                        "Failed to bind USB device {busid} in usbipd-win; administrator approval (UAC) is required"
                    ));
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| e.to_string())?
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = busids;
        Ok(())
    }
}
pub fn sharing_supported() -> bool {
    cfg!(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows"
    ))
}

/// 记录已发往本地导出器但尚未收到 `RET_SUBMIT` 的 URB 元数据。
struct PendingUrb {
    direction: u32,
    ep: u32,
    /// 若该 EP0 请求是 `GET_DESCRIPTOR`，记录 `(desc_type, wValue, wIndex, wLength)`。
    desc_meta: Option<(u8, u16, u16, u16)>,
}

/// 被 BOT/EP0 互斥保护暂存在本地队列的完整 URB（含 48 字节头和可选 OUT 数据体）。
struct DeferredUrb {
    seqnum: u32,
    ep: u32,
    direction: u32,
    desc_meta: Option<(u8, u16, u16, u16)>,
    cbw_tag: Option<u32>,
    packet: Vec<u8>,
}

/// 全双工 USB/IP 传输保护层：同时处理 `0x03EE` MS OS 描述符快速 STALL 以及
/// USB Mass Storage BOT (`08:06:50`) 设备在 Bulk 事务期间的 EP0 `GET_DESCRIPTOR` 缓存与互斥调度。
/// 根因：部分 Windows 客户端会在 `READ CAPACITY (10)` / `MODE SENSE (6)` 等 CBW→Data→CSW
/// 事务尚未结束时穿插 EP0 `GET_DESCRIPTOR(STRING)`，导致 `14cd:1212` 等芯片的 Bulk IN 缓冲区损坏并永久挂死。
async fn transfer_with_usbip_guard<S: AsyncRead + AsyncWrite + Unpin>(
    connection: &CtunConnection,
    binding: &GrantBinding,
    socket: S,
    block_ms_os_0xee: bool,
    enable_bot_guard: bool,
) -> Result<(), String> {
    if !block_ms_os_0xee && !enable_bot_guard {
        return transfer(connection, binding, socket).await;
    }

    const USBIP_HEADER_BYTES: usize = 48;
    const MAX_CONTROL_DATA: usize = 64 * 1024;
    const MAX_CACHED_DESC_BYTES: usize = 4096;
    const MAX_CACHED_DESCS: usize = 32;
    const MAX_DEFERRED_URBS: usize = 32;
    const GUARD_STALL_TIMEOUT: Duration = Duration::from_secs(2);

    let (mut sock_reader, mut sock_writer) = tokio::io::split(socket);
    // 独立的持久化收发通道确保 CTUN `recv_bound` 与本地 socket 读取绝不会在 `select!` 中被半途取消。
    let (ctun_in_tx, mut ctun_in_rx) = mpsc::channel::<Result<Wire, String>>(32);
    let (sock_in_tx, mut sock_in_rx) = mpsc::channel::<Result<Vec<u8>, String>>(32);
    let (ctun_out_tx, mut ctun_out_rx) = mpsc::channel::<Wire>(64);

    let ctun_in_task = async move {
        // 将 Sender 移入异步块以保证退出时立即释放，使 coordinator_task 的 recv() 能观测到 None。
        let tx = ctun_in_tx;
        loop {
            match recv(connection, binding).await {
                Ok(Wire::Close) => {
                    let _ = tx.send(Ok(Wire::Close)).await;
                    return Ok::<(), String>(());
                }
                Ok(wire) => {
                    if tx.send(Ok(wire)).await.is_err() {
                        return Ok(());
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(err.clone())).await;
                    return Err(err);
                }
            }
        }
    };

    let sock_in_task = async {
        // 将 Sender 移入异步块以保证导出器 EOF (Ok(0)) 时立即关闭通道，避免 sock_closed 永不触发。
        let tx = sock_in_tx;
        let mut buf = vec![0_u8; CHUNK];
        loop {
            match sock_reader.read(&mut buf).await {
                Ok(0) => return Ok::<(), String>(()),
                Ok(n) => {
                    if tx.send(Ok(buf[..n].to_vec())).await.is_err() {
                        return Ok(());
                    }
                }
                Err(err) => {
                    let message = err.to_string();
                    let _ = tx.send(Err(message.clone())).await;
                    return Err(message);
                }
            }
        }
    };

    let ctun_out_task = async {
        while let Some(wire) = ctun_out_rx.recv().await {
            match wire {
                Wire::Data(bytes) if bytes.len() > CHUNK => {
                    for chunk in bytes.chunks(CHUNK) {
                        send(connection, binding, Wire::Data(chunk.to_vec())).await?;
                    }
                }
                other => {
                    send(connection, binding, other).await?;
                }
            }
        }
        Ok::<(), String>(())
    };

    let coordinator_task = async {
        let mut client_buf: Vec<u8> = Vec::new();
        let mut server_buf: Vec<u8> = Vec::new();
        let mut c2s_passthrough_remaining: usize = 0;
        let mut s2c_passthrough_remaining: usize = 0;
        let mut raw_passthrough = false;
        let mut bot_mode = false;
        let mut desc_cache: HashMap<(u16, u16), Vec<u8>> = HashMap::new();
        let mut pending: HashMap<u32, PendingUrb> = HashMap::new();
        let mut pending_unlinks: HashMap<u32, u32> = HashMap::new();
        let mut ep0_inflight: usize = 0;
        let mut ep0_since: Option<tokio::time::Instant> = None;
        let mut bot_inflight: Option<(u32, tokio::time::Instant)> = None;
        let mut deferred_ep0: VecDeque<DeferredUrb> = VecDeque::new();
        let mut deferred_bulk: VecDeque<DeferredUrb> = VecDeque::new();
        let mut ctun_closed = false;
        let mut sock_closed = false;

        let send_ctun = |tx: &mpsc::Sender<Wire>, bytes: Vec<u8>| {
            let tx = tx.clone();
            async move {
                if bytes.is_empty() {
                    return Ok::<(), String>(());
                }
                for chunk in bytes.chunks(CHUNK) {
                    tx.send(Wire::Data(chunk.to_vec()))
                        .await
                        .map_err(|_| "USB output channel closed".to_string())?;
                }
                Ok(())
            }
        };

        // 释放因互斥保护暂存的 EP0 或 Bulk 队列；释放前再次检查描述符缓存以就地命中重复请求。
        #[allow(clippy::too_many_arguments)]
        async fn flush_deferred(
            sock_writer: &mut (impl AsyncWrite + Unpin),
            ctun_out_tx: &mpsc::Sender<Wire>,
            desc_cache: &HashMap<(u16, u16), Vec<u8>>,
            pending: &mut HashMap<u32, PendingUrb>,
            ep0_inflight: &mut usize,
            ep0_since: &mut Option<tokio::time::Instant>,
            bot_inflight: &mut Option<(u32, tokio::time::Instant)>,
            deferred_ep0: &mut VecDeque<DeferredUrb>,
            deferred_bulk: &mut VecDeque<DeferredUrb>,
        ) -> Result<(), String> {
            if bot_inflight.is_none() && !deferred_ep0.is_empty() {
                while let Some(item) = deferred_ep0.pop_front() {
                    if let Some((desc_type, w_val, w_idx, w_len)) = item.desc_meta {
                        if matches!(desc_type, 0x02 | 0x03) && w_val != 0x03EE {
                            if let Some(cached) = desc_cache.get(&(w_val, w_idx)) {
                                let take = cached.len().min(usize::from(w_len));
                                let reply = build_ret_submit(item.seqnum, 0, &cached[..take]);
                                for chunk in reply.chunks(CHUNK) {
                                    ctun_out_tx
                                        .send(Wire::Data(chunk.to_vec()))
                                        .await
                                        .map_err(|_| "USB output channel closed".to_string())?;
                                }
                                continue;
                            }
                        }
                    }
                    sock_writer
                        .write_all(&item.packet)
                        .await
                        .map_err(|e| e.to_string())?;
                    pending.insert(
                        item.seqnum,
                        PendingUrb {
                            direction: item.direction,
                            ep: item.ep,
                            desc_meta: item.desc_meta,
                        },
                    );
                    if *ep0_inflight == 0 {
                        *ep0_since = Some(tokio::time::Instant::now());
                    }
                    *ep0_inflight += 1;
                }
            }
            if *ep0_inflight == 0 && bot_inflight.is_none() && !deferred_bulk.is_empty() {
                while let Some(item) = deferred_bulk.pop_front() {
                    sock_writer
                        .write_all(&item.packet)
                        .await
                        .map_err(|e| e.to_string())?;
                    pending.insert(
                        item.seqnum,
                        PendingUrb {
                            direction: item.direction,
                            ep: item.ep,
                            desc_meta: item.desc_meta,
                        },
                    );
                    if let Some(tag) = item.cbw_tag {
                        *bot_inflight = Some((tag, tokio::time::Instant::now()));
                    }
                }
            }
            Ok(())
        }

        loop {
            // 处理客户端 -> 导出器方向缓冲。
            while !client_buf.is_empty() {
                if raw_passthrough {
                    let bytes = std::mem::take(&mut client_buf);
                    sock_writer
                        .write_all(&bytes)
                        .await
                        .map_err(|e| e.to_string())?;
                    break;
                }
                if c2s_passthrough_remaining > 0 {
                    let take = client_buf.len().min(c2s_passthrough_remaining);
                    let chunk: Vec<u8> = client_buf.drain(..take).collect();
                    sock_writer
                        .write_all(&chunk)
                        .await
                        .map_err(|e| e.to_string())?;
                    c2s_passthrough_remaining -= take;
                    continue;
                }
                if client_buf.len() < USBIP_HEADER_BYTES {
                    break;
                }
                let header: [u8; USBIP_HEADER_BYTES] = client_buf[..USBIP_HEADER_BYTES]
                    .try_into()
                    .expect("48-byte USB/IP header");
                let cmd = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
                let seqnum = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
                match cmd {
                    1 => {
                        let direction =
                            u32::from_be_bytes([header[12], header[13], header[14], header[15]]);
                        let ep =
                            u32::from_be_bytes([header[16], header[17], header[18], header[19]]);
                        let tx_len =
                            u32::from_be_bytes([header[24], header[25], header[26], header[27]])
                                as usize;
                        let num_pkts =
                            i32::from_be_bytes([header[32], header[33], header[34], header[35]]);
                        let setup: [u8; 8] = header[40..48].try_into().expect("8-byte setup");
                        let out_len = if direction == 0 { tx_len } else { 0 };
                        let iso_len = if num_pkts > 0 {
                            (num_pkts as usize).saturating_mul(16)
                        } else {
                            0
                        };
                        let body_len = out_len.saturating_add(iso_len);

                        if block_ms_os_0xee
                            && out_len == 0
                            && iso_len == 0
                            && is_ep0_ms_os_string_request(&header)
                        {
                            client_buf.drain(..USBIP_HEADER_BYTES);
                            send_ctun(&ctun_out_tx, stall_ret_submit(seqnum).to_vec()).await?;
                            continue;
                        }

                        let desc_meta = if enable_bot_guard
                            && ep == 0
                            && direction == 1
                            && num_pkts <= 0
                            && iso_len == 0
                        {
                            parse_get_descriptor_setup(&setup)
                        } else {
                            None
                        };

                        // 已缓存的不可变 CONFIG (0x02) / STRING (0x03) 描述符直接由本地返回，永不打扰物理芯片。
                        if let Some((desc_type, w_val, w_idx, w_len)) = desc_meta {
                            if matches!(desc_type, 0x02 | 0x03) && w_val != 0x03EE {
                                if let Some(cached) = desc_cache.get(&(w_val, w_idx)) {
                                    client_buf.drain(..USBIP_HEADER_BYTES);
                                    let take = cached.len().min(usize::from(w_len));
                                    send_ctun(
                                        &ctun_out_tx,
                                        build_ret_submit(seqnum, 0, &cached[..take]),
                                    )
                                    .await?;
                                    continue;
                                }
                            }
                        }

                        let maybe_cbw_header =
                            ep != 0 && direction == 0 && num_pkts <= 0 && tx_len == 31;
                        let need_body = (ep == 0 && body_len <= MAX_CONTROL_DATA)
                            || maybe_cbw_header
                            || (!deferred_bulk.is_empty()
                                && ep != 0
                                && body_len <= MAX_CONTROL_DATA);
                        if need_body && client_buf.len() < USBIP_HEADER_BYTES + body_len {
                            break;
                        }

                        let cbw_tag = if maybe_cbw_header
                            && client_buf[USBIP_HEADER_BYTES..USBIP_HEADER_BYTES + 4] == *b"USBC"
                        {
                            Some(u32::from_le_bytes(
                                client_buf[USBIP_HEADER_BYTES + 4..USBIP_HEADER_BYTES + 8]
                                    .try_into()
                                    .expect("4-byte CBW tag"),
                            ))
                        } else {
                            None
                        };

                        if ep != 0 && !bot_mode {
                            if enable_bot_guard && cbw_tag.is_some() {
                                bot_mode = true;
                            } else if pending.is_empty()
                                && server_buf.is_empty()
                                && s2c_passthrough_remaining == 0
                                && deferred_ep0.is_empty()
                                && deferred_bulk.is_empty()
                            {
                                // 非 BOT 设备在所有已发请求排空后立即退回无解析透明透传。
                                raw_passthrough = true;
                                let bytes = std::mem::take(&mut client_buf);
                                sock_writer
                                    .write_all(&bytes)
                                    .await
                                    .map_err(|e| e.to_string())?;
                                break;
                            }
                        }

                        if bot_mode {
                            if ep == 0 {
                                if is_bot_control_recovery(&setup) {
                                    // 设备收到重置/重新配置请求时立即清除旧的 BOT 占用标记。
                                    bot_inflight = None;
                                } else if bot_inflight.is_some()
                                    && desc_meta.is_some()
                                    && body_len <= MAX_CONTROL_DATA
                                    && deferred_ep0.len() < MAX_DEFERRED_URBS
                                {
                                    let packet: Vec<u8> = client_buf
                                        .drain(..USBIP_HEADER_BYTES + body_len)
                                        .collect();
                                    deferred_ep0.push_back(DeferredUrb {
                                        seqnum,
                                        ep,
                                        direction,
                                        desc_meta,
                                        cbw_tag: None,
                                        packet,
                                    });
                                    continue;
                                }
                            } else if ep0_inflight > 0
                                && bot_inflight.is_none()
                                && (cbw_tag.is_some() || !deferred_bulk.is_empty())
                                && need_body
                                && deferred_bulk.len() < MAX_DEFERRED_URBS
                            {
                                // 反向互斥：若 EP0 正在物理传输中，暂缓新 CBW 及其后续 Bulk URB，避免再次重叠。
                                let packet: Vec<u8> =
                                    client_buf.drain(..USBIP_HEADER_BYTES + body_len).collect();
                                deferred_bulk.push_back(DeferredUrb {
                                    seqnum,
                                    ep,
                                    direction,
                                    desc_meta: None,
                                    cbw_tag,
                                    packet,
                                });
                                continue;
                            } else if let Some(tag) = cbw_tag {
                                bot_inflight = Some((tag, tokio::time::Instant::now()));
                            }
                        }

                        pending.insert(
                            seqnum,
                            PendingUrb {
                                direction,
                                ep,
                                desc_meta,
                            },
                        );
                        if ep == 0 {
                            if ep0_inflight == 0 {
                                ep0_since = Some(tokio::time::Instant::now());
                            }
                            ep0_inflight += 1;
                        }
                        if need_body {
                            let packet: Vec<u8> =
                                client_buf.drain(..USBIP_HEADER_BYTES + body_len).collect();
                            sock_writer
                                .write_all(&packet)
                                .await
                                .map_err(|e| e.to_string())?;
                        } else {
                            let hdr_bytes: Vec<u8> =
                                client_buf.drain(..USBIP_HEADER_BYTES).collect();
                            sock_writer
                                .write_all(&hdr_bytes)
                                .await
                                .map_err(|e| e.to_string())?;
                            c2s_passthrough_remaining = body_len;
                        }
                    }
                    2 => {
                        let unlink_target =
                            u32::from_be_bytes([header[20], header[21], header[22], header[23]]);
                        client_buf.drain(..USBIP_HEADER_BYTES);
                        // 若被取消的 URB 尚在本地延迟队列内未发送给导出器，直接就地返回 -ECONNRESET (-104)。
                        let removed_ep0 = deferred_ep0
                            .iter()
                            .position(|u| u.seqnum == unlink_target)
                            .map(|idx| deferred_ep0.remove(idx));
                        let removed_bulk = if removed_ep0.is_none() {
                            deferred_bulk
                                .iter()
                                .position(|u| u.seqnum == unlink_target)
                                .map(|idx| deferred_bulk.remove(idx))
                        } else {
                            None
                        };
                        if removed_ep0.is_some() || removed_bulk.is_some() {
                            send_ctun(&ctun_out_tx, build_ret_unlink(seqnum, -104).to_vec())
                                .await?;
                            continue;
                        }
                        pending_unlinks.insert(seqnum, unlink_target);
                        sock_writer
                            .write_all(&header)
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                    _ => {
                        if pending.is_empty()
                            && server_buf.is_empty()
                            && s2c_passthrough_remaining == 0
                            && deferred_ep0.is_empty()
                            && deferred_bulk.is_empty()
                        {
                            raw_passthrough = true;
                            let bytes = std::mem::take(&mut client_buf);
                            sock_writer
                                .write_all(&bytes)
                                .await
                                .map_err(|e| e.to_string())?;
                            break;
                        }
                        return Err("USB/IP stream received an unexpected command".into());
                    }
                }
            }

            // 处理导出器 -> 客户端方向缓冲。
            while !server_buf.is_empty() {
                if raw_passthrough {
                    let bytes = std::mem::take(&mut server_buf);
                    send_ctun(&ctun_out_tx, bytes).await?;
                    break;
                }
                if s2c_passthrough_remaining > 0 {
                    let take = server_buf.len().min(s2c_passthrough_remaining);
                    let chunk: Vec<u8> = server_buf.drain(..take).collect();
                    send_ctun(&ctun_out_tx, chunk).await?;
                    s2c_passthrough_remaining -= take;
                    continue;
                }
                if server_buf.len() < USBIP_HEADER_BYTES {
                    break;
                }
                let header: [u8; USBIP_HEADER_BYTES] = server_buf[..USBIP_HEADER_BYTES]
                    .try_into()
                    .expect("48-byte USB/IP reply header");
                let cmd = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
                let seqnum = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
                let status = i32::from_be_bytes([header[20], header[21], header[22], header[23]]);
                match cmd {
                    3 => {
                        let actual_len =
                            i32::from_be_bytes([header[24], header[25], header[26], header[27]]);
                        let num_pkts =
                            i32::from_be_bytes([header[32], header[33], header[34], header[35]]);
                        let (direction, ep, desc_meta) = pending
                            .get(&seqnum)
                            .map(|meta| (meta.direction, meta.ep, meta.desc_meta))
                            .unwrap_or((0, u32::MAX, None));
                        let in_len = if direction == 1 && actual_len > 0 {
                            actual_len as usize
                        } else {
                            0
                        };
                        let iso_len = if num_pkts > 0 {
                            (num_pkts as usize).saturating_mul(16)
                        } else {
                            0
                        };
                        let body_len = in_len.saturating_add(iso_len);
                        let need_body = (ep == 0
                            && desc_meta.is_some()
                            && iso_len == 0
                            && in_len <= MAX_CONTROL_DATA)
                            || (bot_mode
                                && ep != 0
                                && direction == 1
                                && iso_len == 0
                                && in_len == 13);
                        if need_body && server_buf.len() < USBIP_HEADER_BYTES + body_len {
                            break;
                        }
                        pending.remove(&seqnum);
                        if ep == 0 {
                            ep0_inflight = ep0_inflight.saturating_sub(1);
                            if ep0_inflight == 0 {
                                ep0_since = None;
                            }
                        }
                        if need_body {
                            let packet: Vec<u8> =
                                server_buf.drain(..USBIP_HEADER_BYTES + body_len).collect();
                            let in_data = &packet[USBIP_HEADER_BYTES..USBIP_HEADER_BYTES + in_len];
                            if ep == 0 && status == 0 {
                                if let Some((desc_type, w_val, w_idx, w_len)) = desc_meta {
                                    if enable_bot_guard
                                        && desc_type == 0x02
                                        && config_has_mass_storage_bot(in_data)
                                    {
                                        bot_mode = true;
                                    }
                                    if enable_bot_guard
                                        && matches!(desc_type, 0x02 | 0x03)
                                        && w_val != 0x03EE
                                        && in_len <= MAX_CACHED_DESC_BYTES
                                        && desc_cache.len() < MAX_CACHED_DESCS
                                        && is_full_usb_descriptor(desc_type, in_data, w_len)
                                    {
                                        desc_cache.insert((w_val, w_idx), in_data.to_vec());
                                    }
                                }
                            } else if ep != 0 && in_len == 13 && in_data.starts_with(b"USBS") {
                                // 收到 13 字节 CSW（无论状态码）即标志着本轮 BOT 事务结束。
                                bot_inflight = None;
                            }
                            send_ctun(&ctun_out_tx, packet).await?;
                        } else {
                            let hdr_bytes: Vec<u8> =
                                server_buf.drain(..USBIP_HEADER_BYTES).collect();
                            send_ctun(&ctun_out_tx, hdr_bytes).await?;
                            s2c_passthrough_remaining = body_len;
                        }
                        flush_deferred(
                            &mut sock_writer,
                            &ctun_out_tx,
                            &desc_cache,
                            &mut pending,
                            &mut ep0_inflight,
                            &mut ep0_since,
                            &mut bot_inflight,
                            &mut deferred_ep0,
                            &mut deferred_bulk,
                        )
                        .await?;
                    }
                    4 => {
                        server_buf.drain(..USBIP_HEADER_BYTES);
                        send_ctun(&ctun_out_tx, header.to_vec()).await?;
                        if let Some(target_seq) = pending_unlinks.remove(&seqnum) {
                            if status == -104 {
                                if let Some(meta) = pending.remove(&target_seq) {
                                    if meta.ep == 0 {
                                        ep0_inflight = ep0_inflight.saturating_sub(1);
                                        if ep0_inflight == 0 {
                                            ep0_since = None;
                                        }
                                    } else {
                                        bot_inflight = None;
                                    }
                                }
                            }
                        }
                        flush_deferred(
                            &mut sock_writer,
                            &ctun_out_tx,
                            &desc_cache,
                            &mut pending,
                            &mut ep0_inflight,
                            &mut ep0_since,
                            &mut bot_inflight,
                            &mut deferred_ep0,
                            &mut deferred_bulk,
                        )
                        .await?;
                    }
                    _ => {
                        return Err("USB/IP exporter returned an unexpected reply".into());
                    }
                }
            }

            if ctun_closed || sock_closed {
                if sock_closed {
                    if raw_passthrough && !server_buf.is_empty() {
                        let bytes = std::mem::take(&mut server_buf);
                        let _ = send_ctun(&ctun_out_tx, bytes).await;
                    }
                    let _ = ctun_out_tx.send(Wire::Close).await;
                }
                // 直接丢弃 ctun_out_tx 和 sock_writer 而不 await shutdown，避免让出执行权后被
                // serve_with_backend_opts 的 biased `connection.closed()` 抢占正常退出路径。
                drop(ctun_out_tx);
                return Ok::<bool, String>(sock_closed);
            }

            // 仅在有延迟队列待冲刷时启用看门狗，避免异常设备遗漏 CSW 导致 EP0/Bulk 永久死锁。
            let watchdog_deadline = if !deferred_ep0.is_empty() {
                bot_inflight.map(|(_, since)| since + GUARD_STALL_TIMEOUT)
            } else if !deferred_bulk.is_empty() {
                ep0_since.map(|since| since + GUARD_STALL_TIMEOUT)
            } else {
                None
            };

            tokio::select! {
                incoming = ctun_in_rx.recv() => {
                    match incoming {
                        Some(Ok(Wire::Data(bytes))) => client_buf.extend_from_slice(&bytes),
                        Some(Ok(Wire::Close)) | None => {
                            ctun_closed = true;
                        }
                        Some(Ok(_)) => return Err("USB stream received an unexpected operation".into()),
                        Some(Err(err)) => return Err(err),
                    }
                }
                from_sock = sock_in_rx.recv() => {
                    match from_sock {
                        Some(Ok(bytes)) => server_buf.extend_from_slice(&bytes),
                        Some(Err(err)) => return Err(err),
                        None => {
                            sock_closed = true;
                        }
                    }
                }
                _ = async {
                    match watchdog_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    if !deferred_ep0.is_empty() {
                        bot_inflight = None;
                    }
                    if !deferred_bulk.is_empty() {
                        ep0_inflight = 0;
                        ep0_since = None;
                    }
                    flush_deferred(
                        &mut sock_writer,
                        &ctun_out_tx,
                        &desc_cache,
                        &mut pending,
                        &mut ep0_inflight,
                        &mut ep0_since,
                        &mut bot_inflight,
                        &mut deferred_ep0,
                        &mut deferred_bulk,
                    )
                    .await?;
                }
            }
        }
    };

    tokio::pin!(ctun_in_task);
    tokio::pin!(sock_in_task);
    tokio::pin!(ctun_out_task);
    tokio::pin!(coordinator_task);
    let mut ctun_out_done = false;
    let mut ctun_in_done = false;
    let mut sock_in_done = false;

    loop {
        tokio::select! {
            res = &mut coordinator_task => {
                let sent_close = res?;
                // 仅在导出器主动关闭（入队了 Wire::Close）时短暂等待发送通道排空，
                // 绝不在对端已发起关闭时等待 connection.closed() 以防抢占正常退出。
                if sent_close && !ctun_out_done {
                    let _ = tokio::time::timeout(Duration::from_millis(500), &mut ctun_out_task).await;
                }
                return Ok(());
            }
            res = &mut ctun_out_task, if !ctun_out_done => {
                ctun_out_done = true;
                res?;
            }
            res = &mut ctun_in_task, if !ctun_in_done => {
                ctun_in_done = true;
                res?;
            }
            res = &mut sock_in_task, if !sock_in_done => {
                sock_in_done = true;
                res?;
            }
        }
    }
}

async fn transfer<S: AsyncRead + AsyncWrite + Unpin>(
    connection: &CtunConnection,
    binding: &GrantBinding,
    socket: S,
) -> Result<(), String> {
    // Each direction owns a persistent read future. Dropping CTUN recv_bound
    // on every local socket read can discard a partially consumed QUIC frame.
    let (mut reader, mut writer) = tokio::io::split(socket);
    let incoming = async {
        loop {
            match recv(connection, binding).await? {
                Wire::Data(bytes) => writer.write_all(&bytes).await.map_err(|e| e.to_string())?,
                Wire::Close => return Ok::<(), String>(()),
                _ => return Err("USB stream received an unexpected operation".into()),
            }
        }
    };
    let outgoing = async {
        let mut bytes = vec![0u8; CHUNK];
        loop {
            let count = reader.read(&mut bytes).await.map_err(|e| e.to_string())?;
            if count == 0 {
                let _ = send(connection, binding, Wire::Close).await;
                return Ok::<(), String>(());
            }
            send(connection, binding, Wire::Data(bytes[..count].to_vec())).await?;
        }
    };
    tokio::select! {result=incoming=>result,result=outgoing=>result}
}

async fn cancelled(mut signal: watch::Receiver<bool>) {
    loop {
        if *signal.borrow_and_update() {
            return;
        }
        if signal.changed().await.is_err() {
            return;
        }
    }
}
async fn lifetime(expires_at: u64) {
    if expires_at == 253402300799 {
        std::future::pending::<()>().await;
        return;
    }
    let seconds = expires_at.saturating_sub(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|n| n.as_secs())
            .unwrap_or(u64::MAX),
    );
    tokio::time::sleep(Duration::from_secs(seconds.min(12 * 60 * 60))).await;
}
/// 构造可被前端安全解析的结构化 USB 错误字符串。
pub fn format_usb_error(notice: &UsbErrorNotice) -> String {
    match serde_json::to_string(notice) {
        Ok(json) => format!("{USB_ERROR_PREFIX}{json}"),
        Err(_) => notice.message.clone(),
    }
}

/// 从 Windows Kernel-PnP Event ID 225 XML 中提取阻塞进程 PID、进程 basename（隐藏完整路径）与设备实例 ID。
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn parse_event_225_xml(xml: &str) -> Option<(Option<u32>, Option<String>, Option<String>)> {
    let extract_data = |name: &str| -> Option<String> {
        let single = format!("<Data Name='{name}'>");
        let double = format!("<Data Name=\"{name}\">");
        let start = xml
            .find(&single)
            .map(|idx| idx + single.len())
            .or_else(|| xml.find(&double).map(|idx| idx + double.len()))?;
        let rest = &xml[start..];
        let end = rest.find("</Data>")?;
        let value = rest[..end]
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'");
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    };
    let pid = extract_data("ProcessId").and_then(|s| s.parse::<u32>().ok());
    let process_name = extract_data("ProcessName").and_then(|path| {
        let base = path.rsplit(['\\', '/']).next().unwrap_or(&path).trim();
        if base.is_empty() {
            None
        } else {
            Some(base.chars().take(120).collect::<String>())
        }
    });
    let device_instance = extract_data("DeviceInstance");
    if pid.is_none() && process_name.is_none() && device_instance.is_none() {
        None
    } else {
        Some((pid, process_name, device_instance))
    }
}

/// 安全白名单反向保护：绝不允许自动结束系统关键进程、桌面外壳或本应用/USB 服务自身。
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn is_safe_to_close_blocker(process_name: &str) -> bool {
    let lower = process_name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    !matches!(
        lower.as_str(),
        "system"
            | "registry"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "services.exe"
            | "lsass.exe"
            | "svchost.exe"
            | "winlogon.exe"
            | "dwm.exe"
            | "explorer.exe"
            | "taskmgr.exe"
            | "aixnn.exe"
            | "usbipd.exe"
    )
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn valid_device_instance_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 200
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'\\' | b'&' | b'_' | b'#' | b'{' | b'}' | b'-')
        })
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn normalize_drive_letter(value: &str) -> Option<char> {
    let trimmed = value.trim().trim_end_matches([':', '\\', '/']);
    let mut chars = trimmed.chars();
    let ch = chars.next()?;
    if chars.next().is_some() || !ch.is_ascii_alphabetic() {
        return None;
    }
    Some(ch.to_ascii_uppercase())
}

#[cfg(target_os = "windows")]
fn run_hidden_command(program: &str, args: &[&str], timeout: Duration) -> Option<(bool, String, String)> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(0x0800_0000)
        .spawn()
        .ok()?;
    if crate::child_process_guard::bind_child_to_app_lifecycle(&mut child).is_err() {
        return None;
    }
    let read_pipe = |pipe: Option<std::process::ChildStdout>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut reader) = pipe {
                let mut chunk = [0_u8; 1024];
                while buf.len() < 16 * 1024 {
                    match reader.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
            }
            String::from_utf8_lossy(&buf).to_string()
        })
    };
    let read_err = |pipe: Option<std::process::ChildStderr>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut reader) = pipe {
                let mut chunk = [0_u8; 1024];
                while buf.len() < 16 * 1024 {
                    match reader.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
            }
            String::from_utf8_lossy(&buf).to_string()
        })
    };
    let stdout_handle = read_pipe(child.stdout.take());
    let stderr_handle = read_err(child.stderr.take());
    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if started.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    Some((status.is_some_and(|st| st.success()), stdout, stderr))
}

#[cfg(target_os = "windows")]
fn query_windows_device_lock_state(device_instance_id: &str) -> (bool, Option<String>) {
    if !valid_device_instance_id(device_instance_id) {
        return (false, None);
    }
    let escaped = device_instance_id.replace('\'', "''");
    let script = format!(
        "$id='{escaped}'; \
         $rb=$false; \
         $p=Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_Device_IsRebootRequired' -ErrorAction SilentlyContinue; \
         if ($p -and $p.Data -eq $true) {{ $rb=$true }}; \
         $serial=$id.Split('\\')[-1]; \
         $drv=''; \
         if ($serial -and $serial.Length -ge 4) {{ \
           $wpd=Get-PnpDevice -Class WPD -Status OK -ErrorAction SilentlyContinue | Where-Object {{ $_.InstanceId -like \"*$serial*\" }} | Select-Object -First 1; \
           if ($wpd -and $wpd.FriendlyName -match '^([A-Z]:)') {{ $drv=$Matches[1] }} \
         }}; \
         Write-Output (\"RB=\" + $rb + \";DRV=\" + $drv)"
    );
    let Some((_, stdout, _)) = run_hidden_command(
        "powershell.exe",
        &["-NoProfile", "-Command", &script],
        Duration::from_millis(1800),
    ) else {
        return (false, None);
    };
    let mut reboot_required = false;
    let mut drive_letter = None;
    for part in stdout.trim().split(';') {
        if let Some(val) = part.strip_prefix("RB=") {
            reboot_required = val.eq_ignore_ascii_case("true");
        } else if let Some(val) = part.strip_prefix("DRV=") {
            if let Some(letter) = normalize_drive_letter(val) {
                drive_letter = Some(format!("{letter}:"));
            }
        }
    }
    (reboot_required, drive_letter)
}

#[cfg(target_os = "windows")]
fn diagnose_usb_lock(busid: &str) -> UsbLockDiagnostic {
    let mut diag = UsbLockDiagnostic {
        busid: busid.to_owned(),
        ..Default::default()
    };
    if let Some((true, xml, _)) = run_hidden_command(
        "wevtutil.exe",
        &[
            "qe",
            "System",
            "/q:*[System[(EventID=225)]]",
            "/c:5",
            "/rd:true",
            "/f:xml",
        ],
        Duration::from_millis(1500),
    ) {
        // wevtutil 输出可能拼接多条 <Event> 节点，取最新一条包含进程信息的记录。
        for segment in xml.split("</Event>") {
            if let Some((pid, proc_name, dev_inst)) = parse_event_225_xml(segment) {
                diag.blocker_pid = pid;
                diag.blocker_process = proc_name;
                diag.device_instance_id = dev_inst;
                break;
            }
        }
    }
    if let Some(ref dev_inst) = diag.device_instance_id {
        let (reboot_required, drive_letter) = query_windows_device_lock_state(dev_inst);
        diag.reboot_required = reboot_required;
        diag.drive_letter = drive_letter;
    }
    diag
}

#[cfg(not(target_os = "windows"))]
fn diagnose_usb_lock(busid: &str) -> UsbLockDiagnostic {
    UsbLockDiagnostic {
        busid: busid.to_owned(),
        ..Default::default()
    }
}

async fn diagnose_usb_lock_blocking(busid: String) -> UsbLockDiagnostic {
    tokio::task::spawn_blocking(move || diagnose_usb_lock(&busid))
        .await
        .unwrap_or_default()
}

/// 在被控端用户显式点击确认后尝试解除 USB 锁盘。
/// 严格遵循安全边界：不结束系统关键进程、不绕过安全软件自保护或 UAC；无法自动解除时返回明确原因。
pub fn resolve_usb_lock(
    busid: &str,
    device_instance_id: Option<&str>,
    drive_letter: Option<&str>,
    blocker_process: Option<&str>,
    blocker_pid: Option<u32>,
) -> UsbLockResolution {
    if !valid_busid(busid) {
        return UsbLockResolution {
            resolved: false,
            detail_code: "still_locked".into(),
            blocker_process: blocker_process.map(str::to_owned),
            needs_replug: false,
            message: "Invalid USB bus ID".into(),
        };
    }
    #[cfg(target_os = "windows")]
    {
        let mut protected_blocker = false;
        // 1) 若识别到本地盘符，尝试关闭占用该盘符的资源管理器窗口并安全卸载卷。
        if let Some(letter) = drive_letter.and_then(normalize_drive_letter) {
            let script = format!(
                "$drv='{letter}:'; \
                 try {{ \
                   $shell=New-Object -ComObject Shell.Application; \
                   foreach ($w in @($shell.Windows())) {{ \
                     if ($w.LocationURL -and $w.LocationURL.ToUpper().Contains(\"FILE:///$drv\")) {{ $w.Quit() }} \
                   }} \
                 }} catch {{}}; \
                 $vol=Get-Volume -DriveLetter '{letter}' -ErrorAction SilentlyContinue; \
                 if ($vol) {{ \
                   try {{ \
                     $disk=Get-Partition -DriveLetter '{letter}' -ErrorAction SilentlyContinue | Get-Disk -ErrorAction SilentlyContinue; \
                     if ($disk -and $disk.BusType -eq 'USB') {{ Set-Disk -Number $disk.Number -IsOffline $true -ErrorAction SilentlyContinue | Out-Null }} \
                   }} catch {{}} \
                 }}"
            );
            let _ = run_hidden_command(
                "powershell.exe",
                &["-NoProfile", "-Command", &script],
                Duration::from_secs(4),
            );
        }

        // 2) 若存在明确的非系统阻塞进程，先优雅关闭主窗口再尝试结束；如被自保护/权限拒绝则如实记录。
        if let (Some(proc_name), Some(pid)) = (blocker_process, blocker_pid) {
            if pid > 4 && is_safe_to_close_blocker(proc_name) {
                // 使用 SilentlyContinue 查询目标 PID：若用户在确认前阻塞进程已自行退出，
                // 返回 ALREADY_EXITED，避免抛出异常被误判为受保护进程（protected_blocker）。
                let script = format!(
                    "try {{ \
                       $p=Get-Process -Id {pid} -ErrorAction SilentlyContinue; \
                       if (-not $p) {{ Write-Output 'ALREADY_EXITED' }} else {{ \
                         if ($p.MainWindowHandle -ne 0) {{ $null=$p.CloseMainWindow(); Start-Sleep -Milliseconds 500 }}; \
                         if (-not $p.HasExited) {{ Stop-Process -Id {pid} -Force -ErrorAction Stop }}; \
                         Write-Output 'CLOSED_OK' \
                       }} \
                     }} catch {{ \
                       Write-Output ('CLOSE_ERR:' + $_.Exception.Message) \
                     }}"
                );
                if let Some((_, stdout, _)) = run_hidden_command(
                    "powershell.exe",
                    &["-NoProfile", "-Command", &script],
                    Duration::from_secs(4),
                ) {
                    if stdout.contains("CLOSE_ERR:") {
                        protected_blocker = true;
                    }
                }
            }
        }

        // 3) 尝试重新执行 usbipd bind --force --busid <busid>。
        let bind_out = run_hidden_command(
            r"C:\Program Files\usbipd-win\usbipd.exe",
            &["bind", "--force", "--busid", busid],
            Duration::from_secs(6),
        );
        let mut needs_admin = false;
        if let Some((ok, stdout, stderr)) = bind_out {
            let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
            if !ok
                && (combined.contains("access is denied")
                    || combined.contains("administrator")
                    || combined.contains("elevat")
                    || combined.contains("permission"))
            {
                needs_admin = true;
            }
        }

        // 4) 复检设备重启标记与本地卷挂载状态，准确给出结论而非误报成功。
        let (reboot_required, remaining_drive) = device_instance_id
            .map(query_windows_device_lock_state)
            .unwrap_or((false, None));
        let shared = run_hidden_command(
            r"C:\Program Files\usbipd-win\usbipd.exe",
            &["list"],
            Duration::from_secs(4),
        )
        .is_some_and(|(ok, stdout, _)| {
            ok && stdout.lines().any(|line| {
                let mut parts = line.split_whitespace();
                parts.next() == Some(busid) && line.contains("Shared")
            })
        });

        let blocker_owned = blocker_process.map(str::to_owned);
        if shared && !reboot_required && remaining_drive.is_none() && !protected_blocker {
            return UsbLockResolution {
                resolved: true,
                detail_code: "unlocked".into(),
                blocker_process: blocker_owned,
                needs_replug: false,
                message: "USB device lock cleared and ready for mapping".into(),
            };
        }
        if protected_blocker {
            return UsbLockResolution {
                resolved: false,
                detail_code: "protected_blocker".into(),
                blocker_process: blocker_owned,
                needs_replug: reboot_required,
                message: "Blocker process is protected; close it manually on this device".into(),
            };
        }
        if reboot_required {
            return UsbLockResolution {
                resolved: false,
                detail_code: "needs_replug".into(),
                blocker_process: blocker_owned,
                needs_replug: true,
                message: "Replug the USB device or restart this computer to finish releasing it"
                    .into(),
            };
        }
        if needs_admin {
            return UsbLockResolution {
                resolved: false,
                detail_code: "needs_admin".into(),
                blocker_process: blocker_owned,
                needs_replug: false,
                message: "Administrator permission is required to run usbipd bind --force".into(),
            };
        }
        UsbLockResolution {
            resolved: false,
            detail_code: "still_locked".into(),
            blocker_process: blocker_owned,
            needs_replug: false,
            message: "USB device is still held by local software".into(),
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (device_instance_id, drive_letter, blocker_pid);
        UsbLockResolution {
            resolved: false,
            detail_code: "still_locked".into(),
            blocker_process: blocker_process.map(str::to_owned),
            needs_replug: false,
            message: "Automatic USB unlock is only supported on Windows".into(),
        }
    }
}

/// The caller checks exact usb.control scope, native confirmation and expiry before routing.
pub async fn serve(
    connection: CtunConnection,
    binding: GrantBinding,
    first: CtunFrame,
    policy: UsbPolicy,
    expires_at: u64,
    signal: watch::Receiver<bool>,
) -> Result<(), String> {
    serve_with_host_context(connection, binding, first, policy, expires_at, signal, None).await
}

/// 与 `serve` 相同，但允许传入被控端会话身份，以便在发生锁盘时弹窗提醒被控用户。
pub async fn serve_with_host_context(
    connection: CtunConnection,
    binding: GrantBinding,
    first: CtunFrame,
    policy: UsbPolicy,
    expires_at: u64,
    signal: watch::Receiver<bool>,
    host: Option<UsbHostContext>,
) -> Result<(), String> {
    serve_with_backend_opts(
        connection,
        binding,
        first,
        policy,
        expires_at,
        signal,
        local_exporter()?,
        None,
        None,
        host,
    )
    .await
}
async fn serve_with_exporter(
    connection: CtunConnection,
    binding: GrantBinding,
    first: CtunFrame,
    policy: UsbPolicy,
    expires_at: u64,
    signal: watch::Receiver<bool>,
    exporter: std::net::SocketAddr,
) -> Result<(), String> {
    serve_with_exporter_opts(
        connection, binding, first, policy, expires_at, signal, exporter, None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_with_exporter_opts(
    connection: CtunConnection,
    binding: GrantBinding,
    first: CtunFrame,
    policy: UsbPolicy,
    expires_at: u64,
    signal: watch::Receiver<bool>,
    exporter: std::net::SocketAddr,
    force_block_ms_os_0xee: Option<bool>,
) -> Result<(), String> {
    serve_with_exporter_guards(
        connection,
        binding,
        first,
        policy,
        expires_at,
        signal,
        exporter,
        force_block_ms_os_0xee,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_with_exporter_guards(
    connection: CtunConnection,
    binding: GrantBinding,
    first: CtunFrame,
    policy: UsbPolicy,
    expires_at: u64,
    signal: watch::Receiver<bool>,
    exporter: std::net::SocketAddr,
    force_block_ms_os_0xee: Option<bool>,
    force_bot_guard: Option<bool>,
) -> Result<(), String> {
    if !exporter.ip().is_loopback() {
        return Err("USB exporter must be loopback".into());
    }
    serve_with_backend_opts(
        connection,
        binding,
        first,
        policy,
        expires_at,
        signal,
        Exporter::Loopback(exporter),
        force_block_ms_os_0xee,
        force_bot_guard,
        None,
    )
    .await
}
/// Sends `Wire::Denied` and briefly waits for peer close or a short drain window
/// so an immediate `connection.close()` does not drop the denial stream frame in QUIC.
pub async fn send_denied(connection: &CtunConnection, binding: &GrantBinding) {
    if send(connection, binding, Wire::Denied).await.is_ok() {
        tokio::select! {
            _ = connection.closed() => {}
            _ = tokio::time::sleep(Duration::from_millis(150)) => {}
        }
    }
}

/// Sends `Wire::Error` with a short QUIC drain window so structured lock reasons
/// reach the remote controller before `connection.close()` tears down the stream.
async fn send_error(connection: &CtunConnection, binding: &GrantBinding, notice: UsbErrorNotice) {
    if send(connection, binding, Wire::Error(notice)).await.is_ok() {
        tokio::select! {
            _ = connection.closed() => {}
            _ = tokio::time::sleep(Duration::from_millis(150)) => {}
        }
    }
}

#[cfg(test)]
async fn serve_with_backend(
    connection: CtunConnection,
    binding: GrantBinding,
    first: CtunFrame,
    policy: UsbPolicy,
    expires_at: u64,
    signal: watch::Receiver<bool>,
    exporter: Exporter,
) -> Result<(), String> {
    serve_with_backend_opts(
        connection, binding, first, policy, expires_at, signal, exporter, None, None, None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_with_backend_opts(
    connection: CtunConnection,
    binding: GrantBinding,
    first: CtunFrame,
    policy: UsbPolicy,
    expires_at: u64,
    signal: watch::Receiver<bool>,
    exporter: Exporter,
    force_block_ms_os_0xee: Option<bool>,
    force_bot_guard: Option<bool>,
    host: Option<UsbHostContext>,
) -> Result<(), String> {
    if let Err(err) = policy.validate() {
        if first.binding == binding {
            send_denied(&connection, &binding).await;
        }
        connection.close();
        return Err(err);
    }
    if !policy.enabled || first.binding != binding {
        if first.binding == binding {
            // Notify the remote requester explicitly instead of closing silently (D-50F7CB4D).
            send_denied(&connection, &binding).await;
        }
        connection.close();
        return Err("USB access was not locally approved".into());
    }
    let mut notify_denied = false;
    let mut notify_error: Option<UsbErrorNotice> = None;
    let work = async {
        let mut message = decode(first)?;
        loop {
            match message {
                Wire::List => {
                    let devices = match tokio::time::timeout(
                        Duration::from_secs(5),
                        exporter.list(&policy),
                    )
                    .await
                    {
                        Ok(Ok(devices)) => devices,
                        Ok(Err(err)) => {
                            // 先退出 select! 再发送 Wire::Denied 并等待 150ms 冲刷，避免对端先关连接把真实错误覆盖成 "USB connection closed"。
                            notify_denied = true;
                            return Err(err);
                        }
                        Err(_) => {
                            notify_denied = true;
                            return Err("USB/IP list timed out".into());
                        }
                    };
                    send(&connection, &binding, Wire::Devices(devices)).await?;
                    message = recv(&connection, &binding).await?;
                }
                Wire::Import(busid) if policy.permits(&busid) => {
                    let (socket, reply) = match tokio::time::timeout(
                        Duration::from_secs(10),
                        exporter.import(&policy, &busid),
                    )
                    .await
                    {
                        Ok(Ok(imported)) => imported,
                        Ok(Err(ImportFailure::DeviceLocked(diag))) => {
                            let host_notified = if let Some(ref ctx) = host {
                                crate::connection_activity::record_usb_lock_alert(
                                    &ctx.session_id,
                                    ctx.requester.as_deref(),
                                    &busid,
                                    diag.device_instance_id.as_deref(),
                                    diag.drive_letter.as_deref(),
                                    diag.blocker_process.as_deref(),
                                    diag.blocker_pid,
                                    diag.reboot_required,
                                );
                                true
                            } else {
                                false
                            };
                            notify_error = Some(UsbErrorNotice {
                                code: "device_locked".into(),
                                message:
                                    "USB/IP exporter reported device busy or locked by local software"
                                        .into(),
                                busid: Some(busid.clone()),
                                blocker_process: diag.blocker_process,
                                drive_letter: diag.drive_letter,
                                host_notified,
                                reboot_required: diag.reboot_required,
                            });
                            return Err(
                                "USB/IP exporter reported device busy or locked by local software"
                                    .into(),
                            );
                        }
                        Ok(Err(ImportFailure::Unavailable(err))) => {
                            notify_error = Some(UsbErrorNotice {
                                code: "exporter_unavailable".into(),
                                message: err.clone(),
                                busid: Some(busid.clone()),
                                blocker_process: None,
                                drive_letter: None,
                                host_notified: false,
                                reboot_required: false,
                            });
                            return Err(err);
                        }
                        Ok(Err(ImportFailure::Other(err))) => {
                            notify_error = Some(UsbErrorNotice {
                                code: "import_failed".into(),
                                message: err.clone(),
                                busid: Some(busid.clone()),
                                blocker_process: None,
                                drive_letter: None,
                                host_notified: false,
                                reboot_required: false,
                            });
                            return Err(err);
                        }
                        Err(_) => {
                            notify_error = Some(UsbErrorNotice {
                                code: "import_timeout".into(),
                                message: "USB/IP import timed out".into(),
                                busid: Some(busid.clone()),
                                blocker_process: None,
                                drive_letter: None,
                                host_notified: false,
                                reboot_required: false,
                            });
                            return Err("USB/IP import timed out".into());
                        }
                    };
                    let block_ms_os_0xee = force_block_ms_os_0xee.unwrap_or_else(|| {
                        matches!(exporter, Exporter::Loopback(_))
                            && parse_import_device_ids(&reply)
                                .is_some_and(|(v, p, b)| host_ms_os_descriptor_disabled(v, p, b))
                    });
                    let enable_bot_guard =
                        force_bot_guard.unwrap_or_else(|| is_bot_guard_candidate(&reply));
                    send(&connection, &binding, Wire::Imported(reply)).await?;
                    return transfer_with_usbip_guard(
                        &connection,
                        &binding,
                        socket,
                        block_ms_os_0xee,
                        enable_bot_guard,
                    )
                    .await;
                }
                _ => {
                    notify_denied = true;
                    return Err("USB request denied by the locally approved bus ID policy".into());
                }
            }
        }
    };
    let result = tokio::select! {biased;_=cancelled(signal)=>Err("USB authorization ended".into()),_=connection.closed()=>Err("USB connection closed".into()),_=lifetime(expires_at)=>Err("USB authorization expired".into()),result=work=>result};
    if result.is_err() {
        if let Some(notice) = notify_error {
            send_error(&connection, &binding, notice).await;
        } else if notify_denied {
            send_denied(&connection, &binding).await;
        }
    }
    connection.close();
    result
}
pub async fn list(
    connection: &CtunConnection,
    binding: &GrantBinding,
) -> Result<Vec<UsbDevice>, String> {
    tokio::time::timeout(Duration::from_secs(8), async {
        send(connection, binding, Wire::List).await?;
        match recv(connection, binding).await {
            Ok(Wire::Devices(devices)) => Ok(devices),
            Ok(_) => Err("Remote USB inventory unavailable or not locally approved".into()),
            Err(error)
                if error.contains("closed by peer")
                    || error.contains("connection lost")
                    || error.contains("application closed") =>
            {
                // Older peers close the CTUN connection directly without Wire::Denied when
                // local USB sharing is off or no exporter is available.
                Err("Remote USB inventory unavailable or not locally approved".into())
            }
            Err(error) => Err(error),
        }
    })
    .await
    .map_err(|_| "Remote USB inventory timed out")?
}
/// The native helper authenticates with a fresh secret before emitting its import preface.
/// There is one device per CTUN session; separate grants cannot share raw USB traffic.
pub async fn bridge(
    connection: CtunConnection,
    binding: GrantBinding,
    listener: TcpListener,
    busid: String,
    token: [u8; 32],
    expires_at: u64,
    signal: watch::Receiver<bool>,
) -> Result<(), String> {
    bridge_with_auth(
        connection,
        binding,
        listener,
        busid,
        LocalImporter::Token(token),
        expires_at,
        signal,
    )
    .await
}
// Windows USB/IP connects from the kernel, without Aixnn's private nonce
// preface. Its authorization is deliberately host-wide. The per-import alias
// is a generation identifier (not a secret); it prevents orphaned driver retry
// contexts from accidentally joining a future import that reuses a TCP port.
enum LocalImporter {
    Token([u8; 32]),
    Kernel {
        alias: String,
        authorize: fn(std::net::SocketAddr, std::net::SocketAddr) -> Result<bool, String>,
    },
}
#[cfg(target_os = "windows")]
pub async fn bridge_windows(
    connection: CtunConnection,
    binding: GrantBinding,
    listener: TcpListener,
    busid: String,
    alias: String,
    expires_at: u64,
    signal: watch::Receiver<bool>,
) -> Result<(), String> {
    bridge_with_auth(
        connection,
        binding,
        listener,
        busid,
        LocalImporter::Kernel {
            alias,
            authorize: crate::remote_usb_windows::kernel_peer_is_system,
        },
        expires_at,
        signal,
    )
    .await
}
async fn bridge_with_auth(
    connection: CtunConnection,
    binding: GrantBinding,
    listener: TcpListener,
    busid: String,
    importer: LocalImporter,
    expires_at: u64,
    signal: watch::Receiver<bool>,
) -> Result<(), String> {
    if !valid_busid(&busid) {
        return Err("Invalid USB bus ID".into());
    }
    let local_busid = match &importer {
        LocalImporter::Token(_) => busid.as_str(),
        LocalImporter::Kernel { alias, .. } => {
            if alias.len() != 30
                || !alias.starts_with("aixnn-")
                || !alias[6..].bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err("Invalid Windows USB session identity".into());
            }
            alias.as_str()
        }
    };
    let work = async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let mut socket = loop {
            let (mut socket, peer) = tokio::time::timeout_at(deadline, listener.accept())
                .await
                .map_err(|_| "USB helper did not connect")?
                .map_err(|e| e.to_string())?;
            if !peer.ip().is_loopback() {
                continue;
            }
            match &importer {
                LocalImporter::Token(token) => {
                    let mut auth = [0u8; 32];
                    if !tokio::time::timeout(Duration::from_secs(1), socket.read_exact(&mut auth))
                        .await
                        .is_ok_and(|r| r.is_ok())
                        || &auth != token
                    {
                        continue;
                    }
                }
                LocalImporter::Kernel { authorize, .. } => {
                    if !authorize(socket.local_addr().map_err(|e| e.to_string())?, peer)? {
                        continue;
                    }
                }
            }
            let mut preface = [0u8; IMPORT_REQUEST_BYTES];
            if !tokio::time::timeout_at(
                deadline.min(tokio::time::Instant::now() + Duration::from_secs(5)),
                socket.read_exact(&mut preface),
            )
            .await
            .is_ok_and(|r| r.is_ok())
            {
                continue;
            }
            if let Err(error) = parse_import_preface(&preface, local_busid) {
                if matches!(importer, LocalImporter::Token(_)) {
                    return Err(error);
                }
                // A stale Windows retry must not consume or close a new remote
                // grant. No exporter I/O occurs until its alias matches.
                continue;
            }
            break socket;
        };
        // 避免客户端 48 字节小包 URB 请求受 Nagle 算法延迟影响枚举握手。
        let _ = socket.set_nodelay(true);
        drop(listener);
        send(&connection, &binding, Wire::Import(busid.clone())).await?;
        let mut reply =
            match tokio::time::timeout(Duration::from_secs(8), recv(&connection, &binding))
                .await
                .map_err(|_| "USB target import timed out")??
            {
                Wire::Imported(reply) => reply,
                Wire::Error(notice) => return Err(format_usb_error(&notice)),
                _ => return Err("USB target denied import".into()),
            };
        validate_import_reply(&reply, &busid)?;
        if local_busid != busid {
            reply[8 + 256..8 + 288].fill(0);
            reply[8 + 256..8 + 256 + local_busid.len()].copy_from_slice(local_busid.as_bytes());
        }
        socket.write_all(&reply).await.map_err(|e| e.to_string())?;
        transfer(&connection, &binding, socket).await
    };
    let result = tokio::select! {biased;_=cancelled(signal)=>Err("USB import stopped".into()),_=connection.closed()=>Err("USB connection closed".into()),_=lifetime(expires_at)=>Err("USB authorization expired".into()),result=work=>result};
    connection.close();
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    fn device(busid: &str) -> Vec<u8> {
        let mut bytes = vec![0u8; DEVICE_BYTES];
        bytes[256..256 + busid.len()].copy_from_slice(busid.as_bytes());
        bytes[288..292].copy_from_slice(&1u32.to_be_bytes());
        bytes[292..296].copy_from_slice(&2u32.to_be_bytes());
        bytes[296..300].copy_from_slice(&3u32.to_be_bytes());
        bytes
    }
    #[test]
    fn physical_bus_ids_and_local_allowlist_are_strict() {
        for invalid in ["", "usb1", "../1-1", "1-0", "1-1;id", "1-1/../../", "1-1\n"] {
            assert!(!valid_busid(invalid));
        }
        assert!(valid_busid("1-2.3"));
        assert!(UsbPolicy {
            enabled: true,
            allowed_busids: vec![]
        }
        .validate()
        .is_err());
    }
    #[test]
    fn import_only_selected_busid_is_accepted() {
        let preface = import_preface("1-2").unwrap();
        assert!(parse_import_preface(&preface, "1-2").is_ok());
        assert!(parse_import_preface(&preface, "1-3").is_err());
        let mut invalid = preface;
        invalid[4] = 1;
        assert!(parse_import_preface(&invalid, "1-2").is_err());
    }
    #[test]
    fn import_reply_cannot_switch_devices() {
        let mut reply = common(3).to_vec();
        reply.extend(device("1-2"));
        assert_eq!(
            validate_import_reply(&reply, "1-2").unwrap(),
            ((1 << 16) | 2, 3)
        );
        assert!(validate_import_reply(&reply, "1-3").is_err());
    }
    #[test]
    fn ms_os_descriptor_helpers_parse_ids_and_build_epipe_stall() {
        let mut reply = common(3).to_vec();
        reply.extend(device("3-8"));
        reply[308..314].copy_from_slice(&[0x14, 0xCD, 0x12, 0x12, 0x01, 0x00]);
        assert_eq!(parse_import_device_ids(&reply), Some((0x14CD, 0x1212, 0x0100)));
        assert_eq!(parse_import_device_ids(&reply[..319]), None);

        let mut hdr = [0_u8; 48];
        hdr[0..4].copy_from_slice(&1_u32.to_be_bytes());
        hdr[4..8].copy_from_slice(&9_u32.to_be_bytes());
        hdr[12..16].copy_from_slice(&1_u32.to_be_bytes());
        hdr[40..48].copy_from_slice(&[0x80, 0x06, 0xEE, 0x03, 0x00, 0x00, 0x12, 0x00]);
        assert!(is_ep0_ms_os_string_request(&hdr));

        // 常规字符串描述符请求（非 0xEE）不得命中过滤规则。
        hdr[42] = 0x02;
        assert!(!is_ep0_ms_os_string_request(&hdr));

        let stall = stall_ret_submit(9);
        assert_eq!(u32::from_be_bytes(stall[0..4].try_into().unwrap()), 3);
        assert_eq!(u32::from_be_bytes(stall[4..8].try_into().unwrap()), 9);
        assert_eq!(i32::from_be_bytes(stall[20..24].try_into().unwrap()), -32);
        assert_eq!(u32::from_be_bytes(stall[24..28].try_into().unwrap()), 0);
        assert_eq!(i32::from_be_bytes(stall[32..36].try_into().unwrap()), -1);
    }
    #[test]
    fn mass_storage_bot_descriptor_detection_and_cache_rules() {
        // Sample 32-byte configuration descriptor for 14cd:1212 (class 08, subclass 06, proto 50).
        let bot_cfg: [u8; 32] = [
            0x09, 0x02, 0x20, 0x00, 0x01, 0x01, 0x00, 0x80, 0x32, 0x09, 0x04, 0x00, 0x00, 0x02,
            0x08, 0x06, 0x50, 0x00, 0x07, 0x05, 0x81, 0x02, 0x00, 0x02, 0x00, 0x07, 0x05, 0x02,
            0x02, 0x00, 0x02, 0x00,
        ];
        assert!(config_has_mass_storage_bot(&bot_cfg));
        assert!(is_full_usb_descriptor(0x02, &bot_cfg, 0x00FF));
        assert!(is_full_usb_descriptor(0x02, &bot_cfg, 0x0020));
        // Truncated 9-byte config header probe must not be cached as a full descriptor.
        assert!(!is_full_usb_descriptor(0x02, &bot_cfg[..9], 0x0009));

        // HID keyboard interface (03:01:01) must not activate BOT mode.
        let mut hid_cfg = bot_cfg;
        hid_cfg[14..17].copy_from_slice(&[0x03, 0x01, 0x01]);
        assert!(!config_has_mass_storage_bot(&hid_cfg));

        // String descriptor completeness check: full 4-byte LANGID vs truncated 2-byte header probe.
        assert!(is_full_usb_descriptor(0x03, &[0x04, 0x03, 0x09, 0x04], 0x00FF));
        assert!(!is_full_usb_descriptor(0x03, &[0x04, 0x03], 0x0002));

        // Control recovery classification: Mass Storage Reset, SET_CONFIGURATION, SET_INTERFACE only.
        assert!(is_bot_control_recovery(&[0x21, 0xFF, 0, 0, 0, 0, 0, 0]));
        assert!(is_bot_control_recovery(&[0x00, 0x09, 1, 0, 0, 0, 0, 0]));
        assert!(is_bot_control_recovery(&[0x01, 0x0B, 0, 0, 0, 0, 0, 0]));
        assert!(!is_bot_control_recovery(&[0x02, 0x01, 0, 0, 0x81, 0, 0, 0]));
        assert!(!is_bot_control_recovery(&[0x80, 0x06, 0x00, 0x03, 0, 0, 0xFF, 0]));
    }
    #[test]
    fn event_225_parser_blocker_safety_and_wire_error_roundtrip() {
        // Sample Windows System Event ID 225 with synthetic identifiers.
        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData><Data Name='ProcessId'>12345</Data><Data Name='ProcessNameLength'>61</Data><Data Name='ProcessName'>\Device\HarddiskVolume1\Program Files\Example\ExampleTool.exe</Data><Data Name='DeviceInstanceLength'>34</Data><Data Name='DeviceInstance'>USB\VID_14CD&amp;PID_1212\TEST00000001</Data></EventData></Event>"#;
        let parsed = parse_event_225_xml(xml).unwrap();
        assert_eq!(parsed.0, Some(12345));
        assert_eq!(parsed.1.as_deref(), Some("ExampleTool.exe"));
        assert_eq!(
            parsed.2.as_deref(),
            Some("USB\\VID_14CD&PID_1212\\TEST00000001")
        );

        assert!(is_safe_to_close_blocker("ExampleTool.exe"));
        assert!(!is_safe_to_close_blocker("explorer.exe"));
        assert!(!is_safe_to_close_blocker("svchost.exe"));
        assert!(!is_safe_to_close_blocker("System"));
        assert!(!is_safe_to_close_blocker("usbipd.exe"));
        assert!(!is_safe_to_close_blocker("aixnn.exe"));

        let notice = UsbErrorNotice {
            code: "device_locked".into(),
            message: "USB/IP exporter reported device busy or locked by local software".into(),
            busid: Some("3-8".into()),
            blocker_process: Some("ExampleTool.exe".into()),
            drive_letter: Some("F:".into()),
            host_notified: true,
            reboot_required: true,
        };
        let encoded = encode(Wire::Error(notice.clone())).unwrap();
        let binding = GrantBinding {
            session_grant_id: "s".into(),
            access_grant_id: "a".into(),
            nonce: "0123456789abcdef".into(),
        };
        let decoded = decode(CtunFrame {
            kind: CtunStreamKind::Usb,
            binding,
            payload: encoded,
        })
        .unwrap();
        match decoded {
            Wire::Error(out) => assert_eq!(out, notice),
            other => panic!("expected Wire::Error, got {other:?}"),
        }
    }
    #[test]
    fn windows_usbipd_state_parser_and_merge_include_unbound_hid_devices() {
        assert_eq!(
            parse_vid_pid_from_instance_id(r"USB\VID_14CD&PID_1212\TEST00000001"),
            (0x14CD, 0x1212)
        );
        assert_eq!(
            parse_vid_pid_from_instance_id(r"usb\vid_0000&pid_3825\5&abcdef01&0&3"),
            (0x0000, 0x3825)
        );
        assert_eq!(parse_vid_pid_from_instance_id("NO_IDS_HERE"), (0, 0));

        // Sample usbipd state plus a disconnected persisted entry (BusId: null).
        let state_json = r#"{
          "Devices": [
            {
              "BusId": "3-3",
              "ClientIPAddress": null,
              "Description": "USB Input Device",
              "InstanceId": "USB\\VID_0000&PID_3825\\5&ABCDEF01&0&3",
              "IsForced": false,
              "PersistedGuid": null,
              "StubInstanceId": null
            },
            {
              "BusId": "3-10",
              "ClientIPAddress": null,
              "Description": "Realtek 8811CU Wireless LAN 802.11ac USB NIC",
              "InstanceId": "USB\\VID_0BDA&PID_C811\\123456",
              "IsForced": false,
              "PersistedGuid": null,
              "StubInstanceId": null
            },
            {
              "BusId": "3-8",
              "ClientIPAddress": "127.0.0.1",
              "Description": "USB Mass Storage Device",
              "InstanceId": "USB\\VID_14CD&PID_1212\\TEST00000001",
              "IsForced": true,
              "PersistedGuid": "11111111-1111-4111-8111-111111111111",
              "StubInstanceId": "USB\\VID_14CD&PID_1212\\TEST00000001"
            },
            {
              "BusId": null,
              "ClientIPAddress": null,
              "Description": "Offline Persisted Device",
              "InstanceId": "USB\\VID_1234&PID_5678\\OFFLINE",
              "IsForced": false,
              "PersistedGuid": "22222222-2222-4222-8222-222222222222",
              "StubInstanceId": null
            }
          ]
        }"#;
        let state_devices = parse_usbipd_state_json(state_json).unwrap();
        assert_eq!(state_devices.len(), 3, "BusId: null entries must be skipped");
        assert!(!state_devices[0].exporter_bound);
        assert_eq!(state_devices[0].description.as_deref(), Some("USB Input Device"));
        assert_eq!(state_devices[0].device.product_id, 0x3825);
        assert!(state_devices[2].exporter_bound);
        assert!(state_devices[2].exporter_attached);

        let exported = vec![
            UsbDevice {
                busid: "3-8".into(),
                vendor_id: 0x14CD,
                product_id: 0x1212,
                speed: 3,
                device_class: 0,
                interfaces: 1,
            },
            UsbDevice {
                busid: "4-1".into(),
                vendor_id: 0x046D,
                product_id: 0xC077,
                speed: 2,
                device_class: 0,
                interfaces: 1,
            },
        ];
        let merged = merge_windows_local_devices(state_devices, exported);
        assert_eq!(merged.len(), 4);
        // Bound devices come first, ordered naturally by busid.
        assert_eq!(merged[0].device.busid, "3-8");
        assert_eq!(merged[0].device.speed, 3);
        assert_eq!(merged[0].description.as_deref(), Some("USB Mass Storage Device"));
        assert_eq!(merged[1].device.busid, "4-1");
        assert!(merged[1].exporter_bound);
        // Unbound devices follow in natural order (3-3 before 3-10).
        assert_eq!(merged[2].device.busid, "3-3");
        assert!(!merged[2].exporter_bound);
        assert_eq!(merged[3].device.busid, "3-10");
        assert!(!merged[3].exporter_bound);
    }
}

#[cfg(test)]
#[path = "remote_usb/tests.rs"]
mod integration_tests;
