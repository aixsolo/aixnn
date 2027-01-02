//! 被控端无线投屏会话管理与 CTUN 控制/帧回传路由。
//!
//! 取代旧的「控制端推送本地桌面」模式：当控制端请求 `mirror`（无线投屏）并获被控端授权后，
//! 被控端启动 `WirelessCastHost`（局域网 mDNS / HTTP+WS / AirPlay / Android 无线调试发现），
//! 将移动设备投影画面同步显示在被控端（`IncomingMirror`）及控制端（`MirrorResponse.frame`）。

use crate::ctun::{CtunConnection, CtunFrame, CtunStreamKind, GrantBinding};
use crate::wireless_cast::{
    CastDiscoveredDevice, CastEngineStatus, CastFrame, CastSnapshot, WirelessCastHost,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const PREFIX: &[u8] = b"AIXMIR1\n";
const MAX_REQUEST_BYTES: usize = 4096;
// 放宽单响应上限至 512 KiB，确保 256 KiB 最大静态照片 Base64 + 完整设备列表 JSON 不会被误判超限。
const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const TOMBSTONE_LIMIT: usize = 2048;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MirrorRequest {
    pub request_id: String,
    #[serde(flatten)]
    pub operation: MirrorOperation,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum MirrorOperation {
    Start {
        mirror_id: String,
        #[serde(default)]
        receiver_name: Option<String>,
    },
    Poll {
        mirror_id: String,
        #[serde(default)]
        last_sequence: u64,
    },
    SelectDevice {
        mirror_id: String,
        device_id: String,
    },
    DisconnectSender {
        mirror_id: String,
    },
    Stop {
        mirror_id: String,
    },
}

impl MirrorOperation {
    pub fn mirror_id(&self) -> &str {
        match self {
            Self::Start { mirror_id, .. }
            | Self::Poll { mirror_id, .. }
            | Self::SelectDevice { mirror_id, .. }
            | Self::DisconnectSender { mirror_id }
            | Self::Stop { mirror_id } => mirror_id,
        }
    }
}

impl MirrorRequest {
    pub fn validate(&self) -> Result<(), String> {
        let identity = |s: &str| {
            !s.is_empty()
                && s.len() <= 96
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        };
        if !identity(&self.request_id) || !identity(self.operation.mirror_id()) {
            return Err("Invalid wireless cast identity".into());
        }
        match &self.operation {
            MirrorOperation::Start { receiver_name, .. } => {
                if let Some(name) = receiver_name {
                    if name.len() > 64 || name.chars().any(char::is_control) {
                        return Err("Invalid receiver name".into());
                    }
                }
            }
            MirrorOperation::SelectDevice { device_id, .. } => {
                if device_id.is_empty()
                    || device_id.len() > 96
                    || device_id.chars().any(char::is_control)
                {
                    return Err("Invalid mobile device identifier".into());
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MirrorState {
    Running,
    Stopped,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MirrorResponse {
    pub request_id: String,
    pub mirror_id: String,
    pub state: MirrorState,
    #[serde(default)]
    pub receiver_name: String,
    #[serde(default)]
    pub pin: String,
    #[serde(default)]
    pub lan_urls: Vec<String>,
    #[serde(default)]
    pub engines: Option<CastEngineStatus>,
    #[serde(default)]
    pub discovered_devices: Vec<CastDiscoveredDevice>,
    /// 被控端当前活跃投影帧序号；0 表示无活跃投影端，控制端据此清除旧画面。
    #[serde(default)]
    pub latest_sequence: u64,
    #[serde(default)]
    pub frame: Option<CastFrame>,
    /// 当 DLNA 推送了视频流但被控端未安装外部 FFmpeg 时，透传待提示的片名给控制端，避免控制端一直无声等待。
    #[serde(default)]
    pub dlna_missing_ffmpeg: Option<String>,
    pub message: Option<String>,
}

/// 被控端本地 UI 轮询展示的无线投屏状态与实时投影画面。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IncomingMirror {
    pub mirror_id: String,
    pub receiver_name: String,
    pub pin: String,
    pub lan_urls: Vec<String>,
    pub engines: CastEngineStatus,
    pub discovered_devices: Vec<CastDiscoveredDevice>,
    pub frame: Option<CastFrame>,
    /// 当 DLNA 推送了视频流但宿主机未安装外部 FFmpeg 时，通知被控端 UI 弹出下载安装引导。
    #[serde(default)]
    pub dlna_missing_ffmpeg: Option<String>,
}

struct Presentation {
    binding: GrantBinding,
    id: String,
    expires: Instant,
    last_poll: Instant,
    host: WirelessCastHost,
    authorization: Arc<AtomicBool>,
}

#[derive(Default)]
struct Registry {
    active: Option<Presentation>,
    stopped: HashMap<(GrantBinding, String), Instant>,
    revoked: HashMap<GrantBinding, Instant>,
    reject_until: Option<Instant>,
}

impl Registry {
    fn tombstone(&mut self, binding: GrantBinding, id: String) {
        let expiry = Instant::now() + Duration::from_secs(3600);
        if self.stopped.len() >= TOMBSTONE_LIMIT {
            self.reject_until = Some(expiry);
        } else {
            self.stopped.insert((binding, id), expiry);
        }
    }

    fn stop_active(&mut self) {
        if let Some(active) = self.active.take() {
            self.tombstone(active.binding, active.id);
        }
    }

    fn prune(&mut self) {
        let now = Instant::now();
        self.stopped.retain(|_, v| *v > now);
        self.revoked.retain(|_, v| *v > now);
        if self.active.as_ref().is_some_and(|a| {
            !a.authorization.load(Ordering::Acquire)
                || a.expires <= now
                || a.last_poll.elapsed() >= Duration::from_secs(15)
        }) {
            self.stop_active();
        }
    }
}

#[derive(Default)]
pub struct MirrorManager {
    inner: Mutex<Registry>,
}

impl MirrorManager {
    pub fn cleanup_expired(&self) {
        if let Ok(mut r) = self.inner.lock() {
            r.prune();
        }
    }

    /// 返回当前活跃的无线投屏宿主信息与实时手机画面，供被控端双屏同步渲染。
    pub fn incoming_state(&self) -> Option<IncomingMirror> {
        let mut r = self.inner.lock().ok()?;
        r.prune();
        let active = r.active.as_ref()?;
        let snapshot = active.host.snapshot(None);
        Some(IncomingMirror {
            mirror_id: active.id.clone(),
            receiver_name: snapshot.receiver_name,
            pin: snapshot.pin,
            lan_urls: snapshot.lan_urls,
            engines: snapshot.engines,
            discovered_devices: snapshot.discovered_devices,
            frame: snapshot.frame,
            dlna_missing_ffmpeg: snapshot.dlna_missing_ffmpeg,
        })
    }

    pub fn stop_incoming(&self, id: &str) {
        if let Ok(mut r) = self.inner.lock() {
            if r.active.as_ref().is_some_and(|a| a.id == id) {
                r.stop_active();
            }
        }
    }

    pub fn stop_binding(&self, binding: &GrantBinding) {
        if let Ok(mut r) = self.inner.lock() {
            if r.active.as_ref().is_some_and(|a| &a.binding == binding) {
                r.stop_active();
            }
        }
    }

    pub fn cancel_binding(&self, binding: &GrantBinding) {
        if let Ok(mut r) = self.inner.lock() {
            r.prune();
            if r.active.as_ref().is_some_and(|a| &a.binding == binding) {
                r.stop_active();
            }
            let expiry = Instant::now() + Duration::from_secs(3600);
            if r.revoked.len() >= TOMBSTONE_LIMIT {
                r.reject_until = Some(expiry);
            } else {
                r.revoked.insert(binding.clone(), expiry);
            }
        }
    }

    pub fn cancel_all(&self) {
        if let Ok(mut r) = self.inner.lock() {
            if let Some(a) = r.active.as_ref() {
                let binding = a.binding.clone();
                r.revoked
                    .insert(binding, Instant::now() + Duration::from_secs(3600));
            }
            r.stop_active();
        }
    }

    #[cfg(test)]
    pub fn execute(
        &self,
        binding: &GrantBinding,
        expires_at: u64,
        request: MirrorRequest,
    ) -> Result<MirrorResponse, String> {
        self.execute_authorized(
            binding,
            expires_at,
            request,
            Arc::new(AtomicBool::new(true)),
        )
    }

    pub fn execute_authorized(
        &self,
        binding: &GrantBinding,
        expires_at: u64,
        request: MirrorRequest,
        authorization: Arc<AtomicBool>,
    ) -> Result<MirrorResponse, String> {
        request.validate()?;
        let id = request.operation.mirror_id().to_owned();
        let mut r = self
            .inner
            .lock()
            .map_err(|_| "Wireless cast state unavailable")?;
        r.prune();
        if r.active
            .as_ref()
            .is_some_and(|a| a.id == id && &a.binding != binding)
        {
            return Err("Wireless cast belongs to another authorization session".into());
        }

        let empty_response = |state, message| MirrorResponse {
            request_id: request.request_id.clone(),
            mirror_id: id.clone(),
            state,
            receiver_name: String::new(),
            pin: String::new(),
            lan_urls: Vec::new(),
            engines: None,
            discovered_devices: Vec::new(),
            latest_sequence: 0,
            frame: None,
            dlna_missing_ffmpeg: None,
            message,
        };

        if matches!(request.operation, MirrorOperation::Stop { .. }) {
            if r.active
                .as_ref()
                .is_some_and(|a| a.id == id && &a.binding == binding)
            {
                r.stop_active();
            }
            r.tombstone(binding.clone(), id.clone());
            return Ok(empty_response(MirrorState::Stopped, None));
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if !authorization.load(Ordering::Acquire)
            || expires_at <= now
            || r.revoked.contains_key(binding)
            || r.reject_until.is_some_and(|e| e > Instant::now())
        {
            return Err("Wireless cast authorization expired or revoked".into());
        }
        if r.stopped.contains_key(&(binding.clone(), id.clone())) {
            return Ok(empty_response(MirrorState::Stopped, None));
        }

        let snapshot: CastSnapshot = match request.operation {
            MirrorOperation::Start { receiver_name, .. } => {
                // 同绑定重启新 mirror_id 或前序跨绑定已停止轮询超过 4 秒时，直接接管替换旧宿主，避免 15 秒窗口锁死第二次投屏。
                if let Some(a) = r.active.as_ref() {
                    if a.id == id && &a.binding == binding {
                        // 由下方 as_mut 刷新并返回快照
                    } else if &a.binding == binding || a.last_poll.elapsed() >= Duration::from_secs(4) {
                        r.stop_active();
                    } else {
                        return Err("Another wireless cast session is active".into());
                    }
                }
                if let Some(a) = r.active.as_mut() {
                    a.last_poll = Instant::now();
                    a.host.snapshot(None)
                } else {
                    let default_name = receiver_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .unwrap_or_else(default_receiver_name);
                    let host = WirelessCastHost::start(default_name)?;
                    let snap = host.snapshot(None);
                    r.active = Some(Presentation {
                        binding: binding.clone(),
                        id: id.clone(),
                        expires: Instant::now() + Duration::from_secs((expires_at - now).min(3600)),
                        last_poll: Instant::now(),
                        host,
                        authorization,
                    });
                    snap
                }
            }
            MirrorOperation::Poll { last_sequence, .. } => {
                let a = r
                    .active
                    .as_mut()
                    .filter(|a| a.id == id && &a.binding == binding)
                    .ok_or("Wireless cast receiver was not started")?;
                a.last_poll = Instant::now();
                a.host.snapshot(Some(last_sequence))
            }
            MirrorOperation::SelectDevice { device_id, .. } => {
                let a = r
                    .active
                    .as_mut()
                    .filter(|a| a.id == id && &a.binding == binding)
                    .ok_or("Wireless cast receiver was not started")?;
                a.last_poll = Instant::now();
                a.host.select_device(&device_id)?;
                a.host.snapshot(None)
            }
            MirrorOperation::DisconnectSender { .. } => {
                let a = r
                    .active
                    .as_mut()
                    .filter(|a| a.id == id && &a.binding == binding)
                    .ok_or("Wireless cast receiver was not started")?;
                a.last_poll = Instant::now();
                a.host.disconnect_sender();
                a.host.snapshot(None)
            }
            MirrorOperation::Stop { .. } => unreachable!(),
        };

        Ok(MirrorResponse {
            request_id: request.request_id,
            mirror_id: id,
            state: MirrorState::Running,
            receiver_name: snapshot.receiver_name,
            pin: snapshot.pin,
            lan_urls: snapshot.lan_urls,
            engines: Some(snapshot.engines),
            discovered_devices: snapshot.discovered_devices,
            latest_sequence: snapshot.latest_sequence,
            frame: snapshot.frame,
            dlna_missing_ffmpeg: snapshot.dlna_missing_ffmpeg,
            message: None,
        })
    }
}

fn default_receiver_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Aixnn Cast".to_owned())
}

pub async fn handle_frame(
    manager: Arc<MirrorManager>,
    frame: CtunFrame,
    expires_at: u64,
    authorization: Arc<AtomicBool>,
) -> Result<CtunFrame, String> {
    if frame.kind != CtunStreamKind::Media
        || !frame.payload.starts_with(PREFIX)
        || frame.payload.len() > MAX_REQUEST_BYTES
    {
        return Err("Invalid wireless cast frame".into());
    }
    let request: MirrorRequest = serde_json::from_slice(&frame.payload[PREFIX.len()..])
        .map_err(|_| "Invalid wireless cast request")?;
    request.validate()?;
    let request_id = request.request_id.clone();
    let mirror_id = request.operation.mirror_id().to_owned();
    let response = manager
        .execute_authorized(&frame.binding, expires_at, request, authorization)
        .unwrap_or_else(|message| MirrorResponse {
            request_id,
            mirror_id,
            state: MirrorState::Error,
            receiver_name: String::new(),
            pin: String::new(),
            lan_urls: Vec::new(),
            engines: None,
            discovered_devices: Vec::new(),
            latest_sequence: 0,
            frame: None,
            // 错误回退响应不携带缺失 FFmpeg 状态，避免覆盖错误提示本身。
            dlna_missing_ffmpeg: None,
            message: Some(message),
        });
    let mut payload = PREFIX.to_vec();
    payload.extend(
        serde_json::to_vec(&response).map_err(|_| "Unable to encode wireless cast response")?,
    );
    Ok(CtunFrame {
        kind: CtunStreamKind::Media,
        binding: frame.binding,
        payload,
    })
}

pub async fn request(
    connection: &CtunConnection,
    binding: GrantBinding,
    request: MirrorRequest,
) -> Result<MirrorResponse, String> {
    request.validate()?;
    let mut payload = PREFIX.to_vec();
    payload
        .extend(serde_json::to_vec(&request).map_err(|_| "Invalid wireless cast request")?);
    if payload.len() > MAX_REQUEST_BYTES {
        return Err("Wireless cast request too large".into());
    }
    connection
        .send(CtunFrame {
            kind: CtunStreamKind::Media,
            binding: binding.clone(),
            payload,
        })
        .await
        .map_err(|e| e.to_string())?;
    // 为每次投屏 RPC 加 8 秒端到端等待上限：防止底层流读取丢弃时 request_lock 永久挂起导致控制端卡在等待信号。
    let frame = tokio::time::timeout(REQUEST_TIMEOUT, connection.recv_bound(&binding))
        .await
        .map_err(|_| "Wireless cast response timed out".to_owned())?
        .map_err(|e| e.to_string())?;
    crate::tool_response::check(&frame.payload)?;
    if frame.kind != CtunStreamKind::Media
        || !frame.payload.starts_with(PREFIX)
        || frame.payload.len() > MAX_RESPONSE_BYTES
    {
        return Err("Invalid wireless cast response".into());
    }
    let response: MirrorResponse = serde_json::from_slice(&frame.payload[PREFIX.len()..])
        .map_err(|_| "Invalid wireless cast response")?;
    if response.request_id != request.request_id
        || response.mirror_id != request.operation.mirror_id()
    {
        return Err("Wireless cast response identity mismatch".into());
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(nonce: &str) -> GrantBinding {
        GrantBinding {
            session_grant_id: "s".into(),
            access_grant_id: "a".into(),
            nonce: nonce.into(),
        }
    }

    fn req(operation: MirrorOperation) -> MirrorRequest {
        MirrorRequest {
            request_id: "r".into(),
            operation,
        }
    }

    fn start(id: &str) -> MirrorRequest {
        req(MirrorOperation::Start {
            mirror_id: id.into(),
            receiver_name: Some("test-pc".into()),
        })
    }

    fn future_epoch() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 60
    }

    #[test]
    fn start_poll_stop_lifecycle_and_tombstone_prevent_reuse() {
        let manager = MirrorManager::default();
        let b = binding("n");
        let exp = future_epoch();
        let started = manager.execute(&b, exp, start("m1")).unwrap();
        assert_eq!(started.state, MirrorState::Running);
        assert_eq!(started.receiver_name, "test-pc");
        assert_eq!(started.pin.len(), 6);
        assert!(!started.lan_urls.is_empty());

        let incoming = manager.incoming_state().expect("receiver active on target");
        assert_eq!(incoming.mirror_id, "m1");
        assert_eq!(incoming.pin, started.pin);

        let polled = manager
            .execute(
                &b,
                exp,
                req(MirrorOperation::Poll {
                    mirror_id: "m1".into(),
                    last_sequence: 0,
                }),
            )
            .unwrap();
        assert_eq!(polled.state, MirrorState::Running);
        assert_eq!(polled.latest_sequence, 0);

        assert_eq!(
            manager
                .execute(
                    &b,
                    exp,
                    req(MirrorOperation::Stop {
                        mirror_id: "m1".into(),
                    }),
                )
                .unwrap()
                .state,
            MirrorState::Stopped
        );
        assert!(manager.incoming_state().is_none());
        // 已停止的 mirror_id 不能被同一绑定重复拉起。
        assert_eq!(
            manager.execute(&b, exp, start("m1")).unwrap().state,
            MirrorState::Stopped
        );
    }

    #[test]
    fn binding_isolation_and_revocation_drop_active_cast() {
        let manager = MirrorManager::default();
        let exp = future_epoch();
        assert_eq!(
            manager.execute(&binding("a"), exp, start("m1")).unwrap().state,
            MirrorState::Running
        );
        assert!(manager
            .execute(&binding("b"), exp, start("m1"))
            .is_err());
        assert!(manager
            .execute(&binding("b"), exp, start("m2"))
            .is_err());

        manager.cancel_binding(&binding("a"));
        assert!(manager.incoming_state().is_none());
        assert!(manager
            .execute(&binding("a"), exp, start("m3"))
            .is_err());
        assert_eq!(
            manager.execute(&binding("b"), exp, start("m2")).unwrap().state,
            MirrorState::Running
        );
    }

    #[test]
    fn same_binding_restart_replaces_active_host_and_response_limit_covers_max_frame() {
        // 确认 512 KiB 响应上限可完整容纳最大 256 KiB JPEG 的 Base64 载荷（~342 KiB）与设备状态字段。
        let max_b64_bytes = ((crate::wireless_cast::MAX_JPEG_BYTES + 2) / 3) * 4;
        assert!(MAX_RESPONSE_BYTES > max_b64_bytes + 64 * 1024);

        let manager = MirrorManager::default();
        let b = binding("same-session");
        let exp = future_epoch();
        let first = manager.execute(&b, exp, start("m-first")).unwrap();
        assert_eq!(first.state, MirrorState::Running);

        // 同一授权绑定下未显式 Stop 直接重开新 mirror_id 时，应平滑替换旧宿主而非报错阻塞第二次发起。
        let second = manager.execute(&b, exp, start("m-second")).unwrap();
        assert_eq!(second.state, MirrorState::Running);
        assert_eq!(second.mirror_id, "m-second");
        assert_eq!(manager.incoming_state().unwrap().mirror_id, "m-second");
    }
}
