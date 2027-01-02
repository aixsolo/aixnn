//! Opt-in default camera JPEG capture. Frames never reach disk or logs.
//!
//! The router authorizes device.connect + camera permission before calling this
//! module and rechecks after handle_frame. The exact CTUN binding owns each
//! capture; capture IDs are immutable so a delayed Stop cannot stop a new one.
use crate::ctun::{CtunConnection, CtunFrame, CtunStreamKind, GrantBinding};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const PREFIX: &[u8] = b"AIXCAM1\n";
pub const WIDTH: u32 = 640;
pub const HEIGHT: u32 = 480;
const MAX_JPEG_BYTES: usize = 256 * 1024;
const MAX_WIRE_BYTES: usize = 352 * 1024;
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const TOMBSTONE_LIMIT: usize = 2048;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CameraRequest {
    pub request_id: String,
    #[serde(flatten)]
    pub operation: CameraOperation,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum CameraOperation {
    List,
    Start {
        camera_id: String,
        #[serde(default)]
        device_index: u32,
    },
    Read {
        camera_id: String,
    },
    Stop {
        camera_id: String,
    },
}
impl CameraOperation {
    pub fn camera_id(&self) -> &str {
        match self {
            Self::List => "",
            Self::Start { camera_id, .. } | Self::Read { camera_id } | Self::Stop { camera_id } => {
                camera_id
            }
        }
    }
}
impl CameraRequest {
    pub fn validate(&self) -> Result<(), String> {
        let valid = |value: &str| {
            !value.is_empty()
                && value.len() <= 96
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        };
        if !valid(&self.request_id)
            || (!matches!(self.operation, CameraOperation::List)
                && !valid(self.operation.camera_id()))
        {
            return Err("Invalid camera request identity".into());
        }
        if matches!(self.operation, CameraOperation::Start { device_index, .. } if device_index >= 32)
        {
            return Err("Camera index exceeds limit".into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CameraDevice {
    pub index: u32,
    pub name: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CameraState {
    Starting,
    Running,
    Stopped,
    Unavailable,
    Error,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CameraResponse {
    #[serde(default)]
    pub devices: Vec<CameraDevice>,
    #[serde(default)]
    pub device_index: u32,
    pub request_id: String,
    pub camera_id: String,
    pub width: u32,
    pub height: u32,
    pub sequence: u64,
    pub jpeg_base64: String,
    pub state: CameraState,
    pub message: Option<String>,
    pub dropped_frames: u64,
}
struct BufferedCamera {
    jpeg: Vec<u8>,
    sequence: u64,
    dropped_frames: u64,
    state: CameraState,
    message: Option<String>,
}
impl Default for BufferedCamera {
    fn default() -> Self {
        Self {
            jpeg: Vec::new(),
            sequence: 0,
            dropped_frames: 0,
            state: CameraState::Starting,
            message: None,
        }
    }
}
struct Capture {
    device_index: u32,
    authorization: Arc<AtomicBool>,
    binding: GrantBinding,
    stopped: AtomicBool,
    worker_live: AtomicBool,
    expires: Instant,
    last_read: Mutex<Instant>,
    buffer: Mutex<BufferedCamera>,
    ready: Condvar,
}
impl Capture {
    fn new(binding: GrantBinding, expires: Instant) -> Self {
        Self {
            device_index: 0,
            authorization: Arc::new(AtomicBool::new(true)),
            binding,
            stopped: AtomicBool::new(false),
            worker_live: AtomicBool::new(true),
            expires,
            last_read: Mutex::new(Instant::now()),
            buffer: Mutex::new(BufferedCamera::default()),
            ready: Condvar::new(),
        }
    }
    fn stop(&self, message: &str) {
        self.stopped.store(true, Ordering::Release);
        if let Ok(mut buffer) = self.buffer.lock() {
            buffer.jpeg.clear();
            buffer.state = CameraState::Stopped;
            buffer.message = Some(message.into());
        }
        self.ready.notify_all();
    }
    fn should_stop(&self) -> bool {
        if !self.authorization.load(Ordering::Acquire) {
            self.stop("Camera permission revoked");
            return true;
        }
        if self.stopped.load(Ordering::Acquire) {
            return true;
        }
        if Instant::now() >= self.expires {
            self.stop("Camera authorization expired");
            return true;
        }
        if self
            .last_read
            .lock()
            .map(|last| last.elapsed() >= IDLE_TIMEOUT)
            .unwrap_or(true)
        {
            self.stop("Camera stopped after ten seconds without a read");
            return true;
        }
        false
    }
    fn running(&self) {
        if let Ok(mut buffer) = self.buffer.lock() {
            if !self.stopped.load(Ordering::Acquire) {
                buffer.state = CameraState::Running;
            }
        }
        self.ready.notify_all();
    }
    fn push(&self, jpeg: &[u8]) {
        if !self.authorization.load(Ordering::Acquire)
            || self.stopped.load(Ordering::Acquire)
            || !valid_jpeg(jpeg)
        {
            return;
        }
        let Ok(mut buffer) = self.buffer.lock() else {
            return;
        };
        if !self.authorization.load(Ordering::Acquire) || self.stopped.load(Ordering::Acquire) {
            return;
        }
        if !buffer.jpeg.is_empty() {
            buffer.dropped_frames += 1;
        }
        buffer.jpeg.clear();
        buffer.jpeg.extend_from_slice(jpeg);
        buffer.sequence += 1;
    }
    fn fail(&self, message: String) {
        if let Ok(mut buffer) = self.buffer.lock() {
            buffer.jpeg.clear();
            if !self.stopped.load(Ordering::Acquire) {
                buffer.state = CameraState::Unavailable;
                buffer.message = Some(message);
            }
        }
        self.ready.notify_all();
    }
    fn response(&self, request: &CameraRequest, read: bool) -> Result<CameraResponse, String> {
        let mut buffer = self.buffer.lock().map_err(|_| "Camera state unavailable")?;
        use base64::Engine;
        let jpeg_base64 = if read && buffer.state == CameraState::Running {
            let result = base64::engine::general_purpose::STANDARD.encode(&buffer.jpeg);
            buffer.jpeg.clear();
            result
        } else {
            String::new()
        };
        Ok(CameraResponse {
            devices: Vec::new(),
            device_index: self.device_index,
            request_id: request.request_id.clone(),
            camera_id: request.operation.camera_id().into(),
            width: WIDTH,
            height: HEIGHT,
            sequence: buffer.sequence,
            jpeg_base64,
            state: buffer.state,
            message: buffer.message.clone(),
            dropped_frames: buffer.dropped_frames,
        })
    }
}
#[derive(Default)]
struct Registry {
    captures: HashMap<String, Arc<Capture>>,
    revoked: HashMap<GrantBinding, Instant>,
    stopped_ids: HashMap<(GrantBinding, String), Instant>,
    reject_until: Option<Instant>,
}
impl Registry {
    fn prune(&mut self) {
        let now = Instant::now();
        self.revoked.retain(|_, expiry| *expiry > now);
        self.stopped_ids.retain(|_, expiry| *expiry > now);
    }
    fn stop_id(&mut self, binding: &GrantBinding, id: &str) {
        self.prune();
        let expires = Instant::now() + Duration::from_secs(3600);
        if self.stopped_ids.len() >= TOMBSTONE_LIMIT {
            self.reject_until = Some(expires);
        } else {
            self.stopped_ids
                .insert((binding.clone(), id.into()), expires);
        }
    }
}
#[derive(Default)]
pub struct CameraManager {
    inner: Mutex<Registry>,
}
impl CameraManager {
    pub fn stop_binding(&self, binding: &GrantBinding) {
        if let Ok(mut inner) = self.inner.lock() {
            let ids: Vec<_> = inner
                .captures
                .iter()
                .filter(|(_, capture)| &capture.binding == binding)
                .map(|(id, _)| id.clone())
                .collect();
            for id in ids {
                if let Some(capture) = inner.captures.get(&id) {
                    capture.stop("Camera permission disabled");
                }
                inner.stop_id(binding, &id);
            }
        }
    }
    pub fn cancel_binding(&self, binding: &GrantBinding) {
        self.stop_binding(binding);
        if let Ok(mut inner) = self.inner.lock() {
            inner.prune();
            let expires = Instant::now() + Duration::from_secs(3600);
            if inner.revoked.len() >= TOMBSTONE_LIMIT {
                inner.reject_until = Some(expires);
            } else {
                inner.revoked.insert(binding.clone(), expires);
            }
        }
        // Catch an Open that entered between stop_binding and the tombstone.
        self.stop_binding(binding);
    }
    pub fn cancel_all(&self) {
        let bindings = self
            .inner
            .lock()
            .map(|inner| {
                inner
                    .captures
                    .values()
                    .map(|capture| capture.binding.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for binding in bindings {
            self.cancel_binding(&binding);
        }
    }
    pub fn cleanup_expired(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.prune();
            for capture in inner.captures.values() {
                capture.should_stop();
            }
        }
    }
    /// Blocking boundary: startup may wait up to one second for a native
    /// permission/availability result. The registry lock is released first.
    #[cfg(test)]
    fn execute_with_backend(
        &self,
        binding: &GrantBinding,
        expires_at: u64,
        request: CameraRequest,
        backend: fn(Arc<Capture>) -> Result<(), String>,
    ) -> Result<CameraResponse, String> {
        self.execute_authorized_with_backend(
            binding,
            expires_at,
            request,
            Arc::new(AtomicBool::new(true)),
            backend,
        )
    }
    fn execute_authorized_with_backend(
        &self,
        binding: &GrantBinding,
        expires_at: u64,
        request: CameraRequest,
        authorization: Arc<AtomicBool>,
        backend: fn(Arc<Capture>) -> Result<(), String>,
    ) -> Result<CameraResponse, String> {
        request.validate()?;
        let camera_id = request.operation.camera_id().to_owned();
        let stopping = matches!(request.operation, CameraOperation::Stop { .. });
        let starting = matches!(request.operation, CameraOperation::Start { .. });
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "Camera registry unavailable")?;
        inner.prune();
        if inner
            .captures
            .get(&camera_id)
            .is_some_and(|capture| &capture.binding != binding)
        {
            return Err("Camera capture belongs to another authorization session".into());
        }
        if stopping {
            if let Some(capture) = inner.captures.get(&camera_id) {
                capture.stop("Camera stopped");
            }
            inner.stop_id(binding, &camera_id);
            return Ok(stopped_response(&request));
        }
        if !authorization.load(Ordering::Acquire) {
            return Err("Camera permission revoked".into());
        }
        if inner.revoked.contains_key(binding)
            || inner
                .reject_until
                .is_some_and(|until| until > Instant::now())
        {
            return Err("Camera authorization revoked".into());
        }
        if expires_at <= unix_now() {
            return Err("Camera authorization expired".into());
        }
        if matches!(request.operation, CameraOperation::List) {
            drop(inner);
            let devices = platform_devices()?;
            if !authorization.load(Ordering::Acquire) {
                return Err("Camera permission revoked".into());
            }
            return Ok(CameraResponse {
                devices,
                ..stopped_response(&request)
            });
        }
        let selected = match request.operation {
            CameraOperation::Start { device_index, .. } => device_index,
            _ => 0,
        };
        if starting
            && inner
                .captures
                .get(&camera_id)
                .is_some_and(|capture| capture.device_index != selected)
        {
            return Err("Camera capture selection is immutable; start a new capture".into());
        }
        if inner
            .stopped_ids
            .contains_key(&(binding.clone(), camera_id.clone()))
        {
            return Ok(stopped_response(&request));
        }
        if starting && !inner.captures.contains_key(&camera_id) {
            if inner
                .captures
                .values()
                .any(|capture| capture.worker_live.load(Ordering::Acquire))
            {
                return Err("Another camera capture is active or still stopping".into());
            }
            // Only stopped workers may be discarded; their IDs cannot restart.
            let old: Vec<_> = inner.captures.keys().cloned().collect();
            for id in old {
                if let Some(capture) = inner.captures.remove(&id) {
                    inner.stop_id(&capture.binding, &id);
                }
            }
            let expires = Instant::now()
                + Duration::from_secs(expires_at.saturating_sub(unix_now()).min(3600));
            let mut capture = Capture::new(binding.clone(), expires);
            capture.device_index = selected;
            capture.authorization = authorization;
            let capture = Arc::new(capture);
            let worker_capture = capture.clone();
            thread::Builder::new()
                .name("aixnn-system-camera".into())
                .spawn(move || {
                    let result = if worker_capture.should_stop() {
                        Ok(())
                    } else {
                        backend(worker_capture.clone())
                    };
                    if let Err(message) = result {
                        worker_capture.fail(message);
                    } else if !worker_capture.stopped.load(Ordering::Acquire) {
                        worker_capture.stop("Camera capture ended");
                    }
                    worker_capture.worker_live.store(false, Ordering::Release);
                    worker_capture.ready.notify_all();
                })
                .map_err(|_| "Unable to start camera worker")?;
            inner.captures.insert(camera_id.clone(), capture);
        }
        let capture = inner
            .captures
            .get(&camera_id)
            .cloned()
            .ok_or("Camera capture not found")?;
        drop(inner);
        capture.should_stop();
        if !capture.stopped.load(Ordering::Acquire) {
            *capture
                .last_read
                .lock()
                .map_err(|_| "Camera state unavailable")? = Instant::now();
        }
        if starting {
            let buffer = capture
                .buffer
                .lock()
                .map_err(|_| "Camera state unavailable")?;
            let _guard = capture
                .ready
                .wait_timeout_while(buffer, Duration::from_secs(1), |buffer| {
                    buffer.state == CameraState::Starting
                })
                .map_err(|_| "Camera startup unavailable")?;
        }
        capture.response(&request, !starting)
    }
}
impl Drop for CameraManager {
    fn drop(&mut self) {
        self.cancel_all();
    }
}
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn stopped_response(request: &CameraRequest) -> CameraResponse {
    CameraResponse {
        devices: Vec::new(),
        device_index: 0,
        request_id: request.request_id.clone(),
        camera_id: request.operation.camera_id().into(),
        width: WIDTH,
        height: HEIGHT,
        sequence: 0,
        jpeg_base64: String::new(),
        state: CameraState::Stopped,
        message: None,
        dropped_frames: 0,
    }
}

pub async fn handle_frame(
    manager: Arc<CameraManager>,
    frame: CtunFrame,
    expires_at: u64,
    authorization: Arc<AtomicBool>,
) -> Result<CtunFrame, String> {
    if frame.kind != CtunStreamKind::Media
        || !frame.payload.starts_with(PREFIX)
        || frame.payload.len() > 1024
    {
        return Err("Invalid camera frame".into());
    }
    let request: CameraRequest = serde_json::from_slice(&frame.payload[PREFIX.len()..])
        .map_err(|_| "Invalid camera request")?;
    request.validate()?;
    let binding = frame.binding.clone();
    let error_response = stopped_response(&request);
    let result = tokio::task::spawn_blocking(move || {
        manager.execute_authorized_with_backend(
            &binding,
            expires_at,
            request,
            authorization,
            platform_capture,
        )
    })
    .await
    .map_err(|_| "Camera worker failed")?;
    let response = result.unwrap_or_else(|message| CameraResponse {
        state: CameraState::Error,
        message: Some(message),
        ..error_response
    });
    let mut payload = PREFIX.to_vec();
    payload.extend(serde_json::to_vec(&response).map_err(|_| "Unable to encode camera")?);
    if payload.len() > MAX_WIRE_BYTES {
        return Err("Camera packet exceeds bounded size".into());
    }
    Ok(CtunFrame {
        kind: CtunStreamKind::Media,
        binding: frame.binding,
        payload,
    })
}
pub async fn request(
    connection: &CtunConnection,
    binding: GrantBinding,
    request: CameraRequest,
) -> Result<CameraResponse, String> {
    request.validate()?;
    let mut payload = PREFIX.to_vec();
    payload.extend(serde_json::to_vec(&request).map_err(|_| "Invalid camera request")?);
    connection
        .send(CtunFrame {
            kind: CtunStreamKind::Media,
            binding: binding.clone(),
            payload,
        })
        .await
        .map_err(|e| e.to_string())?;
    let frame = connection
        .recv_bound(&binding)
        .await
        .map_err(|e| e.to_string())?;
    if frame.kind != CtunStreamKind::Media {
        return Err("Camera response stream mismatch".into());
    }
    crate::tool_response::check(&frame.payload)?;
    if !frame.payload.starts_with(PREFIX) || frame.payload.len() > MAX_WIRE_BYTES {
        return Err("Invalid camera response".into());
    }
    let response: CameraResponse = serde_json::from_slice(&frame.payload[PREFIX.len()..])
        .map_err(|_| "Invalid camera response")?;
    if matches!(request.operation, CameraOperation::Start { device_index, .. } if response.state != CameraState::Error && response.state != CameraState::Stopped && response.device_index != device_index)
        || response.devices.len() > 32
        || response.devices.iter().any(|device| {
            device.index >= 32
                || device.name.len() > 1024
                || device.name.chars().any(char::is_control)
        })
        || response.request_id != request.request_id
        || response.camera_id != request.operation.camera_id()
        || response.width != WIDTH
        || response.height != HEIGHT
        || (!response.jpeg_base64.is_empty() && {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(&response.jpeg_base64)
                .map(|jpeg| !valid_jpeg(&jpeg))
                .unwrap_or(true)
        })
    {
        return Err("Camera response identity or format mismatch".into());
    }
    Ok(response)
}

#[cfg(any(target_os = "windows", test))]
#[path = "remote_camera/dshow.rs"]
mod dshow;
#[cfg(target_os = "macos")]
#[path = "remote_camera/macos.rs"]
mod platform;
#[cfg(target_os = "windows")]
#[path = "remote_camera/ffmpeg.rs"]
mod platform;
#[cfg(target_os = "linux")]
#[path = "remote_camera/ffmpeg.rs"]
mod platform;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
fn platform_capture(capture: Arc<Capture>) -> Result<(), String> {
    platform::capture(capture)
}
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn platform_capture(_: Arc<Capture>) -> Result<(), String> {
    Err("Camera capture is unavailable on this operating system".into())
}

fn platform_devices() -> Result<Vec<CameraDevice>, String> {
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    {
        platform::devices()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Err("Camera discovery is unsupported".into())
    }
}

/// Bound JPEG marker traversal before publishing native or remote bytes.
fn valid_jpeg(data: &[u8]) -> bool {
    if data.len() < 4
        || data.len() > MAX_JPEG_BYTES
        || !data.starts_with(&[255, 216])
        || !data.ends_with(&[255, 217])
    {
        return false;
    }
    let mut pos = 2;
    while pos + 4 <= data.len() {
        if data[pos] != 255 {
            return false;
        }
        let marker = data[pos + 1];
        if marker == 255 {
            pos += 1;
            continue;
        }
        if marker == 0xda || marker == 0xd9 {
            return false;
        }
        let length = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        if length < 2 || pos + 2 + length > data.len() {
            return false;
        }
        if matches!(marker, 0xc0..=0xc2) {
            return length >= 8
                && u16::from_be_bytes([data[pos + 5], data[pos + 6]]) == HEIGHT as u16
                && u16::from_be_bytes([data[pos + 7], data[pos + 8]]) == WIDTH as u16;
        }
        pos += 2 + length;
    }
    false
}

/// Local settings action only; remote camera Start always preflights permission.
pub fn request_camera_permission() {
    #[cfg(target_os = "macos")]
    platform::request_permission();
}

#[cfg(test)]
mod tests {
    use super::*;
    fn binding() -> GrantBinding {
        GrantBinding {
            session_grant_id: "s".into(),
            access_grant_id: "g".into(),
            nonce: "n".into(),
        }
    }
    fn request(operation: CameraOperation) -> CameraRequest {
        CameraRequest {
            request_id: "r".into(),
            operation,
        }
    }
    fn start() -> CameraRequest {
        request(CameraOperation::Start {
            camera_id: "c".into(),
            device_index: 0,
        })
    }
    fn stop() -> CameraRequest {
        request(CameraOperation::Stop {
            camera_id: "c".into(),
        })
    }
    fn fake(c: Arc<Capture>) -> Result<(), String> {
        c.running();
        while !c.should_stop() {
            thread::sleep(Duration::from_millis(2));
        }
        Ok(())
    }
    fn forbidden(_: Arc<Capture>) -> Result<(), String> {
        panic!("capture must not start")
    }
    fn jpeg() -> Vec<u8> {
        vec![255, 216, 255, 192, 0, 8, 8, 1, 224, 2, 128, 3, 255, 217]
    }
    #[test]
    fn camera_selection_is_bounded_and_immutable_for_capture_identity() {
        let manager = CameraManager::default();
        let selected = request(CameraOperation::Start {
            camera_id: "c".into(),
            device_index: 2,
        });
        let response = manager
            .execute_with_backend(&binding(), unix_now() + 60, selected, fake)
            .unwrap();
        assert_eq!(response.device_index, 2);
        assert!(manager
            .execute_with_backend(&binding(), unix_now() + 60, start(), forbidden)
            .is_err());
        assert!(request(CameraOperation::Start {
            camera_id: "x".into(),
            device_index: 32
        })
        .validate()
        .is_err());
        assert!(request(CameraOperation::List).validate().is_ok());
    }

    #[test]
    fn latest_frame_is_bounded_and_late_frames_are_discarded() {
        let c = Capture::new(binding(), Instant::now() + Duration::from_secs(60));
        c.running();
        c.push(&jpeg());
        c.push(&jpeg());
        assert_eq!(c.buffer.lock().unwrap().sequence, 2);
        assert_eq!(c.buffer.lock().unwrap().dropped_frames, 1);
        c.push(&vec![0; MAX_JPEG_BYTES + 1]);
        assert_eq!(c.buffer.lock().unwrap().sequence, 2);
        c.stop("test");
        c.push(&jpeg());
        assert!(c.buffer.lock().unwrap().jpeg.is_empty());
    }
    #[test]
    fn request_injection_and_invalid_jpeg_are_rejected() {
        assert!(serde_json::from_str::<CameraRequest>(
            r#"{"request_id":"r","operation":"start","camera_id":"c","source":"microphone"}"#
        )
        .is_err());
        assert!(valid_jpeg(&jpeg()));
        let mut bad = jpeg();
        bad[9] = 255;
        assert!(!valid_jpeg(&bad));
        assert!(!valid_jpeg(&[255, 216, 255, 217]));
    }
    #[test]
    fn stop_before_start_revocation_and_expiry_fail_closed() {
        let m = CameraManager::default();
        m.execute_with_backend(&binding(), unix_now() + 60, stop(), forbidden)
            .unwrap();
        assert_eq!(
            m.execute_with_backend(&binding(), unix_now() + 60, start(), forbidden)
                .unwrap()
                .state,
            CameraState::Stopped
        );
        m.cancel_binding(&binding());
        assert!(m
            .execute_with_backend(&binding(), unix_now() + 60, start(), forbidden)
            .is_err());
        assert!(CameraManager::default()
            .execute_with_backend(&binding(), unix_now() - 1, start(), forbidden)
            .is_err());
    }
    #[test]
    fn revoked_permission_token_blocks_pending_and_late_capture() {
        let m = CameraManager::default();
        let revoked = Arc::new(AtomicBool::new(false));
        assert!(m
            .execute_authorized_with_backend(
                &binding(),
                unix_now() + 60,
                start(),
                revoked,
                forbidden
            )
            .is_err());
        let token = Arc::new(AtomicBool::new(true));
        m.execute_authorized_with_backend(
            &binding(),
            unix_now() + 60,
            start(),
            token.clone(),
            fake,
        )
        .unwrap();
        let capture = m.inner.lock().unwrap().captures["c"].clone();
        token.store(false, Ordering::Release);
        capture.push(&jpeg());
        assert!(capture.buffer.lock().unwrap().jpeg.is_empty());
        assert!(capture.should_stop());
        assert_eq!(capture.buffer.lock().unwrap().state, CameraState::Stopped);
    }
    #[test]
    fn capture_binding_isolation_and_idle_release() {
        let m = CameraManager::default();
        assert_eq!(
            m.execute_with_backend(&binding(), unix_now() + 60, start(), fake)
                .unwrap()
                .state,
            CameraState::Running
        );
        let mut other = binding();
        other.nonce = "other".into();
        assert!(m
            .execute_with_backend(&other, unix_now() + 60, stop(), forbidden)
            .is_err());
        let c = m.inner.lock().unwrap().captures["c"].clone();
        *c.last_read.lock().unwrap() = Instant::now() - Duration::from_secs(11);
        let deadline = Instant::now() + Duration::from_secs(1);
        while c.worker_live.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(2));
        }
        assert!(c.stopped.load(Ordering::Acquire));
    }
}
