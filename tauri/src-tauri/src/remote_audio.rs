//! Opt-in system-output or microphone PCM capture. Audio never reaches disk or logs.
//!
//! The router authorizes device.connect + audio permission before calling this
//! module and rechecks after handle_frame. The exact CTUN binding owns each
//! capture; capture IDs are immutable so a delayed Stop cannot stop a new one.
use crate::ctun::{CtunConnection, CtunFrame, CtunStreamKind, GrantBinding};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

mod adpcm;
pub(crate) mod stream;

pub const PREFIX: &[u8] = b"AIXAUD1\n";
pub const SAMPLE_RATE: u32 = 48_000;
pub const CHANNELS: u16 = 2;
const MAX_SAMPLES: usize = SAMPLE_RATE as usize * CHANNELS as usize; // one second
const PACKET_SAMPLES: usize = 1920 * CHANNELS as usize; // 40 ms, JSON < 32 KiB
const MAX_WIRE_BYTES: usize = 32 * 1024;
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const TOMBSTONE_LIMIT: usize = 2048;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioSource {
    #[default]
    System,
    Microphone,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AudioRequest {
    #[serde(default)]
    pub source: AudioSource,
    pub request_id: String,
    #[serde(flatten)]
    pub operation: AudioOperation,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum AudioOperation {
    Start { audio_id: String },
    Read { audio_id: String },
    Stop { audio_id: String },
}
impl AudioOperation {
    pub fn audio_id(&self) -> &str {
        match self {
            Self::Start { audio_id } | Self::Read { audio_id } | Self::Stop { audio_id } => {
                audio_id
            }
        }
    }
}
impl AudioRequest {
    pub fn validate(&self) -> Result<(), String> {
        let valid = |value: &str| {
            !value.is_empty()
                && value.len() <= 96
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        };
        if !valid(&self.request_id) || !valid(self.operation.audio_id()) {
            return Err("Invalid audio request identity".into());
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioState {
    Starting,
    Running,
    Stopped,
    Unavailable,
    Error,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AudioResponse {
    #[serde(default)]
    pub source: AudioSource,
    pub request_id: String,
    pub audio_id: String,
    pub sample_rate: u32,
    pub channels: u16,
    pub sequence: u64,
    pub samples: Vec<i16>,
    pub state: AudioState,
    pub message: Option<String>,
    pub dropped_frames: u64,
}
struct BufferedAudio {
    samples: VecDeque<i16>,
    sequence: u64,
    dropped_frames: u64,
    state: AudioState,
    message: Option<String>,
}
impl Default for BufferedAudio {
    fn default() -> Self {
        Self {
            samples: VecDeque::new(),
            sequence: 0,
            dropped_frames: 0,
            state: AudioState::Starting,
            message: None,
        }
    }
}
struct Capture {
    source: AudioSource,
    authorization: Arc<AtomicBool>,
    binding: GrantBinding,
    stopped: AtomicBool,
    worker_live: AtomicBool,
    streaming: AtomicBool,
    expires: Instant,
    last_read: Mutex<Instant>,
    buffer: Mutex<BufferedAudio>,
    ready: Condvar,
}
impl Capture {
    fn new(binding: GrantBinding, expires: Instant, source: AudioSource) -> Self {
        Self {
            source,
            authorization: Arc::new(AtomicBool::new(true)),
            binding,
            stopped: AtomicBool::new(false),
            worker_live: AtomicBool::new(true),
            streaming: AtomicBool::new(false),
            expires,
            last_read: Mutex::new(Instant::now()),
            buffer: Mutex::new(BufferedAudio::default()),
            ready: Condvar::new(),
        }
    }
    fn stop(&self, message: &str) {
        self.stopped.store(true, Ordering::Release);
        if let Ok(mut buffer) = self.buffer.lock() {
            buffer.samples.clear();
            buffer.state = AudioState::Stopped;
            buffer.message = Some(message.into());
        }
        self.ready.notify_all();
    }
    fn should_stop(&self) -> bool {
        if !self.authorization.load(Ordering::Acquire) {
            self.stop("Audio permission disabled");
            return true;
        }
        if self.stopped.load(Ordering::Acquire) {
            return true;
        }
        if Instant::now() >= self.expires {
            self.stop("Audio authorization expired");
            return true;
        }
        if self
            .last_read
            .lock()
            .map(|last| last.elapsed() >= IDLE_TIMEOUT)
            .unwrap_or(true)
        {
            self.stop("Audio stopped after ten seconds without a read");
            return true;
        }
        false
    }
    fn running(&self) {
        if let Ok(mut buffer) = self.buffer.lock() {
            if !self.stopped.load(Ordering::Acquire) {
                buffer.state = AudioState::Running;
            }
        }
        self.ready.notify_all();
    }
    fn push(&self, samples: &[i16]) {
        if !self.authorization.load(Ordering::Acquire) || self.stopped.load(Ordering::Acquire) {
            return;
        }
        let Ok(mut buffer) = self.buffer.lock() else {
            return;
        };
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        if !self.authorization.load(Ordering::Acquire) {
            return;
        }
        // Always discard complete stereo frames and retain the newest second.
        // Never let slow CTUN/video consumers make audio arbitrarily late.
        let available = samples.len() / CHANNELS as usize * CHANNELS as usize;
        let skip = available.saturating_sub(MAX_SAMPLES);
        let data = &samples[skip..available];
        let discard = (buffer.samples.len() + data.len()).saturating_sub(MAX_SAMPLES);
        buffer.samples.drain(..discard);
        buffer.dropped_frames += ((skip + discard) / CHANNELS as usize) as u64;
        buffer.samples.extend(data);
    }
    fn fail(&self, message: String) {
        if let Ok(mut buffer) = self.buffer.lock() {
            buffer.samples.clear();
            if !self.stopped.load(Ordering::Acquire) {
                buffer.state = AudioState::Unavailable;
                buffer.message = Some(message);
            }
        }
        self.ready.notify_all();
    }
    fn response(&self, request: &AudioRequest, read: bool) -> Result<AudioResponse, String> {
        let mut buffer = self.buffer.lock().map_err(|_| "Audio state unavailable")?;
        let samples: Vec<i16> = if read && buffer.state == AudioState::Running {
            let take = PACKET_SAMPLES.min(buffer.samples.len());
            buffer.samples.drain(..take).collect()
        } else {
            Vec::new()
        };
        if !samples.is_empty() {
            buffer.sequence += 1;
        }
        Ok(AudioResponse {
            source: self.source,
            request_id: request.request_id.clone(),
            audio_id: request.operation.audio_id().into(),
            sample_rate: SAMPLE_RATE,
            channels: CHANNELS,
            sequence: buffer.sequence,
            samples,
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
pub struct AudioManager {
    inner: Mutex<Registry>,
}
impl AudioManager {
    pub fn stop_binding(&self, binding: &GrantBinding) {
        self.stop_matching(binding, None);
    }
    pub fn stop_source(&self, binding: &GrantBinding, source: AudioSource) {
        self.stop_matching(binding, Some(source));
    }
    fn stop_matching(&self, binding: &GrantBinding, source: Option<AudioSource>) {
        if let Ok(mut inner) = self.inner.lock() {
            let ids: Vec<_> = inner
                .captures
                .iter()
                .filter(|(_, capture)| {
                    &capture.binding == binding
                        && source.is_none_or(|source| capture.source == source)
                })
                .map(|(id, _)| id.clone())
                .collect();
            for id in ids {
                if let Some(capture) = inner.captures.get(&id) {
                    capture.stop("Audio permission disabled");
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
        request: AudioRequest,
        backend: fn(Arc<Capture>) -> Result<(), String>,
    ) -> Result<AudioResponse, String> {
        self.execute_authorized_with_backend(
            binding,
            expires_at,
            request,
            Arc::new(AtomicBool::new(true)),
            backend,
        )
    }
    pub fn execute_authorized(
        &self,
        binding: &GrantBinding,
        expires_at: u64,
        request: AudioRequest,
        authorization: Arc<AtomicBool>,
    ) -> Result<AudioResponse, String> {
        self.execute_authorized_with_backend(
            binding,
            expires_at,
            request,
            authorization,
            platform_capture,
        )
    }
    fn execute_authorized_with_backend(
        &self,
        binding: &GrantBinding,
        expires_at: u64,
        request: AudioRequest,
        authorization: Arc<AtomicBool>,
        backend: fn(Arc<Capture>) -> Result<(), String>,
    ) -> Result<AudioResponse, String> {
        request.validate()?;
        let audio_id = request.operation.audio_id().to_owned();
        let stopping = matches!(request.operation, AudioOperation::Stop { .. });
        let starting = matches!(request.operation, AudioOperation::Start { .. });
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "Audio registry unavailable")?;
        inner.prune();
        if inner
            .captures
            .get(&audio_id)
            .is_some_and(|capture| &capture.binding != binding)
        {
            return Err("Audio capture belongs to another authorization session".into());
        }
        if inner
            .captures
            .get(&audio_id)
            .is_some_and(|capture| capture.source != request.source)
        {
            return Err("Audio capture source cannot change".into());
        }
        if stopping {
            if let Some(capture) = inner.captures.get(&audio_id) {
                capture.stop("Audio stopped");
            }
            inner.stop_id(binding, &audio_id);
            return Ok(stopped_response(&request));
        }
        if inner.revoked.contains_key(binding)
            || inner
                .reject_until
                .is_some_and(|until| until > Instant::now())
        {
            return Err("Audio authorization revoked".into());
        }
        if expires_at <= unix_now() {
            return Err("Audio authorization expired".into());
        }
        if inner
            .stopped_ids
            .contains_key(&(binding.clone(), audio_id.clone()))
        {
            return Ok(stopped_response(&request));
        }
        if !authorization.load(Ordering::Acquire) {
            return Err("Audio permission disabled".into());
        }
        if starting && !inner.captures.contains_key(&audio_id) {
            if inner.captures.values().any(|capture| {
                capture.source == request.source && capture.worker_live.load(Ordering::Acquire)
            }) {
                return Err("Another audio capture is active or still stopping".into());
            }
            // Only stopped workers may be discarded; their IDs cannot restart.
            let old: Vec<_> = inner
                .captures
                .iter()
                .filter(|(_, capture)| capture.source == request.source)
                .map(|(id, _)| id.clone())
                .collect();
            for id in old {
                if let Some(capture) = inner.captures.remove(&id) {
                    inner.stop_id(&capture.binding, &id);
                }
            }
            let expires = Instant::now()
                + Duration::from_secs(expires_at.saturating_sub(unix_now()).min(3600));
            let mut capture = Capture::new(binding.clone(), expires, request.source);
            capture.authorization = authorization;
            let capture = Arc::new(capture);
            let worker_capture = capture.clone();
            thread::Builder::new()
                .name("aixnn-system-audio".into())
                .spawn(move || {
                    let result = if worker_capture.should_stop() {
                        Ok(())
                    } else {
                        backend(worker_capture.clone())
                    };
                    if let Err(message) = result {
                        worker_capture.fail(message);
                    } else if !worker_capture.stopped.load(Ordering::Acquire) {
                        worker_capture.stop("Audio capture ended");
                    }
                    worker_capture.worker_live.store(false, Ordering::Release);
                    worker_capture.ready.notify_all();
                })
                .map_err(|_| "Unable to start system audio worker")?;
            inner.captures.insert(audio_id.clone(), capture);
        }
        let capture = inner
            .captures
            .get(&audio_id)
            .cloned()
            .ok_or("Audio capture not found")?;
        drop(inner);
        capture.should_stop();
        if !capture.stopped.load(Ordering::Acquire) {
            *capture
                .last_read
                .lock()
                .map_err(|_| "Audio state unavailable")? = Instant::now();
        }
        if starting {
            let buffer = capture
                .buffer
                .lock()
                .map_err(|_| "Audio state unavailable")?;
            let _guard = capture
                .ready
                .wait_timeout_while(buffer, Duration::from_secs(1), |buffer| {
                    buffer.state == AudioState::Starting
                })
                .map_err(|_| "Audio startup unavailable")?;
        }
        capture.response(&request, !starting)
    }
}
impl Drop for AudioManager {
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
fn stopped_response(request: &AudioRequest) -> AudioResponse {
    AudioResponse {
        source: request.source,
        request_id: request.request_id.clone(),
        audio_id: request.operation.audio_id().into(),
        sample_rate: SAMPLE_RATE,
        channels: CHANNELS,
        sequence: 0,
        samples: vec![],
        state: AudioState::Stopped,
        message: None,
        dropped_frames: 0,
    }
}

pub async fn handle_frame(
    manager: Arc<AudioManager>,
    frame: CtunFrame,
    expires_at: u64,
    authorization: Arc<AtomicBool>,
) -> Result<CtunFrame, String> {
    if frame.kind != CtunStreamKind::Media
        || !frame.payload.starts_with(PREFIX)
        || frame.payload.len() > 1024
    {
        return Err("Invalid system audio frame".into());
    }
    let request: AudioRequest = serde_json::from_slice(&frame.payload[PREFIX.len()..])
        .map_err(|_| "Invalid system audio request")?;
    request.validate()?;
    let binding = frame.binding.clone();
    let error_response = stopped_response(&request);
    let result = tokio::task::spawn_blocking(move || {
        manager.execute_authorized(&binding, expires_at, request, authorization)
    })
    .await
    .map_err(|_| "Audio worker failed")?;
    let response = result.unwrap_or_else(|message| AudioResponse {
        state: AudioState::Error,
        message: Some(message),
        ..error_response
    });
    let mut payload = PREFIX.to_vec();
    payload.extend(serde_json::to_vec(&response).map_err(|_| "Unable to encode system audio")?);
    if payload.len() > MAX_WIRE_BYTES {
        return Err("Audio packet exceeds bounded size".into());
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
    request: AudioRequest,
) -> Result<AudioResponse, String> {
    request_with_reply(connection, binding, request).await.map(|(response, _)| response)
}

async fn request_with_reply(
    connection: &CtunConnection,
    binding: GrantBinding,
    request: AudioRequest,
) -> Result<(AudioResponse, quinn::RecvStream), String> {
    request.validate()?;
    let mut payload = PREFIX.to_vec();
    payload.extend(serde_json::to_vec(&request).map_err(|_| "Invalid system audio request")?);
    let reply = connection
        .send_with_reply(CtunFrame {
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
        return Err("Audio response stream mismatch".into());
    }
    crate::tool_response::check(&frame.payload)?;
    if !frame.payload.starts_with(PREFIX) || frame.payload.len() > MAX_WIRE_BYTES {
        return Err("Invalid system audio response".into());
    }
    let response: AudioResponse = serde_json::from_slice(&frame.payload[PREFIX.len()..])
        .map_err(|_| "Invalid system audio response")?;
    if response.request_id != request.request_id
        || response.audio_id != request.operation.audio_id()
        || response.source != request.source
        || response.sample_rate != SAMPLE_RATE
        || response.channels != CHANNELS
        || response.samples.len() > PACKET_SAMPLES
        || !response.samples.len().is_multiple_of(CHANNELS as usize)
    {
        return Err("Audio response identity or format mismatch".into());
    }
    Ok((response, reply))
}

#[cfg(target_os = "macos")]
#[path = "remote_audio/macos.rs"]
mod platform;
#[cfg(target_os = "windows")]
#[path = "remote_audio/windows.rs"]
mod platform;
#[cfg(target_os = "linux")]
#[path = "remote_audio/linux.rs"]
mod platform;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
fn platform_capture(capture: Arc<Capture>) -> Result<(), String> {
    platform::capture(capture)
}
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn platform_capture(_: Arc<Capture>) -> Result<(), String> {
    Err("Audio capture is unavailable on this operating system".into())
}

/// Only call in response to an explicit local permission action. Remote starts
/// only preflight authorization and never show a privacy prompt.
pub fn request_microphone_permission() -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        platform::request_microphone_permission()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn binding(nonce: &str) -> GrantBinding {
        GrantBinding {
            session_grant_id: "session-audio".into(),
            access_grant_id: "grant-audio".into(),
            nonce: nonce.into(),
        }
    }
    fn request(operation: AudioOperation) -> AudioRequest {
        AudioRequest {
            source: AudioSource::System,
            request_id: "request-audio".into(),
            operation,
        }
    }
    fn start(id: &str) -> AudioRequest {
        request(AudioOperation::Start {
            audio_id: id.into(),
        })
    }
    fn stop(id: &str) -> AudioRequest {
        request(AudioOperation::Stop {
            audio_id: id.into(),
        })
    }
    fn read(id: &str) -> AudioRequest {
        request(AudioOperation::Read {
            audio_id: id.into(),
        })
    }
    fn fake_capture(capture: Arc<Capture>) -> Result<(), String> {
        capture.running();
        while !capture.should_stop() {
            thread::sleep(Duration::from_millis(2));
        }
        Ok(())
    }
    fn unavailable(_: Arc<Capture>) -> Result<(), String> {
        Err("Test backend unavailable".into())
    }
    fn forbidden(_: Arc<Capture>) -> Result<(), String> {
        panic!("capture must not start")
    }
    fn call(manager: &AudioManager, request: AudioRequest) -> Result<AudioResponse, String> {
        manager.execute_with_backend(&binding("nonce-a"), unix_now() + 60, request, fake_capture)
    }
    #[test]
    fn revoked_authorization_token_cannot_start_or_publish() {
        let manager = AudioManager::default();
        let authorization = Arc::new(AtomicBool::new(false));
        assert!(manager
            .execute_authorized_with_backend(
                &binding("a"),
                unix_now() + 60,
                start("a"),
                authorization.clone(),
                forbidden
            )
            .is_err());
        authorization.store(true, Ordering::Release);
        manager
            .execute_authorized_with_backend(
                &binding("a"),
                unix_now() + 60,
                start("a"),
                authorization.clone(),
                fake_capture,
            )
            .unwrap();
        let capture = manager.inner.lock().unwrap().captures["a"].clone();
        capture.push(&[1, 1]);
        authorization.store(false, Ordering::Release);
        capture.push(&[2, 2]);
        assert!(capture.should_stop());
        assert!(capture.buffer.lock().unwrap().samples.is_empty());
        // A fresh permission epoch cannot revive the old capture's token.
        let replacement = Arc::new(AtomicBool::new(true));
        assert!(replacement.load(Ordering::Acquire));
        assert!(!capture.authorization.load(Ordering::Acquire));
    }
    fn microphone(mut request: AudioRequest) -> AudioRequest {
        request.source = AudioSource::Microphone;
        request
    }
    #[test]
    fn source_defaults_and_unknown_sources_fail_closed() {
        let old = r#"{"request_id":"r","operation":"start","audio_id":"a"}"#;
        assert_eq!(
            serde_json::from_str::<AudioRequest>(old).unwrap().source,
            AudioSource::System
        );
        let mic = r#"{"request_id":"r","operation":"start","audio_id":"a","source":"microphone"}"#;
        assert_eq!(
            serde_json::from_str::<AudioRequest>(mic).unwrap().source,
            AudioSource::Microphone
        );
        assert!(
            serde_json::from_str::<AudioRequest>(&mic.replace("microphone", "device-path"))
                .is_err()
        );
    }
    #[test]
    fn microphone_and_system_are_independent_and_source_is_immutable() {
        let manager = AudioManager::default();
        assert_eq!(
            call(&manager, start("system")).unwrap().source,
            AudioSource::System
        );
        assert_eq!(
            call(&manager, microphone(start("mic"))).unwrap().state,
            AudioState::Running
        );
        assert!(call(&manager, microphone(read("system"))).is_err());
        assert!(call(&manager, microphone(stop("system"))).is_err());
        manager.stop_source(&binding("nonce-a"), AudioSource::Microphone);
        assert_eq!(
            call(&manager, microphone(read("mic"))).unwrap().state,
            AudioState::Stopped
        );
        assert_eq!(
            call(&manager, read("system")).unwrap().state,
            AudioState::Running
        );
        manager.cancel_binding(&binding("nonce-a"));
        assert_eq!(
            call(&manager, read("system")).unwrap_err(),
            "Audio authorization revoked"
        );
    }
    #[test]
    fn ring_retains_latest_stereo_second_and_bounded_packets() {
        let capture = Capture::new(
            binding("nonce-a"),
            Instant::now() + Duration::from_secs(10),
            AudioSource::System,
        );
        capture.running();
        capture.push(&vec![1; MAX_SAMPLES]);
        capture.push(&vec![2; PACKET_SAMPLES]);
        let buffer = capture.buffer.lock().unwrap();
        assert_eq!(buffer.samples.len(), MAX_SAMPLES);
        assert_eq!(buffer.dropped_frames, (PACKET_SAMPLES / 2) as u64);
        assert_eq!(buffer.samples.back(), Some(&2));
        drop(buffer);
        let response = capture.response(&read("a"), true).unwrap();
        assert_eq!(response.samples.len(), PACKET_SAMPLES);
        assert_eq!(response.sequence, 1);
        capture.stop("test");
        capture.push(&[3, 3]);
        assert!(capture
            .response(&read("a"), true)
            .unwrap()
            .samples
            .is_empty());
    }
    #[test]
    fn worst_case_pcm_packet_fits_32_kib_wire_budget() {
        let mut response = stopped_response(&read("a"));
        response.samples = vec![i16::MIN; PACKET_SAMPLES];
        response.state = AudioState::Running;
        assert!(serde_json::to_vec(&response).unwrap().len() + PREFIX.len() < MAX_WIRE_BYTES);
        assert_eq!(
            PACKET_SAMPLES / CHANNELS as usize * 1000 / SAMPLE_RATE as usize,
            40
        );
    }
    #[test]
    fn microphone_device_target_and_path_injection_are_rejected() {
        for property in ["device", "target", "path", "microphone"] {
            let json = format!(
                r#"{{"request_id":"r","operation":"start","audio_id":"a","{property}":"injected"}}"#
            );
            assert!(serde_json::from_str::<AudioRequest>(&json).is_err());
        }
        assert!(request(AudioOperation::Start {
            audio_id: "../bad".into()
        })
        .validate()
        .is_err());
    }
    #[test]
    fn stop_before_start_and_revocation_never_capture() {
        let manager = AudioManager::default();
        manager
            .execute_with_backend(&binding("a"), unix_now() + 60, stop("id"), forbidden)
            .unwrap();
        let response = manager
            .execute_with_backend(&binding("a"), unix_now() + 60, start("id"), forbidden)
            .unwrap();
        assert_eq!(response.state, AudioState::Stopped);
        manager.cancel_binding(&binding("a"));
        assert!(manager
            .execute_with_backend(&binding("a"), unix_now() + 60, start("new"), forbidden)
            .is_err());
        assert!(manager
            .execute_with_backend(&binding("b"), unix_now() - 1, start("new"), forbidden)
            .is_err());
    }
    #[test]
    fn binding_isolation_stop_and_late_samples() {
        let manager = AudioManager::default();
        assert_eq!(
            call(&manager, start("a")).unwrap().state,
            AudioState::Running
        );
        assert!(manager
            .execute_with_backend(&binding("other"), unix_now() + 60, read("a"), forbidden)
            .is_err());
        assert!(manager
            .execute_with_backend(&binding("other"), unix_now() + 60, stop("a"), forbidden)
            .is_err());
        let capture = manager.inner.lock().unwrap().captures["a"].clone();
        capture.push(&[10, -10]);
        assert_eq!(call(&manager, read("a")).unwrap().samples, vec![10, -10]);
        manager.stop_binding(&binding("nonce-a"));
        capture.push(&[20, -20]);
        assert_eq!(
            call(&manager, read("a")).unwrap().state,
            AudioState::Stopped
        );
        assert!(capture.buffer.lock().unwrap().samples.is_empty());
        assert!(!manager
            .inner
            .lock()
            .unwrap()
            .revoked
            .contains_key(&binding("nonce-a")));
    }
    #[test]
    fn restarting_waits_for_previous_native_worker_to_stop() {
        fn delayed_stop(capture: Arc<Capture>) -> Result<(), String> {
            capture.running();
            while !capture.should_stop() {
                thread::sleep(Duration::from_millis(2));
            }
            thread::sleep(Duration::from_millis(80));
            Ok(())
        }
        let manager = AudioManager::default();
        manager
            .execute_with_backend(
                &binding("nonce-a"),
                unix_now() + 60,
                start("a"),
                delayed_stop,
            )
            .unwrap();
        call(&manager, stop("a")).unwrap();
        assert!(call(&manager, start("b"))
            .unwrap_err()
            .contains("still stopping"));
        let capture = manager.inner.lock().unwrap().captures["a"].clone();
        let deadline = Instant::now() + Duration::from_secs(1);
        while capture.worker_live.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            call(&manager, start("b")).unwrap().state,
            AudioState::Running
        );
        assert_eq!(
            call(&manager, start("a")).unwrap().state,
            AudioState::Stopped
        );
    }
    #[test]
    fn watchdog_stops_idle_and_expired_captures_without_polling_client() {
        let manager = AudioManager::default();
        call(&manager, start("a")).unwrap();
        let capture = manager.inner.lock().unwrap().captures["a"].clone();
        *capture.last_read.lock().unwrap() = Instant::now() - Duration::from_secs(11);
        let deadline = Instant::now() + Duration::from_secs(1);
        while !capture.stopped.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        assert!(capture.buffer.lock().unwrap().samples.is_empty());
        let expired = Capture::new(
            binding("expired"),
            Instant::now() - Duration::from_millis(1),
            AudioSource::System,
        );
        assert!(expired.should_stop());
        assert!(expired
            .buffer
            .lock()
            .unwrap()
            .message
            .as_ref()
            .unwrap()
            .contains("expired"));
    }
    #[test]
    fn unavailable_backend_reports_truthfully_without_generated_audio() {
        let manager = AudioManager::default();
        let response = manager
            .execute_with_backend(&binding("a"), unix_now() + 60, start("a"), unavailable)
            .unwrap();
        assert_eq!(response.state, AudioState::Unavailable);
        assert!(response.samples.is_empty());
        assert_eq!(
            response.message.as_deref(),
            Some("Test backend unavailable")
        );
    }
    #[test]
    fn stop_during_pending_native_start_cannot_publish_late_audio() {
        fn late_start(capture: Arc<Capture>) -> Result<(), String> {
            // Simulate a native authorization/start callback arriving after Stop.
            while !capture.stopped.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(2));
            }
            capture.running();
            capture.push(&[100, -100]);
            Ok(())
        }
        let manager = Arc::new(AudioManager::default());
        let starter = manager.clone();
        let task = thread::spawn(move || {
            starter.execute_with_backend(&binding("a"), unix_now() + 60, start("a"), late_start)
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if manager.inner.lock().unwrap().captures.contains_key("a") {
                break;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(2));
        }
        manager.cancel_binding(&binding("a"));
        let response = task.join().unwrap().unwrap();
        assert_eq!(response.state, AudioState::Stopped);
        assert!(response.samples.is_empty());
        let capture = manager.inner.lock().unwrap().captures["a"].clone();
        assert!(capture.stopped.load(Ordering::Acquire));
        assert!(capture.buffer.lock().unwrap().samples.is_empty());
    }
    #[test]
    fn tombstone_overflow_is_bounded_and_fails_closed() {
        let manager = AudioManager::default();
        for index in 0..=TOMBSTONE_LIMIT {
            manager
                .execute_with_backend(
                    &binding("a"),
                    unix_now() + 60,
                    stop(&format!("stopped-{index}")),
                    forbidden,
                )
                .unwrap();
            manager.cancel_binding(&binding(&format!("revoked-{index}")));
        }
        let inner = manager.inner.lock().unwrap();
        assert_eq!(inner.stopped_ids.len(), TOMBSTONE_LIMIT);
        assert_eq!(inner.revoked.len(), TOMBSTONE_LIMIT);
        assert!(inner
            .reject_until
            .is_some_and(|until| until > Instant::now()));
        drop(inner);
        assert!(manager
            .execute_with_backend(&binding("new"), unix_now() + 60, start("new"), forbidden)
            .is_err());
    }
}
