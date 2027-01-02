//! Safe admission boundary for screen sharing.
//!
//! It never requests operating-system privacy permission. Its narrowly scoped
//! native capture and input adapters run only after separate exact-grant/local-
//! consent admission, and communicate only through authenticated typed CTUN
//! frames.
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
    time::{Duration as StdDuration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::ctun::{
    CtunConnection, CtunError, DesktopInputEvent, DesktopPointerButton, DisplayDescriptor,
    GrantBinding, MediaFrame,
};

use crate::domain::{AccountId, Capability, DeviceId};

const MAX_DURATION_SECONDS: i64 = 3600;
const MAX_CAPTURE_WIDTH: u32 = 16_384;
const MAX_CAPTURE_HEIGHT: u32 = 16_384;
const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024 - 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopMode {
    ScreenShare,
    DesktopControl,
}
impl DesktopMode {
    pub fn capability(self) -> Capability {
        match self {
            Self::ScreenShare => Capability::ScreenShare,
            Self::DesktopControl => Capability::DesktopControl,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopSessionState {
    AwaitingLocalConsent,
    Streaming,
    Rejected,
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionState {
    Granted,
    Denied,
    Unsupported,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DesktopPrivacyStatus {
    pub platform: String,
    /// A read-only native screen-capture preflight. It never prompts.
    pub screen_capture: PermissionState,
    /// A read-only native input preflight. It never prompts and gates the
    /// fixed desktop-input adapter.
    pub accessibility_input: PermissionState,
    /// A conservative, read-only capability probe. No image bytes are read,
    /// stored, returned, or placed in the audit log.
    pub screenshot_probe: PermissionState,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DesktopSessionStatus {
    pub request_id: String,
    pub mode: DesktopMode,
    pub state: DesktopSessionState,
    pub controller_account_id: String,
    pub requested_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub path_state: String,
    pub rejection_reason: Option<String>,
}

#[derive(Clone, Debug)]
struct PendingSession {
    access_grant_id: String,
    account: AccountId,
    device: DeviceId,
    binding: Option<GrantBinding>,
    status: DesktopSessionStatus,
}

struct InputRateLimiter {
    window_started: Instant,
    count: u16,
    highest_sequence: Option<u64>,
    pointer_position: Option<(i32, i32)>,
    pressed_keys: Vec<u16>,
    pressed_buttons: Vec<DesktopPointerButton>,
    last_click: Option<(DesktopPointerButton, Instant, (i32, i32), u32)>,
}

impl Default for InputRateLimiter {
    fn default() -> Self {
        Self {
            window_started: Instant::now(),
            count: 0,
            highest_sequence: None,
            pointer_position: None,
            pressed_keys: Vec::new(),
            pressed_buttons: Vec::new(),
            last_click: None,
        }
    }
}

impl InputRateLimiter {
    fn admit(&mut self, event: DesktopInputEvent) -> Result<Option<(i32, i32)>, DesktopInputError> {
        if self.window_started.elapsed() >= StdDuration::from_secs(1) {
            self.window_started = Instant::now();
            self.count = 0;
        }
        let releasing = match event {
            DesktopInputEvent::Key {
                key_code,
                down: false,
                ..
            } => self.pressed_keys.contains(&key_code),
            DesktopInputEvent::PointerButton {
                button,
                down: false,
                ..
            } => self.pressed_buttons.contains(&button),
            _ => false,
        };
        if self.count >= 120 && !releasing {
            return Err(DesktopInputError::RateLimited);
        }
        if self
            .highest_sequence
            .is_some_and(|previous| event.sequence() <= previous)
        {
            return Err(DesktopInputError::Replay);
        }
        if matches!(event, DesktopInputEvent::PointerButton { .. })
            && self.pointer_position.is_none()
        {
            return Err(DesktopInputError::PointerPositionUnavailable);
        }
        if let DesktopInputEvent::PointerMove { x, y, .. } = event {
            self.pointer_position = Some((x, y));
        }
        self.count = self.count.saturating_add(1);
        self.highest_sequence = Some(event.sequence());
        Ok(self.pointer_position)
    }

    fn post(&mut self, event: DesktopInputEvent) -> Result<(), DesktopInputError> {
        let position = self.admit(event)?;
        let repeat = matches!(event, DesktopInputEvent::Key { key_code, down: true, .. } if self.pressed_keys.contains(&key_code));
        let mut click_count = 1;
        if let DesktopInputEvent::PointerButton { button, down, .. } = event {
            if let Some(point) = position {
                if let Some((previous, time, old_point, count)) = self.last_click {
                    if previous == button
                        && time.elapsed() < StdDuration::from_millis(500)
                        && (i64::from(point.0) - i64::from(old_point.0)).abs() <= 4
                        && (i64::from(point.1) - i64::from(old_point.1)).abs() <= 4
                    {
                        click_count = if down { (count + 1).min(3) } else { count };
                    }
                }
                if down {
                    self.last_click = Some((button, Instant::now(), point, click_count));
                }
            }
        }
        // Track before posting: a native error can occur after a partial application.
        match event {
            DesktopInputEvent::Key { key_code, down, .. }
                if down && !self.pressed_keys.contains(&key_code) =>
            {
                self.pressed_keys.push(key_code);
            }
            DesktopInputEvent::PointerButton { button, down, .. }
                if down && !self.pressed_buttons.contains(&button) =>
            {
                self.pressed_buttons.push(button);
            }
            _ => {}
        }
        let result = post_native_input(
            event,
            position,
            &self.pressed_buttons,
            &self.pressed_keys,
            repeat,
            click_count,
        );
        if result.is_ok() {
            match event {
                DesktopInputEvent::Key {
                    key_code,
                    down: false,
                    ..
                } => self.pressed_keys.retain(|key| *key != key_code),
                DesktopInputEvent::PointerButton {
                    button,
                    down: false,
                    ..
                } => self.pressed_buttons.retain(|held| *held != button),
                _ => {}
            }
        }
        result
    }

    fn release_pressed(&mut self) {
        // Releases are local cleanup, not remotely admitted input. They must not
        // depend on a live grant, a sequence window, or remaining rate budget.
        while let Some(key_code) = self.pressed_keys.pop() {
            let _ = post_native_input(
                DesktopInputEvent::Key {
                    sequence: 0,
                    key_code,
                    down: false,
                },
                self.pointer_position,
                &self.pressed_buttons,
                &self.pressed_keys,
                false,
                1,
            );
        }
        while let Some(button) = self.pressed_buttons.pop() {
            let _ = post_native_input(
                DesktopInputEvent::PointerButton {
                    sequence: 0,
                    button,
                    down: false,
                },
                self.pointer_position,
                &self.pressed_buttons,
                &self.pressed_keys,
                false,
                1,
            );
        }
    }
}

#[derive(Default)]
struct Inner {
    next_id: u64,
    sessions: HashMap<String, PendingSession>,
    input_rate_limits: HashMap<GrantBinding, InputRateLimiter>,
    bound_input: HashSet<GrantBinding>,
    capture_stops: HashMap<String, tokio::sync::watch::Sender<bool>>,
}

/// Tracks exact-grant consent, bounded input state, and capture admission.
#[derive(Default)]
pub struct DesktopControlGate {
    inner: Mutex<Inner>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DesktopDenial {
    #[error("desktop request is invalid")]
    InvalidRequest,
    #[error("desktop request was not found")]
    Missing,
    #[error("endpoint local consent is required")]
    LocalConsentRequired,
    #[error("desktop request is no longer pending")]
    NotPending,
    #[error(
        "desktop media transport is not configured; no screen share or remote control was opened"
    )]
    TransportUnavailable,
    #[error("screen sharing requires an available native capture adapter and permission")]
    CaptureUnavailable,
    #[error("only a screen-share request can open the media path")]
    WrongMode,
    #[error("desktop control requires an available native input adapter and permission")]
    InputUnavailable,
    #[error("desktop session is not linked to its exact CTUN grant")]
    BindingMismatch,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DesktopInputError {
    #[error("desktop input is unsupported on this platform")]
    Unsupported,
    #[error("native desktop-input permission is not granted")]
    PermissionDenied,
    #[error("desktop input session is not active")]
    NotActive,
    #[error("desktop input binding does not match the active grant")]
    BindingMismatch,
    #[error("desktop input sequence was replayed or reordered")]
    Replay,
    #[error("desktop input rate limit exceeded")]
    RateLimited,
    #[error("desktop pointer button requires a prior pointer move")]
    PointerPositionUnavailable,
    #[error("desktop input event was rejected by the native adapter")]
    InjectionFailed,
}

impl DesktopControlGate {
    pub fn request(
        &self,
        access_grant_id: String,
        account: AccountId,
        device: DeviceId,
        mode: DesktopMode,
        duration_seconds: i64,
    ) -> Result<DesktopSessionStatus, DesktopDenial> {
        if access_grant_id.trim().is_empty()
            || account.0.trim().is_empty()
            || device.0.trim().is_empty()
            || !(1..=MAX_DURATION_SECONDS).contains(&duration_seconds)
        {
            return Err(DesktopDenial::InvalidRequest);
        }
        let mut inner = self.inner.lock().map_err(|_| DesktopDenial::Missing)?;
        let id = format!("desktop-request-{}", inner.next_id);
        inner.next_id += 1;
        let requested_at = Utc::now();
        let status = DesktopSessionStatus {
            request_id: id.clone(),
            mode,
            state: DesktopSessionState::AwaitingLocalConsent,
            controller_account_id: account.0.clone(),
            requested_at,
            expires_at: requested_at + Duration::seconds(duration_seconds),
            path_state: "not_opened".into(),
            rejection_reason: None,
        };
        inner.sessions.insert(
            id,
            PendingSession {
                access_grant_id,
                account,
                device,
                binding: None,
                status: status.clone(),
            },
        );
        Ok(status)
    }

    /// Returns the exact durable-grant binding only while endpoint consent is
    /// pending. The caller must authorize that exact grant before rejection or
    /// transport admission; no fallback grant is ever considered.
    pub fn pending_binding(
        &self,
        request_id: &str,
        locally_confirmed: bool,
    ) -> Result<(String, AccountId, DeviceId, DesktopMode), DesktopDenial> {
        if !locally_confirmed {
            return Err(DesktopDenial::LocalConsentRequired);
        }
        let inner = self.inner.lock().map_err(|_| DesktopDenial::Missing)?;
        let session = inner
            .sessions
            .get(request_id)
            .ok_or(DesktopDenial::Missing)?;
        if session.status.state != DesktopSessionState::AwaitingLocalConsent
            || session.status.expires_at <= Utc::now()
        {
            return Err(DesktopDenial::NotPending);
        }
        Ok((
            session.access_grant_id.clone(),
            session.account.clone(),
            session.device.clone(),
            session.status.mode,
        ))
    }

    /// Marks a request as eligible for the real capture pump only after the
    /// outer Tauri boundary has re-authorized its exact durable grant. This
    /// routine never prompts. It checks the platform preflight immediately
    /// before capture admission, so a revoked Screen Recording permission
    /// cannot silently fall through to a synthetic frame.
    pub fn activate_screen_share(
        &self,
        request_id: &str,
        locally_confirmed: bool,
    ) -> Result<(String, AccountId, DeviceId), DesktopDenial> {
        if !locally_confirmed {
            return Err(DesktopDenial::LocalConsentRequired);
        }
        if privacy_status().screen_capture != PermissionState::Granted {
            return Err(DesktopDenial::CaptureUnavailable);
        }
        let mut inner = self.inner.lock().map_err(|_| DesktopDenial::Missing)?;
        let session = inner
            .sessions
            .get_mut(request_id)
            .ok_or(DesktopDenial::Missing)?;
        if session.status.state != DesktopSessionState::AwaitingLocalConsent
            || session.status.expires_at <= Utc::now()
        {
            return Err(DesktopDenial::NotPending);
        }
        if session.status.mode != DesktopMode::ScreenShare {
            return Err(DesktopDenial::WrongMode);
        }
        session.status.state = DesktopSessionState::Streaming;
        session.status.path_state = "ctun_media".into();
        session.status.rejection_reason = None;
        Ok((
            session.access_grant_id.clone(),
            session.account.clone(),
            session.device.clone(),
        ))
    }

    /// Activates only a macOS desktop-control path after the caller has
    /// authorized the exact durable grant and connected the exact CTUN binding.
    /// It is never a fallback: unsupported or untrusted systems are rejected.
    pub fn activate_desktop_control(
        &self,
        request_id: &str,
        locally_confirmed: bool,
        binding: GrantBinding,
    ) -> Result<(String, AccountId, DeviceId), DesktopDenial> {
        if !locally_confirmed {
            return Err(DesktopDenial::LocalConsentRequired);
        }
        if privacy_status().accessibility_input != PermissionState::Granted {
            return Err(DesktopDenial::InputUnavailable);
        }
        let mut inner = self.inner.lock().map_err(|_| DesktopDenial::Missing)?;
        let admitted = {
            let session = inner
                .sessions
                .get_mut(request_id)
                .ok_or(DesktopDenial::Missing)?;
            if session.status.state != DesktopSessionState::AwaitingLocalConsent
                || session.status.expires_at <= Utc::now()
                || session.access_grant_id != binding.access_grant_id
            {
                return Err(DesktopDenial::NotPending);
            }
            if session.status.mode != DesktopMode::DesktopControl {
                return Err(DesktopDenial::WrongMode);
            }
            session.binding = Some(binding.clone());
            session.status.state = DesktopSessionState::Streaming;
            session.status.path_state = "ctun_desktop_input".into();
            session.status.rejection_reason = None;
            (
                session.access_grant_id.clone(),
                session.account.clone(),
                session.device.clone(),
            )
        };
        inner.input_rate_limits.entry(binding).or_default();
        Ok(admitted)
    }

    /// Installs an endpoint-owned capture cancellation channel. The channel is
    /// never exposed to the WebView and is signaled by every local stop or
    /// durable-grant revocation path.
    pub fn install_capture_stop(
        &self,
        request_id: &str,
        stop: tokio::sync::watch::Sender<bool>,
    ) -> Result<(), DesktopDenial> {
        let mut inner = self.inner.lock().map_err(|_| DesktopDenial::Missing)?;
        let session = inner
            .sessions
            .get(request_id)
            .ok_or(DesktopDenial::Missing)?;
        if session.status.state != DesktopSessionState::Streaming
            || session.status.mode != DesktopMode::ScreenShare
        {
            return Err(DesktopDenial::NotPending);
        }
        if let Some(previous) = inner.capture_stops.insert(request_id.to_owned(), stop) {
            let _ = previous.send(true);
        }
        Ok(())
    }

    pub fn remove_capture_stop(&self, request_id: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.capture_stops.remove(request_id);
        }
    }

    /// Returns the exact live CTUN binding for an active session so the native
    /// endpoint can close that peer during an explicit local stop.
    pub fn active_binding(&self, request_id: &str) -> Option<GrantBinding> {
        let inner = self.inner.lock().ok()?;
        let session = inner.sessions.get(request_id)?;
        (session.status.state == DesktopSessionState::Streaming
            && session.status.expires_at > Utc::now())
        .then(|| session.binding.clone())?
    }

    /// Links a screen-share request to an exact CTUN media binding before the
    /// capture pump starts. This does not admit input control.
    pub fn link_screen_share_binding(
        &self,
        request_id: &str,
        binding: GrantBinding,
    ) -> Result<(), DesktopDenial> {
        let mut inner = self.inner.lock().map_err(|_| DesktopDenial::Missing)?;
        let session = inner
            .sessions
            .get_mut(request_id)
            .ok_or(DesktopDenial::Missing)?;
        if session.status.state != DesktopSessionState::Streaming
            || session.status.mode != DesktopMode::ScreenShare
            || session.access_grant_id != binding.access_grant_id
        {
            return Err(DesktopDenial::BindingMismatch);
        }
        session.binding = Some(binding);
        Ok(())
    }

    /// Rejects instead of faking a session when no reviewed desktop transport
    /// is linked. The returned state records controller, duration and path.
    pub fn reject_transport(
        &self,
        request_id: &str,
    ) -> Result<DesktopSessionStatus, DesktopDenial> {
        let mut inner = self.inner.lock().map_err(|_| DesktopDenial::Missing)?;
        let session = inner
            .sessions
            .get_mut(request_id)
            .ok_or(DesktopDenial::Missing)?;
        if !matches!(
            session.status.state,
            DesktopSessionState::AwaitingLocalConsent | DesktopSessionState::Streaming
        ) {
            return Err(DesktopDenial::NotPending);
        }
        session.status.state = DesktopSessionState::Rejected;
        session.status.path_state = "not_opened".into();
        session.status.rejection_reason = Some(DesktopDenial::TransportUnavailable.to_string());
        let status = session.status.clone();
        let binding = session.binding.take();
        if let Some(binding) = binding {
            if let Some(mut input) = inner.input_rate_limits.remove(&binding) {
                input.release_pressed();
            }
            inner.bound_input.remove(&binding);
        }
        if let Some(stop) = inner.capture_stops.remove(request_id) {
            let _ = stop.send(true);
        }
        Ok(status)
    }

    pub fn cancel(&self, request_id: &str) -> Result<DesktopSessionStatus, DesktopDenial> {
        let mut inner = self.inner.lock().map_err(|_| DesktopDenial::Missing)?;
        let (status, binding) = {
            let session = inner
                .sessions
                .get_mut(request_id)
                .ok_or(DesktopDenial::Missing)?;
            if matches!(session.status.state, DesktopSessionState::Cancelled) {
                return Err(DesktopDenial::NotPending);
            }
            session.status.state = DesktopSessionState::Cancelled;
            session.status.path_state = "not_opened".into();
            session.status.rejection_reason = Some("Stopped locally".into());
            (session.status.clone(), session.binding.take())
        };
        if let Some(binding) = binding {
            if let Some(mut input) = inner.input_rate_limits.remove(&binding) {
                input.release_pressed();
            }
            inner.bound_input.remove(&binding);
        }
        if let Some(stop) = inner.capture_stops.remove(request_id) {
            let _ = stop.send(true);
        }
        Ok(status)
    }

    /// Cancels all retained consent or media admissions before an endpoint
    /// lifecycle boundary discards its identity or ownership relationship.
    pub fn cancel_all(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            for session in inner.sessions.values_mut() {
                if !matches!(
                    session.status.state,
                    DesktopSessionState::Cancelled | DesktopSessionState::Rejected
                ) {
                    session.status.state = DesktopSessionState::Cancelled;
                    session.status.path_state = "not_opened".into();
                    session.status.rejection_reason =
                        Some("Stopped by endpoint lifecycle cleanup".into());
                    session.binding = None;
                }
            }
            for input in inner.input_rate_limits.values_mut() {
                input.release_pressed();
            }
            inner.input_rate_limits.clear();
            inner.bound_input.clear();
            for (_, stop) in inner.capture_stops.drain() {
                let _ = stop.send(true);
            }
        }
    }

    /// Cancels only admissions derived from a durable access grant. Callers
    /// close their associated CTUN connection separately, so no capture or
    /// input loop can survive grant revocation.
    pub fn cancel_access_grant(&self, access_grant_id: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            let bindings: Vec<GrantBinding> = inner
                .sessions
                .values_mut()
                .filter_map(|session| {
                    if session.access_grant_id == access_grant_id
                        && !matches!(
                            session.status.state,
                            DesktopSessionState::Cancelled | DesktopSessionState::Rejected
                        )
                    {
                        session.status.state = DesktopSessionState::Cancelled;
                        session.status.path_state = "not_opened".into();
                        session.status.rejection_reason = Some("Access grant revoked".into());
                        session.binding.take()
                    } else {
                        None
                    }
                })
                .collect();
            for binding in bindings {
                if let Some(mut input) = inner.input_rate_limits.remove(&binding) {
                    input.release_pressed();
                }
                inner.bound_input.remove(&binding);
            }
            let direct_bindings: Vec<_> = inner
                .input_rate_limits
                .keys()
                .filter(|binding| binding.access_grant_id == access_grant_id)
                .cloned()
                .collect();
            for binding in direct_bindings {
                if let Some(mut input) = inner.input_rate_limits.remove(&binding) {
                    input.release_pressed();
                }
                inner.bound_input.remove(&binding);
            }
            let capture_ids: Vec<String> = inner
                .sessions
                .iter()
                .filter_map(|(request_id, session)| {
                    (session.access_grant_id == access_grant_id).then_some(request_id.clone())
                })
                .collect();
            for request_id in capture_ids {
                if let Some(stop) = inner.capture_stops.remove(&request_id) {
                    let _ = stop.send(true);
                }
            }
        }
    }

    /// Installs the endpoint-side rate limiter for a direct desktop-control
    /// offer after the offer itself has been authenticated and scoped.
    pub fn allow_bound_input(&self, binding: GrantBinding) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.input_rate_limits.entry(binding.clone()).or_default();
            inner.bound_input.insert(binding);
        }
    }

    pub fn revoke_bound_input(&self, binding: &GrantBinding) {
        if let Ok(mut inner) = self.inner.lock() {
            if let Some(mut input) = inner.input_rate_limits.remove(binding) {
                input.release_pressed();
            }
            inner.bound_input.remove(binding);
        }
    }

    /// Release held input after a keyboard/mouse permission reduction while
    /// preserving the binding's monotonic sequence and rate window.
    pub fn release_bound_input(&self, binding: &GrantBinding) {
        if let Ok(mut inner) = self.inner.lock() {
            if let Some(input) = inner.input_rate_limits.get_mut(binding) {
                input.release_pressed();
            }
        }
    }

    pub fn receive_bound_input(
        &self,
        binding: &GrantBinding,
        event: DesktopInputEvent,
    ) -> Result<(), DesktopInputError> {
        if privacy_status().accessibility_input != PermissionState::Granted {
            self.release_bound_input(binding);
            return Err(DesktopInputError::PermissionDenied);
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| DesktopInputError::NotActive)?;
        if !inner.bound_input.contains(binding) {
            return Err(DesktopInputError::BindingMismatch);
        }
        inner
            .input_rate_limits
            .get_mut(binding)
            .ok_or(DesktopInputError::NotActive)?
            .post(event)
    }

    pub fn status(&self, request_id: &str) -> Result<DesktopSessionStatus, DesktopDenial> {
        let mut inner = self.inner.lock().map_err(|_| DesktopDenial::Missing)?;
        let expired = {
            let session = inner
                .sessions
                .get_mut(request_id)
                .ok_or(DesktopDenial::Missing)?;
            // A status read is also a cleanup boundary. Never continue
            // presenting an expired media stream as live or leave it eligible
            // for new frames.
            let expired = session.status.state == DesktopSessionState::Streaming
                && session.status.expires_at <= Utc::now();
            if expired {
                session.status.state = DesktopSessionState::Cancelled;
                session.status.path_state = "not_opened".into();
                session.status.rejection_reason =
                    Some("Screen-share session expired locally".into());
            }
            (expired, session.status.clone())
        };
        if expired.0 {
            if let Some(binding) = inner
                .sessions
                .get_mut(request_id)
                .and_then(|session| session.binding.take())
            {
                if let Some(mut input) = inner.input_rate_limits.remove(&binding) {
                    input.release_pressed();
                }
                inner.bound_input.remove(&binding);
            }
            if let Some(stop) = inner.capture_stops.remove(request_id) {
                let _ = stop.send(true);
            }
        }
        Ok(expired.1)
    }

    fn streaming_access_grant(&self, request_id: &str) -> Result<String, DesktopDenial> {
        let inner = self.inner.lock().map_err(|_| DesktopDenial::Missing)?;
        let session = inner
            .sessions
            .get(request_id)
            .ok_or(DesktopDenial::Missing)?;
        if session.status.state != DesktopSessionState::Streaming
            || session.status.expires_at <= Utc::now()
            || session.status.mode != DesktopMode::ScreenShare
        {
            return Err(DesktopDenial::NotPending);
        }
        Ok(session.access_grant_id.clone())
    }

    /// Accepts a single endpoint-authenticated typed event. The exact
    /// desktop-control session, grant binding, monotonic sequence, and
    /// per-binding rate limit are rechecked immediately before native posting.
    /// It has no webview command and no arbitrary-payload entry point.
    pub fn receive_desktop_input(
        &self,
        binding: &GrantBinding,
        event: DesktopInputEvent,
    ) -> Result<(), DesktopInputError> {
        if privacy_status().accessibility_input != PermissionState::Granted {
            self.release_bound_input(binding);
            return Err(DesktopInputError::PermissionDenied);
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| DesktopInputError::NotActive)?;
        let active = inner.sessions.values().any(|session| {
            session.status.state == DesktopSessionState::Streaming
                && session.status.mode == DesktopMode::DesktopControl
                && session.status.expires_at > Utc::now()
                && session.binding.as_ref() == Some(binding)
        });
        if !active {
            if let Some(mut input) = inner.input_rate_limits.remove(binding) {
                input.release_pressed();
            }
            return Err(DesktopInputError::BindingMismatch);
        }
        inner
            .input_rate_limits
            .get_mut(binding)
            .ok_or(DesktopInputError::NotActive)?
            .post(event)
    }
}

/// A frame copied from the platform-native system capture API. This type intentionally
/// has no Serialize implementation: pixels cannot cross the webview or enter
/// the audit trail.
#[derive(Clone)]
pub struct CapturedScreenFrame {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub pixels: Vec<u8>,
}

impl std::fmt::Debug for CapturedScreenFrame {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output
            .debug_struct("CapturedScreenFrame")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("stride", &self.stride)
            .field("pixels_len", &self.pixels.len())
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ScreenCaptureError {
    #[error("screen-share session is not active: {0}")]
    Gate(#[from] DesktopDenial),
    #[error("screen capture is unsupported on this platform")]
    Unsupported,
    #[error("native screen-capture permission is not granted")]
    PermissionDenied,
    #[error("the native platform did not return a readable display image")]
    Unavailable,
    #[error("the native platform returned an invalid display image")]
    InvalidImage,
    #[error("CTUN binding does not match the active screen-share grant")]
    BindingMismatch,
    #[error("CTUN media send failed: {0}")]
    Ctun(#[from] CtunError),
}

/// Returns only bounded display geometry. Native display identifiers and
/// names never cross the CTUN/WebView boundary.
pub fn enumerate_displays() -> Result<Vec<DisplayDescriptor>, ScreenCaptureError> {
    #[cfg(target_os = "macos")]
    unsafe {
        let displays = macos_display_ids()?;
        let mut result = Vec::with_capacity(displays.len());
        for (index, display) in displays.into_iter().enumerate() {
            let width = CGDisplayPixelsWide(display) as u32;
            let height = CGDisplayPixelsHigh(display) as u32;
            validate_source_geometry(width, height, (width as usize).saturating_mul(4))?;
            let bounds = CGDisplayBounds(display);
            result.push(DisplayDescriptor {
                index: index as u32,
                width,
                height,
                origin_x: bounds.origin.x.round() as i32,
                origin_y: bounds.origin.y.round() as i32,
                input_width: bounds.size.width.round() as u32,
                input_height: bounds.size.height.round() as u32,
                primary: index == 0,
            });
        }
        if result.is_empty() {
            Err(ScreenCaptureError::Unavailable)
        } else {
            Ok(result)
        }
    }
    #[cfg(target_os = "windows")]
    {
        windows_displays().map(|displays| {
            displays
                .into_iter()
                .enumerate()
                .map(|(index, display)| DisplayDescriptor {
                    index: index as u32,
                    width: display.right.saturating_sub(display.left) as u32,
                    height: display.bottom.saturating_sub(display.top) as u32,
                    origin_x: display.left,
                    origin_y: display.top,
                    input_width: display.right.saturating_sub(display.left) as u32,
                    input_height: display.bottom.saturating_sub(display.top) as u32,
                    primary: display.primary,
                })
                .collect()
        })
    }
    #[cfg(target_os = "linux")]
    {
        linux_display_descriptors()
    }
    #[cfg(target_os = "android")]
    {
        // Report Android's full physical display coordinate space so remote clicks
        // map 1:1 to AccessibilityService screen coordinates.
        let metrics = crate::android_remote_control::display_metrics();
        validate_source_geometry(metrics.width, metrics.height, metrics.width as usize * 4)?;
        Ok(vec![DisplayDescriptor {
            index: 0,
            width: metrics.width,
            height: metrics.height,
            origin_x: 0,
            origin_y: 0,
            input_width: metrics.width,
            input_height: metrics.height,
            primary: true,
        }])
    }
    #[cfg(target_os = "ios")]
    {
        let (width, height) = crate::native_video::ios::size().ok_or(ScreenCaptureError::PermissionDenied)?;
        Ok(vec![DisplayDescriptor {
            index: 0, width, height, origin_x: 0, origin_y: 0,
            input_width: width, input_height: height, primary: true,
        }])
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "windows",
        target_os = "linux",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        Err(ScreenCaptureError::Unsupported)
    }
}

/// Captures exactly one main-display frame using a platform-native adapter. No
/// permission request API is called and no placeholder image is generated.
pub fn capture_main_display_frame() -> Result<CapturedScreenFrame, ScreenCaptureError> {
    capture_display_frame(0)
}

/// Captures one endpoint-local display by deterministic ordinal. Ordinal zero
/// is always the primary display on macOS; other platforms currently expose
/// their native primary display only and reject non-zero ordinals.
pub fn capture_display_frame(
    display_index: u32,
) -> Result<CapturedScreenFrame, ScreenCaptureError> {
    #[cfg(target_os = "macos")]
    unsafe {
        if !CGPreflightScreenCaptureAccess() {
            return Err(ScreenCaptureError::PermissionDenied);
        }
        let active = macos_display_ids()?;
        if display_index as usize >= active.len() {
            return Err(ScreenCaptureError::Unavailable);
        }
        let image = CGDisplayCreateImage(active[display_index as usize]);
        if image.is_null() {
            return Err(ScreenCaptureError::Unavailable);
        }
        let width = CGImageGetWidth(image);
        let height = CGImageGetHeight(image);
        let stride = CGImageGetBytesPerRow(image);
        validate_source_geometry(width as u32, height as u32, stride)
            .inspect_err(|_| CFRelease(image))?;
        let provider = CGImageGetDataProvider(image);
        if width == 0 || height == 0 || stride < width.saturating_mul(4) || provider.is_null() {
            CFRelease(image);
            return Err(ScreenCaptureError::InvalidImage);
        }
        let data = CGDataProviderCopyData(provider);
        if data.is_null() {
            CFRelease(image);
            return Err(ScreenCaptureError::Unavailable);
        }
        let expected = stride
            .checked_mul(height)
            .ok_or(ScreenCaptureError::InvalidImage)?;
        let length = CFDataGetLength(data);
        let pointer = CFDataGetBytePtr(data);
        if length < 0 || (length as usize) < expected || pointer.is_null() {
            CFRelease(data);
            CFRelease(image);
            return Err(ScreenCaptureError::InvalidImage);
        }
        let captured = bounded_bgra_frame(
            width as u32,
            height as u32,
            stride,
            std::slice::from_raw_parts(pointer, expected),
        );
        CFRelease(data);
        CFRelease(image);
        captured
    }
    #[cfg(target_os = "windows")]
    {
        capture_windows_display(display_index)
    }
    #[cfg(target_os = "linux")]
    {
        capture_linux_display(display_index)
    }
    #[cfg(target_os = "android")]
    {
        if display_index != 0 {
            return Err(ScreenCaptureError::Unavailable);
        }
        crate::android_remote_control::capture_latest_frame(StdDuration::from_millis(800))
    }
    #[cfg(target_os = "ios")]
    {
        if display_index != 0 { return Err(ScreenCaptureError::Unavailable); }
        crate::native_video::ios::frame()
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "windows",
        target_os = "linux",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        Err(ScreenCaptureError::Unsupported)
    }
}

#[cfg(target_os = "macos")]
unsafe fn macos_display_ids() -> Result<Vec<u32>, ScreenCaptureError> {
    let mut displays = [0_u32; 32];
    let mut display_count = 0_u32;
    if CGGetActiveDisplayList(32, displays.as_mut_ptr(), &mut display_count) != 0
        || display_count == 0
    {
        return Err(ScreenCaptureError::Unavailable);
    }
    let mut active = displays[..display_count as usize].to_vec();
    active.sort_by_key(|display| (!CGDisplayIsMain(*display), *display));
    Ok(active)
}

#[cfg(target_os = "linux")]
fn capture_linux_display(display_index: u32) -> Result<CapturedScreenFrame, ScreenCaptureError> {
    use x11::{xinerama, xlib};
    unsafe {
        let display = xlib::XOpenDisplay(std::ptr::null());
        if display.is_null() {
            return Err(ScreenCaptureError::PermissionDenied);
        }
        let screen = xlib::XDefaultScreen(display);
        let mut monitor_count = 0;
        let monitors = if xinerama::XineramaIsActive(display) != 0 {
            xinerama::XineramaQueryScreens(display, &mut monitor_count)
        } else {
            std::ptr::null_mut()
        };
        let (x, y, width, height) = if !monitors.is_null() && monitor_count > 0 {
            if display_index >= monitor_count as u32 {
                xlib::XFree(monitors as *mut _);
                xlib::XCloseDisplay(display);
                return Err(ScreenCaptureError::Unavailable);
            }
            let monitor = *monitors.add(display_index as usize);
            xlib::XFree(monitors as *mut _);
            (
                i64::from(monitor.x_org),
                i64::from(monitor.y_org),
                i64::from(monitor.width),
                i64::from(monitor.height),
            )
        } else {
            if display_index != 0 {
                xlib::XCloseDisplay(display);
                return Err(ScreenCaptureError::Unsupported);
            }
            (
                0,
                0,
                i64::from(xlib::XDisplayWidth(display, screen)),
                i64::from(xlib::XDisplayHeight(display, screen)),
            )
        };
        if width <= 0
            || height <= 0
            || width > i64::from(MAX_CAPTURE_WIDTH)
            || height > i64::from(MAX_CAPTURE_HEIGHT)
            || validate_source_geometry(width as u32, height as u32, (width as usize) * 4).is_err()
        {
            xlib::XCloseDisplay(display);
            return Err(ScreenCaptureError::InvalidImage);
        }
        let root = xlib::XRootWindow(display, screen);
        let image = xlib::XGetImage(
            display,
            root,
            x as i32,
            y as i32,
            width as u32,
            height as u32,
            xlib::XAllPlanes(),
            xlib::ZPixmap,
        );
        if image.is_null() {
            xlib::XCloseDisplay(display);
            return Err(ScreenCaptureError::Unavailable);
        }
        let bytes_per_pixel = ((*image).bits_per_pixel / 8) as usize;
        let stride = (*image).bytes_per_line as usize;
        let expected = stride
            .checked_mul(height as usize)
            .ok_or(ScreenCaptureError::InvalidImage)?;
        let data = (*image).data as *const u8;
        if width <= 0
            || height <= 0
            || bytes_per_pixel != 4
            || stride < (width as usize).saturating_mul(bytes_per_pixel)
            || data.is_null()
            || validate_source_geometry(width as u32, height as u32, stride).is_err()
        {
            xlib::XDestroyImage(image);
            xlib::XCloseDisplay(display);
            return Err(ScreenCaptureError::InvalidImage);
        }
        let captured = bounded_bgra_frame(
            width as u32,
            height as u32,
            stride,
            std::slice::from_raw_parts(data, expected),
        );
        xlib::XDestroyImage(image);
        xlib::XCloseDisplay(display);
        captured
    }
}

#[cfg(target_os = "linux")]
fn linux_display_descriptors() -> Result<Vec<DisplayDescriptor>, ScreenCaptureError> {
    use x11::{xinerama, xlib};
    unsafe {
        let display = xlib::XOpenDisplay(std::ptr::null());
        if display.is_null() {
            return Err(ScreenCaptureError::PermissionDenied);
        }
        let mut count = 0;
        let screens = if xinerama::XineramaIsActive(display) != 0 {
            xinerama::XineramaQueryScreens(display, &mut count)
        } else {
            std::ptr::null_mut()
        };
        let result = if !screens.is_null() && count > 0 {
            let values = (0..count as usize)
                .map(|index| {
                    let screen = *screens.add(index);
                    DisplayDescriptor {
                        index: index as u32,
                        width: screen.width as u32,
                        height: screen.height as u32,
                        origin_x: i32::from(screen.x_org),
                        origin_y: i32::from(screen.y_org),
                        input_width: screen.width as u32,
                        input_height: screen.height as u32,
                        primary: index == 0,
                    }
                })
                .collect();
            xlib::XFree(screens as *mut _);
            values
        } else {
            let screen = xlib::XDefaultScreen(display);
            let width = xlib::XDisplayWidth(display, screen);
            let height = xlib::XDisplayHeight(display, screen);
            if width <= 0 || height <= 0 {
                xlib::XCloseDisplay(display);
                return Err(ScreenCaptureError::Unavailable);
            }
            vec![DisplayDescriptor {
                index: 0,
                width: width as u32,
                height: height as u32,
                origin_x: 0,
                origin_y: 0,
                input_width: width as u32,
                input_height: height as u32,
                primary: true,
            }]
        };
        xlib::XCloseDisplay(display);
        for screen in &result {
            validate_source_geometry(screen.width, screen.height, screen.width as usize * 4)?;
        }
        Ok(result)
    }
}

/// Windows 显示器统一描述（兼容 DXGI Output 与 GDI Monitor 两种枚举来源）。
#[cfg(any(target_os = "windows", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct WindowsDisplayInfo {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    primary: bool,
    device_name: String,
}

#[cfg(any(target_os = "windows", test))]
impl WindowsDisplayInfo {
    fn has_valid_bounds(&self) -> bool {
        self.right > self.left && self.bottom > self.top
    }

    fn same_target(&self, other: &Self) -> bool {
        let name_match = !self.device_name.is_empty()
            && !other.device_name.is_empty()
            && self.device_name.eq_ignore_ascii_case(&other.device_name);
        let rect_match = self.left == other.left
            && self.top == other.top
            && self.right == other.right
            && self.bottom == other.bottom;
        name_match || rect_match
    }
}

/// 合并 DXGI 附着输出与 GDI 显示器枚举结果：
/// - 优先保留 DXGI 输出（覆盖 IddCx 虚拟/扩展屏及多 GPU 适配器），并从匹配的 GDI 记录继承 `primary` 与规范设备名；
/// - 补入 DXGI 未枚举到的 GDI 显示器，按主屏优先与坐标顺序稳定排序，确保至少有一块主屏标识。
#[cfg(any(target_os = "windows", test))]
fn merge_windows_displays(
    dxgi: Vec<WindowsDisplayInfo>,
    gdi: Vec<WindowsDisplayInfo>,
) -> Vec<WindowsDisplayInfo> {
    let mut merged: Vec<WindowsDisplayInfo> = Vec::new();
    for mut item in dxgi.into_iter().filter(WindowsDisplayInfo::has_valid_bounds) {
        if let Some(matched) = gdi
            .iter()
            .filter(|g| g.has_valid_bounds())
            .find(|g| item.same_target(g))
        {
            item.primary = item.primary || matched.primary;
            if item.device_name.is_empty() {
                item.device_name = matched.device_name.clone();
            }
        } else if item.left == 0 && item.top == 0 {
            item.primary = true;
        }
        if !merged.iter().any(|existing| existing.same_target(&item)) {
            merged.push(item);
        }
    }
    for item in gdi.into_iter().filter(WindowsDisplayInfo::has_valid_bounds) {
        if !merged.iter().any(|existing| existing.same_target(&item)) {
            merged.push(item);
        }
    }
    merged.sort_by(|a, b| {
        (!a.primary)
            .cmp(&(!b.primary))
            .then_with(|| a.top.cmp(&b.top))
            .then_with(|| a.left.cmp(&b.left))
            .then_with(|| a.device_name.cmp(&b.device_name))
    });
    if !merged.is_empty() && !merged.iter().any(|item| item.primary) {
        merged[0].primary = true;
    }
    merged
}

/// 采样检测捕获到的 BGRA 帧是否全黑（忽略 Alpha 通道，因 GDI 捕获通常将 Alpha 置 0）。
/// 用于在虚拟扩展屏或 DirectFlip 场景下识别无效黑帧并触发替代链路兜底。
#[cfg(any(target_os = "windows", test))]
fn is_frame_all_black(frame: &CapturedScreenFrame) -> bool {
    if frame.width == 0 || frame.height == 0 {
        return true;
    }
    let stride = frame.stride as usize;
    let required = (frame.height as usize - 1)
        .saturating_mul(stride)
        .saturating_add(frame.width as usize * 4);
    if stride < frame.width as usize * 4 || frame.pixels.len() < required {
        return true;
    }
    let step_y = (frame.height as usize / 16).max(1);
    let step_x = (frame.width as usize / 16).max(1);
    for y in (0..frame.height as usize).step_by(step_y) {
        let row = &frame.pixels[y * stride..];
        for x in (0..frame.width as usize).step_by(step_x) {
            let offset = x * 4;
            if row[offset] != 0 || row[offset + 1] != 0 || row[offset + 2] != 0 {
                return false;
            }
        }
    }
    true
}

#[cfg(target_os = "windows")]
unsafe extern "system" fn collect_windows_monitor(
    monitor: windows_sys::Win32::Graphics::Gdi::HMONITOR,
    _: windows_sys::Win32::Graphics::Gdi::HDC,
    _: *mut windows_sys::Win32::Foundation::RECT,
    data: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::BOOL {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Graphics::Gdi::{GetMonitorInfoW, MONITORINFOEXW};
    use windows_sys::Win32::UI::WindowsAndMessaging::MONITORINFOF_PRIMARY;
    let monitors = &mut *(data as *mut Vec<WindowsDisplayInfo>);
    let mut info: MONITORINFOEXW = zeroed();
    info.monitorInfo.cbSize = size_of::<MONITORINFOEXW>() as u32;
    if GetMonitorInfoW(monitor, &mut info.monitorInfo as *mut _) != 0 {
        let name_len = info
            .szDevice
            .iter()
            .position(|&ch| ch == 0)
            .unwrap_or(info.szDevice.len());
        let device_name = String::from_utf16_lossy(&info.szDevice[..name_len]);
        monitors.push(WindowsDisplayInfo {
            left: info.monitorInfo.rcMonitor.left,
            top: info.monitorInfo.rcMonitor.top,
            right: info.monitorInfo.rcMonitor.right,
            bottom: info.monitorInfo.rcMonitor.bottom,
            primary: (info.monitorInfo.dwFlags & MONITORINFOF_PRIMARY) != 0,
            device_name,
        });
    }
    1
}

#[cfg(target_os = "windows")]
fn windows_gdi_displays() -> Vec<WindowsDisplayInfo> {
    use windows_sys::Win32::Graphics::Gdi::EnumDisplayMonitors;
    let mut monitors: Vec<WindowsDisplayInfo> = Vec::new();
    let result = unsafe {
        EnumDisplayMonitors(
            0,
            std::ptr::null(),
            Some(collect_windows_monitor),
            (&mut monitors as *mut Vec<WindowsDisplayInfo>) as isize,
        )
    };
    if result == 0 {
        Vec::new()
    } else {
        monitors
    }
}

/// 在专用线程上启用 Per-Monitor DPI Awareness v2（若系统支持），
/// 防止高 DPI 或虚拟显示器场景下 GDI/DXGI 返回缩放后的截断坐标。
#[cfg(target_os = "windows")]
unsafe fn enable_thread_per_monitor_dpi_awareness() {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    let module_name: Vec<u16> = "user32.dll\0".encode_utf16().collect();
    let hmod = GetModuleHandleW(module_name.as_ptr());
    if hmod != 0 {
        if let Some(addr) = GetProcAddress(hmod, b"SetThreadDpiAwarenessContext\0".as_ptr()) {
            let set_ctx: unsafe extern "system" fn(isize) -> isize = std::mem::transmute(addr);
            // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
            let _ = set_ctx(-4_isize);
        }
    }
}

/// DXGI/D3D11 专用线程宿主：保持所有 COM/DXGI 接口在同一 MTA 线程内串行访问，
/// 兼顾静态桌面缓存帧（避免 `DXGI_ERROR_WAIT_TIMEOUT` 导致黑屏）与驱动重启恢复。
#[cfg(target_os = "windows")]
mod win_dxgi {
    use super::{
        bounded_bgra_frame, enable_thread_per_monitor_dpi_awareness, is_frame_all_black,
        merge_windows_displays, windows_gdi_displays, CapturedScreenFrame, ScreenCaptureError,
        WindowsDisplayInfo,
    };
    use std::sync::{mpsc, Mutex, OnceLock};
    use std::time::{Duration as StdDuration, Instant};
    use windows::core::Interface;
    use windows::Win32::Foundation::HMODULE;
    use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
    use windows::Win32::Graphics::Direct3D11::{
        D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Resource, ID3D11Texture2D,
        D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE,
        D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
    };
    use windows::Win32::Graphics::Dxgi::Common::{
        DXGI_FORMAT, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_MODE_ROTATION_ROTATE180,
        DXGI_MODE_ROTATION_ROTATE270, DXGI_MODE_ROTATION_ROTATE90,
    };
    use windows::Win32::Graphics::Dxgi::{
        CreateDXGIFactory1, IDXGIAdapter1, IDXGIFactory1, IDXGIOutput, IDXGIOutput1,
        IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_NOT_FOUND,
        DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
    };
    use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};

    enum WorkerCmd {
        ReleaseOutput(u32, mpsc::Sender<()>),
        Enumerate(mpsc::Sender<Result<Vec<WindowsDisplayInfo>, ScreenCaptureError>>),
        Capture {
            display_index: u32,
            gdi_only: bool,
            reply: mpsc::Sender<Result<CapturedScreenFrame, ScreenCaptureError>>,
        },
    }

    struct DxgiSession {
        target: WindowsDisplayInfo,
        device: ID3D11Device,
        context: ID3D11DeviceContext,
        duplication: IDXGIOutputDuplication,
        // Cache output rotation on session creation to avoid per-frame DXGI factory enumeration.
        rotation: windows::Win32::Graphics::Dxgi::Common::DXGI_MODE_ROTATION,
        staging: Option<ID3D11Texture2D>,
        staging_desc: Option<(u32, u32, DXGI_FORMAT)>,
        last_frame: Option<CapturedScreenFrame>,
    }

    struct FrameReleaseGuard<'a>(&'a IDXGIOutputDuplication);
    impl Drop for FrameReleaseGuard<'_> {
        fn drop(&mut self) {
            unsafe {
                let _ = self.0.ReleaseFrame();
            }
        }
    }

    fn utf16_z_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn collect_dxgi_displays() -> Vec<WindowsDisplayInfo> {
        let mut out = Vec::new();
        let factory: IDXGIFactory1 = match unsafe { CreateDXGIFactory1() } {
            Ok(f) => f,
            Err(_) => return out,
        };
        let mut adapter_idx = 0_u32;
        while let Ok(adapter) = unsafe { factory.EnumAdapters1(adapter_idx) } {
            adapter_idx += 1;
            let mut output_idx = 0_u32;
            while let Ok(output) = unsafe { adapter.EnumOutputs(output_idx) } {
                output_idx += 1;
                let Ok(desc) = (unsafe { output.GetDesc() }) else {
                    continue;
                };
                if !desc.AttachedToDesktop.as_bool() {
                    continue;
                }
                let info = WindowsDisplayInfo {
                    left: desc.DesktopCoordinates.left,
                    top: desc.DesktopCoordinates.top,
                    right: desc.DesktopCoordinates.right,
                    bottom: desc.DesktopCoordinates.bottom,
                    primary: false,
                    device_name: utf16_z_to_string(&desc.DeviceName),
                };
                if info.has_valid_bounds() {
                    out.push(info);
                }
            }
        }
        out
    }

    fn enumerate_merged() -> Result<Vec<WindowsDisplayInfo>, ScreenCaptureError> {
        let dxgi = collect_dxgi_displays();
        let gdi = windows_gdi_displays();
        let merged = merge_windows_displays(dxgi, gdi);
        if merged.is_empty() {
            Err(ScreenCaptureError::Unavailable)
        } else {
            Ok(merged)
        }
    }

    // The native NVENC path uses DXGI outputs on adapter zero. Never
    // substitute a merged GDI index (it may point to a different monitor).
    pub(crate) fn stream_output(index: u32) -> Option<(u32, u16, u16)> {
        let displays = enumerate().ok()?;
        let target = displays.get(index as usize)?;
        let factory: IDXGIFactory1 = unsafe { CreateDXGIFactory1() }.ok()?;
        let adapter = unsafe { factory.EnumAdapters1(0) }.ok()?;
        for idx in 0..256 {
            let output = unsafe { adapter.EnumOutputs(idx) }.ok()?;
            let desc = unsafe { output.GetDesc() }.ok()?;
            let rect = desc.DesktopCoordinates;
            if desc.AttachedToDesktop.as_bool()
                && utf16_z_to_string(&desc.DeviceName).eq_ignore_ascii_case(&target.device_name)
                && (rect.left, rect.top, rect.right, rect.bottom)
                    == (target.left, target.top, target.right, target.bottom)
            {
                // DXGI permits only one duplication per process on an output.
                // Release the previous snapshot reader on its owning thread.
                let (reply, released) = mpsc::channel();
                sender().lock().ok()?.send(WorkerCmd::ReleaseOutput(index, reply)).ok()?;
                released.recv_timeout(StdDuration::from_secs(1)).ok()?;
                return Some((idx, (rect.right - rect.left).try_into().ok()?,
                    (rect.bottom - rect.top).try_into().ok()?));
            }
        }
        None
    }

    fn find_dxgi_output(target: &WindowsDisplayInfo) -> Option<(IDXGIAdapter1, IDXGIOutput)> {
        let factory: IDXGIFactory1 = unsafe { CreateDXGIFactory1() }.ok()?;
        let mut fallback_rect_match: Option<(IDXGIAdapter1, IDXGIOutput)> = None;
        let mut adapter_idx = 0_u32;
        loop {
            let adapter = match unsafe { factory.EnumAdapters1(adapter_idx) } {
                Ok(a) => a,
                Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                Err(_) => break,
            };
            adapter_idx += 1;
            let mut output_idx = 0_u32;
            loop {
                let output = match unsafe { adapter.EnumOutputs(output_idx) } {
                    Ok(o) => o,
                    Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                    Err(_) => break,
                };
                output_idx += 1;
                let Ok(desc) = (unsafe { output.GetDesc() }) else {
                    continue;
                };
                if !desc.AttachedToDesktop.as_bool() {
                    continue;
                }
                let dev = utf16_z_to_string(&desc.DeviceName);
                if !target.device_name.is_empty()
                    && dev.eq_ignore_ascii_case(&target.device_name)
                {
                    return Some((adapter, output));
                }
                if desc.DesktopCoordinates.left == target.left
                    && desc.DesktopCoordinates.top == target.top
                    && desc.DesktopCoordinates.right == target.right
                    && desc.DesktopCoordinates.bottom == target.bottom
                    && fallback_rect_match.is_none()
                {
                    fallback_rect_match = Some((adapter.clone(), output));
                }
            }
        }
        fallback_rect_match
    }

    fn create_dxgi_session(target: &WindowsDisplayInfo) -> Result<DxgiSession, ScreenCaptureError> {
        let (adapter, output) =
            find_dxgi_output(target).ok_or(ScreenCaptureError::Unavailable)?;
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        // 传入显式 IDXGIAdapter 时必须使用 D3D_DRIVER_TYPE_UNKNOWN，否则 D3D11CreateDevice 会返回 E_INVALIDARG。
        unsafe {
            D3D11CreateDevice(
                &adapter,
                D3D_DRIVER_TYPE_UNKNOWN,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
        }
        .map_err(|_| ScreenCaptureError::Unavailable)?;
        let device = device.ok_or(ScreenCaptureError::Unavailable)?;
        let context = context.ok_or(ScreenCaptureError::Unavailable)?;
        let output1: IDXGIOutput1 = output
            .cast()
            .map_err(|_| ScreenCaptureError::Unavailable)?;
        let duplication = unsafe { output1.DuplicateOutput(&device) }
            .map_err(|_| ScreenCaptureError::Unavailable)?;
        // Query rotation once when opening the duplication session so acquire_from_session
        // does not recreate IDXGIFactory1 on every captured frame.
        let rotation = unsafe { output.GetDesc() }
            .ok()
            .map(|d| d.Rotation)
            .unwrap_or_default();
        Ok(DxgiSession {
            target: target.clone(),
            device,
            context,
            duplication,
            rotation,
            staging: None,
            staging_desc: None,
            last_frame: None,
        })
    }

    /// 若 DXGI 输出处于竖屏/旋转模式，将纹理逆旋转回桌面正立像素方向。
    fn rotate_bgra_if_needed(
        width: u32,
        height: u32,
        stride: usize,
        src: &[u8],
        rotation: windows::Win32::Graphics::Dxgi::Common::DXGI_MODE_ROTATION,
    ) -> Result<CapturedScreenFrame, ScreenCaptureError> {
        let w = width as usize;
        let h = height as usize;
        if rotation == DXGI_MODE_ROTATION_ROTATE90 {
            let mut rotated = vec![0_u8; w * h * 4];
            let dst_stride = h * 4;
            for y in 0..h {
                for x in 0..w {
                    let s = y * stride + x * 4;
                    let dx = h - 1 - y;
                    let dy = x;
                    let d = dy * dst_stride + dx * 4;
                    rotated[d..d + 4].copy_from_slice(&src[s..s + 4]);
                }
            }
            return bounded_bgra_frame(height, width, dst_stride, &rotated);
        }
        if rotation == DXGI_MODE_ROTATION_ROTATE270 {
            let mut rotated = vec![0_u8; w * h * 4];
            let dst_stride = h * 4;
            for y in 0..h {
                for x in 0..w {
                    let s = y * stride + x * 4;
                    let dx = y;
                    let dy = w - 1 - x;
                    let d = dy * dst_stride + dx * 4;
                    rotated[d..d + 4].copy_from_slice(&src[s..s + 4]);
                }
            }
            return bounded_bgra_frame(height, width, dst_stride, &rotated);
        }
        if rotation == DXGI_MODE_ROTATION_ROTATE180 {
            let mut rotated = vec![0_u8; w * h * 4];
            let dst_stride = w * 4;
            for y in 0..h {
                for x in 0..w {
                    let s = y * stride + x * 4;
                    let dx = w - 1 - x;
                    let dy = h - 1 - y;
                    let d = dy * dst_stride + dx * 4;
                    rotated[d..d + 4].copy_from_slice(&src[s..s + 4]);
                }
            }
            return bounded_bgra_frame(width, height, dst_stride, &rotated);
        }
        bounded_bgra_frame(width, height, stride, src)
    }

    enum AcquireOutcome {
        Frame(CapturedScreenFrame),
        AccessLost,
        Unavailable,
    }

    fn acquire_from_session(session: &mut DxgiSession) -> AcquireOutcome {
        let output_rotation = session.rotation;

        let attempts = if session.last_frame.is_some() { 1 } else { 3 };
        let timeout_ms = if session.last_frame.is_some() { 50 } else { 120 };
        let mut last_black_frame: Option<CapturedScreenFrame> = None;

        for attempt in 0..attempts {
            let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut resource: Option<IDXGIResource> = None;
            let res = unsafe {
                session
                    .duplication
                    .AcquireNextFrame(timeout_ms, &mut info, &mut resource)
            };
            match res {
                Ok(()) => {
                    let _release_guard = FrameReleaseGuard(&session.duplication);
                    // Always inspect the acquired surface rather than pre-skipping LastPresentTime == 0:
                    // static virtual/desktop displays can deliver a valid initial frame with LastPresentTime == 0.
                    let Some(resource) = resource else {
                        continue;
                    };
                    let Ok(desktop_tex) = resource.cast::<ID3D11Texture2D>() else {
                        return AcquireOutcome::Unavailable;
                    };
                    let mut desc = D3D11_TEXTURE2D_DESC::default();
                    unsafe { desktop_tex.GetDesc(&mut desc) };
                    if desc.Width == 0 || desc.Height == 0 {
                        return AcquireOutcome::Unavailable;
                    }
                    // 仅直接读取 8-bit BGRA/BGRX 桌面纹理；异常 HDR/10bit 表面交由 GDI 兜底以避免颜色错乱。
                    if desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM
                        && desc.Format.0 != 88 // DXGI_FORMAT_B8G8R8X8_UNORM
                    {
                        return AcquireOutcome::Unavailable;
                    }
                    let needs_staging = session
                        .staging_desc
                        .is_none_or(|(w, h, fmt)| w != desc.Width || h != desc.Height || fmt != desc.Format);
                    if needs_staging {
                        let staging_desc = D3D11_TEXTURE2D_DESC {
                            Width: desc.Width,
                            Height: desc.Height,
                            MipLevels: 1,
                            ArraySize: 1,
                            Format: desc.Format,
                            SampleDesc: desc.SampleDesc,
                            Usage: D3D11_USAGE_STAGING,
                            BindFlags: 0,
                            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                            MiscFlags: 0,
                        };
                        let mut staging_tex: Option<ID3D11Texture2D> = None;
                        if unsafe {
                            session.device.CreateTexture2D(
                                &staging_desc,
                                None,
                                Some(&mut staging_tex),
                            )
                        }
                        .is_err()
                        {
                            return AcquireOutcome::Unavailable;
                        }
                        session.staging = staging_tex;
                        session.staging_desc = Some((desc.Width, desc.Height, desc.Format));
                    }
                    let Some(staging) = session.staging.as_ref() else {
                        return AcquireOutcome::Unavailable;
                    };
                    let dst_res: ID3D11Resource = match staging.cast() {
                        Ok(r) => r,
                        Err(_) => return AcquireOutcome::Unavailable,
                    };
                    let src_res: ID3D11Resource = match desktop_tex.cast() {
                        Ok(r) => r,
                        Err(_) => return AcquireOutcome::Unavailable,
                    };
                    unsafe { session.context.CopyResource(&dst_res, &src_res) };
                    let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                    if unsafe {
                        session.context.Map(
                            &dst_res,
                            0,
                            D3D11_MAP_READ,
                            0,
                            Some(&mut mapped),
                        )
                    }
                    .is_err()
                    {
                        return AcquireOutcome::Unavailable;
                    }
                    let stride = mapped.RowPitch as usize;
                    let total_bytes = stride.saturating_mul(desc.Height as usize);
                    let frame = if mapped.pData.is_null() || total_bytes == 0 {
                        Err(ScreenCaptureError::InvalidImage)
                    } else {
                        let slice = unsafe {
                            std::slice::from_raw_parts(mapped.pData as *const u8, total_bytes)
                        };
                        rotate_bgra_if_needed(
                            desc.Width,
                            desc.Height,
                            stride,
                            slice,
                            output_rotation,
                        )
                    };
                    unsafe { session.context.Unmap(&dst_res, 0) };
                    match frame {
                        Ok(captured) => {
                            if !is_frame_all_black(&captured) {
                                session.last_frame = Some(captured.clone());
                                return AcquireOutcome::Frame(captured);
                            }
                            last_black_frame = Some(captured);
                            if attempt + 1 >= attempts {
                                if let Some(black) = last_black_frame.take() {
                                    session.last_frame = Some(black.clone());
                                    return AcquireOutcome::Frame(black);
                                }
                            }
                        }
                        Err(_) => return AcquireOutcome::Unavailable,
                    }
                }
                Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => {
                    if let Some(cached) = session.last_frame.clone() {
                        return AcquireOutcome::Frame(cached);
                    }
                }
                Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => {
                    return AcquireOutcome::AccessLost;
                }
                Err(_) => return AcquireOutcome::Unavailable,
            }
        }
        session
            .last_frame
            .clone()
            .or(last_black_frame)
            .map(AcquireOutcome::Frame)
            .unwrap_or(AcquireOutcome::Unavailable)
    }

    fn capture_via_dxgi(
        cache: &mut Option<DxgiSession>,
        target: &WindowsDisplayInfo,
    ) -> Result<CapturedScreenFrame, ScreenCaptureError> {
        let matches = cache
            .as_ref()
            .is_some_and(|s| s.target.same_target(target) && s.target.left == target.left && s.target.top == target.top && s.target.right == target.right && s.target.bottom == target.bottom);
        if !matches {
            *cache = None;
        }
        for retry in 0..2 {
            if cache.is_none() {
                *cache = Some(create_dxgi_session(target)?);
            }
            let Some(session) = cache.as_mut() else {
                return Err(ScreenCaptureError::Unavailable);
            };
            match acquire_from_session(session) {
                AcquireOutcome::Frame(frame) => return Ok(frame),
                AcquireOutcome::AccessLost if retry == 0 => {
                    *cache = None;
                    continue;
                }
                AcquireOutcome::AccessLost | AcquireOutcome::Unavailable => {
                    *cache = None;
                    return Err(ScreenCaptureError::Unavailable);
                }
            }
        }
        Err(ScreenCaptureError::Unavailable)
    }

    fn capture_with_gdi_dc(
        screen_dc: windows_sys::Win32::Graphics::Gdi::HDC,
        src_x: i32,
        src_y: i32,
        source_width: i32,
        source_height: i32,
        rop: u32,
    ) -> Result<CapturedScreenFrame, ScreenCaptureError> {
        use std::mem::{size_of, zeroed};
        use windows_sys::Win32::Graphics::Gdi::{
            CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits,
            SelectObject, SetStretchBltMode, StretchBlt, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
            DIB_RGB_COLORS, HALFTONE,
        };
        let (width, height) =
            super::bounded_capture_dimensions(source_width as u32, source_height as u32)?;
        let (width, height) = (width as i32, height as i32);
        unsafe {
            let memory = CreateCompatibleDC(screen_dc);
            let bitmap = CreateCompatibleBitmap(screen_dc, width, height);
            if memory == 0 || bitmap == 0 {
                if bitmap != 0 {
                    DeleteObject(bitmap);
                }
                if memory != 0 {
                    DeleteDC(memory);
                }
                return Err(ScreenCaptureError::Unavailable);
            }
            let previous = SelectObject(memory, bitmap);
            let _ = SetStretchBltMode(memory, HALFTONE);
            let copied = StretchBlt(
                memory,
                0,
                0,
                width,
                height,
                screen_dc,
                src_x,
                src_y,
                source_width,
                source_height,
                rop,
            );
            let stride = width as usize * 4;
            let mut pixels = vec![0_u8; stride * height as usize];
            let mut info: BITMAPINFO = zeroed();
            info.bmiHeader = BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width,
                biHeight: -height,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..zeroed()
            };
            // GetDIBits requires the bitmap to be deselected from its DC.
            SelectObject(memory, previous);
            let read = if copied != 0 {
                GetDIBits(
                    memory,
                    bitmap,
                    0,
                    height as u32,
                    pixels.as_mut_ptr() as *mut _,
                    &mut info,
                    DIB_RGB_COLORS,
                )
            } else {
                0
            };
            DeleteObject(bitmap);
            DeleteDC(memory);
            if read != height {
                return Err(ScreenCaptureError::Unavailable);
            }
            Ok(CapturedScreenFrame {
                width: width as u32,
                height: height as u32,
                stride: stride as u32,
                pixels,
            })
        }
    }

    fn capture_via_gdi(target: &WindowsDisplayInfo) -> Result<CapturedScreenFrame, ScreenCaptureError> {
        use windows_sys::Win32::Graphics::Gdi::{
            CreateDCW, DeleteDC, GetDC, ReleaseDC, CAPTUREBLT, SRCCOPY,
        };
        let source_width = target.right.saturating_sub(target.left);
        let source_height = target.bottom.saturating_sub(target.top);
        if source_width <= 0 || source_height <= 0 {
            return Err(ScreenCaptureError::Unavailable);
        }

        // 1. 若具备规范显示器设备名（如 `\\.\DISPLAY2`），优先对其独立 DC 抓帧，避免跨显卡虚拟扩展屏偏移失败。
        // CAPTUREBLT 在部分虚拟显示驱动（WUDFRd/IddCx）下可能返回全黑帧，因此全黑时回退纯 SRCCOPY。
        if !target.device_name.is_empty() {
            let driver: Vec<u16> = "DISPLAY\0".encode_utf16().collect();
            let mut device_w: Vec<u16> = target.device_name.encode_utf16().collect();
            device_w.push(0);
            let monitor_dc = unsafe {
                CreateDCW(
                    driver.as_ptr(),
                    device_w.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            if monitor_dc != 0 {
                let first = capture_with_gdi_dc(
                    monitor_dc,
                    0,
                    0,
                    source_width,
                    source_height,
                    SRCCOPY | CAPTUREBLT,
                );
                let res = match first {
                    Ok(ref frame) if !is_frame_all_black(frame) => first,
                    _ => match capture_with_gdi_dc(
                        monitor_dc,
                        0,
                        0,
                        source_width,
                        source_height,
                        SRCCOPY,
                    ) {
                        Ok(frame) if !is_frame_all_black(&frame) || first.is_err() => Ok(frame),
                        _ => first,
                    },
                };
                unsafe { DeleteDC(monitor_dc) };
                if let Ok(frame) = res {
                    if !is_frame_all_black(&frame) {
                        return Ok(frame);
                    }
                }
            }
        }

        // 2. 回退到虚拟桌面 GetDC(0)，先尝试含分层窗口的 SRCCOPY|CAPTUREBLT，若失败或全黑则回退纯 SRCCOPY。
        let screen = unsafe { GetDC(0) };
        if screen == 0 {
            return Err(ScreenCaptureError::PermissionDenied);
        }
        let first = capture_with_gdi_dc(
            screen,
            target.left,
            target.top,
            source_width,
            source_height,
            SRCCOPY | CAPTUREBLT,
        );
        let res = match first {
            Ok(ref frame) if !is_frame_all_black(frame) => first,
            _ => match capture_with_gdi_dc(
                screen,
                target.left,
                target.top,
                source_width,
                source_height,
                SRCCOPY,
            ) {
                Ok(frame) if !is_frame_all_black(&frame) || first.is_err() => Ok(frame),
                _ => first,
            },
        };
        unsafe { ReleaseDC(0, screen) };
        res
    }

    fn worker_loop(rx: mpsc::Receiver<WorkerCmd>) {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            enable_thread_per_monitor_dpi_awareness();
        }
        let mut session_cache: Option<DxgiSession> = None;
        // Cache display enumeration for 1s to avoid re-creating DXGI factories and calling
        // EnumDisplayDevicesW on every single capture tick while staying responsive to hotplugs.
        let mut cached_displays: Option<(Instant, Vec<WindowsDisplayInfo>)> = None;
        const DISPLAY_CACHE_TTL: StdDuration = StdDuration::from_secs(1);

        while let Ok(cmd) = rx.recv() {
            match cmd {
                WorkerCmd::ReleaseOutput(index, reply) => {
                    if session_cache.as_ref().is_some_and(|session| {
                        cached_displays.as_ref().and_then(|(_, list)| list.get(index as usize))
                            .is_none_or(|target| target.device_name == session.target.device_name)
                    }) {
                        session_cache = None;
                    }
                    let _ = reply.send(());
                }
                WorkerCmd::Enumerate(reply) => {
                    let enumerated = enumerate_merged();
                    if let Ok(ref list) = enumerated {
                        cached_displays = Some((Instant::now(), list.clone()));
                    } else {
                        cached_displays = None;
                    }
                    let _ = reply.send(enumerated);
                }
                WorkerCmd::Capture {
                    display_index,
                    gdi_only,
                    reply,
                } => {
                    let cache_valid = cached_displays.as_ref().is_some_and(|(at, list)| {
                        at.elapsed() < DISPLAY_CACHE_TTL && (display_index as usize) < list.len()
                    });
                    let displays_res = if cache_valid {
                        Ok(cached_displays.as_ref().expect("checked").1.clone())
                    } else {
                        let fresh = enumerate_merged();
                        if let Ok(ref list) = fresh {
                            cached_displays = Some((Instant::now(), list.clone()));
                        } else {
                            cached_displays = None;
                        }
                        fresh
                    };
                    let result = match displays_res {
                        Ok(displays) => match displays.get(display_index as usize) {
                            // A preview already waiting on WGC must not start
                            // another DXGI duplication and wait 3 x 120 ms.
                            Some(target) if gdi_only => capture_via_gdi(target),
                            Some(target) => {
                                let dxgi_res = capture_via_dxgi(&mut session_cache, target);
                                match dxgi_res {
                                    Ok(frame) if !is_frame_all_black(&frame) => Ok(frame),
                                    Ok(black_dxgi) => match capture_via_gdi(target) {
                                        Ok(gdi_frame) if !is_frame_all_black(&gdi_frame) => {
                                            Ok(gdi_frame)
                                        }
                                        _ => Ok(black_dxgi),
                                    },
                                    Err(_) => {
                                        // Invalidate cached topology when DXGI fails so the next
                                        // tick picks up display changes or newly attached outputs.
                                        cached_displays = None;
                                        capture_via_gdi(target)
                                    }
                                }
                            }
                            None => Err(ScreenCaptureError::Unavailable),
                        },
                        Err(e) => Err(e),
                    };
                    let _ = reply.send(result);
                }
            }
        }
    }

    fn sender() -> &'static Mutex<mpsc::Sender<WorkerCmd>> {
        static SENDER: OnceLock<Mutex<mpsc::Sender<WorkerCmd>>> = OnceLock::new();
        SENDER.get_or_init(|| {
            let (tx, rx) = mpsc::channel();
            let _ = std::thread::Builder::new()
                .name("aixnn-win-dxgi".into())
                .spawn(move || worker_loop(rx));
            Mutex::new(tx)
        })
    }

    pub(super) fn enumerate() -> Result<Vec<WindowsDisplayInfo>, ScreenCaptureError> {
        let (tx, rx) = mpsc::channel();
        sender()
            .lock()
            .map_err(|_| ScreenCaptureError::Unavailable)?
            .send(WorkerCmd::Enumerate(tx))
            .map_err(|_| ScreenCaptureError::Unavailable)?;
        rx.recv().map_err(|_| ScreenCaptureError::Unavailable)?
    }

    pub(super) fn capture(
        display_index: u32,
        gdi_only: bool,
    ) -> Result<CapturedScreenFrame, ScreenCaptureError> {
        let (tx, rx) = mpsc::channel();
        sender()
            .lock()
            .map_err(|_| ScreenCaptureError::Unavailable)?
            .send(WorkerCmd::Capture {
                display_index,
                gdi_only,
                reply: tx,
            })
            .map_err(|_| ScreenCaptureError::Unavailable)?;
        rx.recv().map_err(|_| ScreenCaptureError::Unavailable)?
    }
}

#[cfg(target_os = "windows")]
pub(crate) use win_dxgi::stream_output;

#[cfg(target_os = "windows")]
fn windows_displays() -> Result<Vec<WindowsDisplayInfo>, ScreenCaptureError> {
    win_dxgi::enumerate()
}

#[cfg(target_os = "windows")]
fn capture_windows_display(display_index: u32) -> Result<CapturedScreenFrame, ScreenCaptureError> {
    win_dxgi::capture(display_index, false)
}

#[cfg(windows)]
pub(crate) fn capture_preview_upload(index: u32) -> Result<CapturedScreenFrame, ScreenCaptureError> {
    win_dxgi::capture(index, true)
}

/// Encodes only streaming previews. Original capture and screenshot pixels stay lossless.
pub fn jpeg_preview(
    frame: CapturedScreenFrame,
    quality: u8,
) -> Result<MediaFrame, ScreenCaptureError> {
    jpeg_preview_bounded(frame, quality, None)
}

/// 按主控端工具栏选择的分辨率上限缩放并编码预览帧；
/// 若未指定上限，则沿用低带宽 720p / 标准 1080p 默认策略，且不改变用于输入映射的逻辑屏幕尺寸。
pub fn jpeg_preview_bounded(
    frame: CapturedScreenFrame,
    quality: u8,
    max_resolution: Option<(u32, u32)>,
) -> Result<MediaFrame, ScreenCaptureError> {
    if !(30..=90).contains(&quality) {
        return Err(ScreenCaptureError::InvalidImage);
    }
    validate_capture_geometry(frame.width, frame.height, frame.stride as usize)?;
    if frame.pixels.len() != frame.stride as usize * frame.height as usize {
        return Err(ScreenCaptureError::InvalidImage);
    }
    // Step down preview cap to 1280x720 when low-bandwidth quality (<= 45) is active,
    // or clamp to the explicit resolution cap chosen in the remote session toolbar.
    let (max_w, max_h) = match max_resolution {
        Some((w, h)) => (w.clamp(640, 3840) as f64, h.clamp(360, 2160) as f64),
        None if quality <= 45 => (1280.0, 720.0),
        None => (1920.0, 1080.0),
    };
    let scale = (max_w / frame.width as f64)
        .min(max_h / frame.height as f64)
        .min(1.0);
    let width = (frame.width as f64 * scale).floor().max(1.0) as u32;
    let height = (frame.height as f64 * scale).floor().max(1.0) as u32;
    let mut rgb = vec![0; width as usize * height as usize * 3];
    if width == frame.width && height == frame.height {
        // Direct 1:1 row-slice fast path eliminates ~4.15M integer divisions per 1080p frame
        // and prevents unoptimized/CPU-constrained builds from exceeding frame timeouts.
        let row_bytes = width as usize * 4;
        for y in 0..height as usize {
            let src_row = &frame.pixels[y * frame.stride as usize..y * frame.stride as usize + row_bytes];
            let dst_row = &mut rgb[y * width as usize * 3..(y + 1) * width as usize * 3];
            for (px, dst) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(3)) {
                dst[0] = px[2];
                dst[1] = px[1];
                dst[2] = px[0];
            }
        }
    } else {
        // Precompute horizontal source offsets once so downscaling avoids inner-loop u64 division.
        let x_offsets: Vec<usize> = (0..width)
            .map(|x| (x as u64 * frame.width as u64 / width as u64) as usize * 4)
            .collect();
        let src_stride = frame.stride as usize;
        let dst_row_len = width as usize * 3;
        for y in 0..height {
            let row_base = (y as u64 * frame.height as u64 / height as u64) as usize * src_stride;
            let dst_row = &mut rgb[y as usize * dst_row_len..(y as usize + 1) * dst_row_len];
            for (&src_x_off, dst) in x_offsets.iter().zip(dst_row.chunks_exact_mut(3)) {
                let source = row_base + src_x_off;
                dst[0] = frame.pixels[source + 2];
                dst[1] = frame.pixels[source + 1];
                dst[2] = frame.pixels[source];
            }
        }
    }
    let mut pixels = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut pixels, quality)
        .encode(&rgb, width, height, image::ExtendedColorType::Rgb8)
        .map_err(|_| ScreenCaptureError::InvalidImage)?;
    let media = MediaFrame {
        sequence: 0,
        captured_at_micros: 0,
        width,
        height,
        stride: 0,
        pixel_format: 2,
        pixels,
    };
    media
        .validate()
        .map_err(|_| ScreenCaptureError::InvalidImage)?;
    Ok(media)
}

/// Appends one bounded, non-secret numeric diagnostic line to `desktop-stream-diag.log`
/// in the standard app-data directory so relay/capture stalls can be diagnosed live without
/// exposing pixels, tokens, or PII and without filling constrained system drives.
pub(crate) fn append_desktop_stream_diag(line: &str) {
    use std::io::Write;
    const MAX_DIAG_BYTES: u64 = 256 * 1024;
    let base = if cfg!(target_os = "windows") {
        std::env::var_os("APPDATA")
            .or_else(|| std::env::var_os("LOCALAPPDATA"))
            .map(std::path::PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(|home| std::path::PathBuf::from(home).join(".config"))
            })
    };
    let Some(base) = base else {
        return;
    };
    let dir = base.join("com.aixnew.aixnn");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join("desktop-stream-diag.log");
    let truncate = std::fs::metadata(&path).is_ok_and(|meta| meta.len() >= MAX_DIAG_BYTES);
    let mut options = std::fs::OpenOptions::new();
    options.create(true).write(true);
    if truncate {
        options.truncate(true);
    } else {
        options.append(true);
    }
    let Ok(mut file) = options.open(&path) else {
        return;
    };
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let _ = writeln!(file, "{ts_ms} {line}");
}

/// Keep wire frames within the existing CTUN budget while retaining the
/// display's full logical dimensions in DisplayDescriptor for input mapping.
pub(crate) fn bounded_capture_dimensions(
    width: u32,
    height: u32,
) -> Result<(u32, u32), ScreenCaptureError> {
    validate_source_geometry(width, height, width as usize * 4)?;
    let pixels = u64::from(width) * u64::from(height);
    let budget = (MAX_CAPTURE_BYTES / 4) as u64;
    if pixels <= budget {
        return Ok((width, height));
    }
    let scale = (budget as f64 / pixels as f64).sqrt();
    let width = ((width as f64 * scale).floor() as u32).max(1);
    let height = ((height as f64 * scale).floor() as u32).max(1);
    validate_capture_geometry(width, height, width as usize * 4)?;
    Ok((width, height))
}

pub(crate) fn validate_source_geometry(
    width: u32,
    height: u32,
    stride: usize,
) -> Result<(), ScreenCaptureError> {
    if width == 0
        || height == 0
        || width > MAX_CAPTURE_WIDTH
        || height > MAX_CAPTURE_HEIGHT
        || stride < width as usize * 4
        || stride
            .checked_mul(height as usize)
            .is_none_or(|bytes| bytes > isize::MAX as usize)
    {
        return Err(ScreenCaptureError::InvalidImage);
    }
    Ok(())
}

/// Samples the native buffer without allocating a full-resolution Rust copy.
/// Padded rows are stripped, and the output always contains packed BGRA pixels.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows", test))]
fn bounded_bgra_frame(
    width: u32,
    height: u32,
    stride: usize,
    source: &[u8],
) -> Result<CapturedScreenFrame, ScreenCaptureError> {
    validate_source_geometry(width, height, stride)?;
    let required = (height as usize - 1) * stride + width as usize * 4;
    if source.len() < required {
        return Err(ScreenCaptureError::InvalidImage);
    }
    let (output_width, output_height) = bounded_capture_dimensions(width, height)?;
    let output_stride = output_width as usize * 4;
    let mut pixels = vec![0; output_stride * output_height as usize];
    for y in 0..output_height as usize {
        let source_y = y * height as usize / output_height as usize;
        if output_width == width {
            pixels[y * output_stride..(y + 1) * output_stride]
                .copy_from_slice(&source[source_y * stride..source_y * stride + output_stride]);
        } else {
            for x in 0..output_width as usize {
                let source_x = x * width as usize / output_width as usize;
                let source_offset = source_y * stride + source_x * 4;
                let output_offset = y * output_stride + x * 4;
                pixels[output_offset..output_offset + 4]
                    .copy_from_slice(&source[source_offset..source_offset + 4]);
            }
        }
    }
    Ok(CapturedScreenFrame {
        width: output_width,
        height: output_height,
        stride: output_stride as u32,
        pixels,
    })
}

fn validate_capture_geometry(
    width: u32,
    height: u32,
    stride: usize,
) -> Result<(), ScreenCaptureError> {
    if width == 0
        || height == 0
        || width > MAX_CAPTURE_WIDTH
        || height > MAX_CAPTURE_HEIGHT
        || stride < (width as usize).saturating_mul(4)
        || stride
            .checked_mul(height as usize)
            .is_none_or(|bytes| bytes > MAX_CAPTURE_BYTES)
    {
        return Err(ScreenCaptureError::InvalidImage);
    }
    Ok(())
}

/// Capture and transmit one real frame. The caller must have placed the
/// request in `Streaming` through exact-grant authorization first. The frame
/// only exists in memory long enough to build one CTUN media payload.
pub async fn capture_and_send_frame(
    gate: &DesktopControlGate,
    request_id: &str,
    connection: &CtunConnection,
    binding: GrantBinding,
    sequence: u64,
) -> Result<(), ScreenCaptureError> {
    // Recheck immediately before capture. A local stop, expiry, or state
    // change prevents pixel acquisition, not merely transmission.
    if gate.streaming_access_grant(request_id)? != binding.access_grant_id {
        return Err(ScreenCaptureError::BindingMismatch);
    }
    let captured = capture_main_display_frame()?;
    let captured_at_micros = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ScreenCaptureError::InvalidImage)?
        .as_micros() as u64;
    // Capture may take time; recheck again before sending so local stop wins
    // the race and no captured bytes leave this endpoint afterward.
    if gate.streaming_access_grant(request_id)? != binding.access_grant_id {
        return Err(ScreenCaptureError::BindingMismatch);
    }
    connection
        .send_media(
            binding,
            MediaFrame {
                sequence,
                captured_at_micros,
                width: captured.width,
                height: captured.height,
                stride: captured.stride,
                pixel_format: 1,
                pixels: captured.pixels,
            },
        )
        .await?;
    Ok(())
}

/// Direct-offer endpoint path. The offer registry has already authenticated
/// and scoped the binding; this function performs the platform preflight again
/// immediately before acquiring pixels and keeps them in Rust/CTUN memory.
pub async fn capture_and_send_bound_frame(
    request_binding: GrantBinding,
    connection: &CtunConnection,
    sequence: u64,
) -> Result<(), ScreenCaptureError> {
    capture_and_send_bound_frame_on_display(request_binding, connection, sequence, 0).await
}

pub async fn capture_and_send_bound_frame_on_display(
    request_binding: GrantBinding,
    connection: &CtunConnection,
    sequence: u64,
    display_index: u32,
) -> Result<(), ScreenCaptureError> {
    if privacy_status().screen_capture != PermissionState::Granted {
        return Err(ScreenCaptureError::PermissionDenied);
    }
    let captured = capture_display_frame(display_index)?;
    let captured_at_micros = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ScreenCaptureError::InvalidImage)?
        .as_micros() as u64;
    connection
        .send_media(
            request_binding,
            MediaFrame {
                sequence,
                captured_at_micros,
                width: captured.width,
                height: captured.height,
                stride: captured.stride,
                pixel_format: 1,
                pixels: captured.pixels,
            },
        )
        .await?;
    Ok(())
}

/// Streams bounded real display frames until the endpoint-owned cancellation
/// channel is signaled. The caller owns that channel and must signal it for
/// local stop, durable-grant revocation, CTUN closure, or endpoint shutdown.
/// Pixels remain in Rust/CTUN memory and are never returned to a WebView.
pub async fn stream_screen_share(
    gate: &DesktopControlGate,
    request_id: &str,
    connection: &CtunConnection,
    binding: GrantBinding,
    stop: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<(), ScreenCaptureError> {
    let mut sequence = 0_u64;
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        capture_and_send_frame(gate, request_id, connection, binding.clone(), sequence).await?;
        sequence = sequence
            .checked_add(1)
            .ok_or(ScreenCaptureError::InvalidImage)?;
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
        }
    }
}

/// Posts only one of the fixed event variants to the native desktop API. There
/// is intentionally no generic command or byte-buffer form of this operation.
#[cfg(any(target_os = "macos", test))]
fn mac_virtual_key(usage: u16) -> Option<u16> {
    Some(match usage {
        0x04 => 0,
        0x05 => 11,
        0x06 => 8,
        0x07 => 2,
        0x08 => 14,
        0x09 => 3,
        0x0a => 5,
        0x0b => 4,
        0x0c => 34,
        0x0d => 38,
        0x0e => 40,
        0x0f => 37,
        0x10 => 46,
        0x11 => 45,
        0x12 => 31,
        0x13 => 35,
        0x14 => 12,
        0x15 => 15,
        0x16 => 1,
        0x17 => 17,
        0x18 => 32,
        0x19 => 9,
        0x1a => 13,
        0x1b => 7,
        0x1c => 16,
        0x1d => 6,
        0x1e => 18,
        0x1f => 19,
        0x20 => 20,
        0x21 => 21,
        0x22 => 23,
        0x23 => 22,
        0x24 => 26,
        0x25 => 28,
        0x26 => 25,
        0x27 => 29,
        0x2d => 27,
        0x2e => 24,
        0x2f => 33,
        0x30 => 30,
        0x31 => 42,
        0x33 => 41,
        0x34 => 39,
        0x35 => 50,
        0x36 => 43,
        0x37 => 47,
        0x38 => 44,
        0x39 => 57,
        0x28 => 36,
        0x29 => 53,
        0x2a => 51,
        0x2b => 48,
        0x2c => 49,
        0x4f => 124,
        0x50 => 123,
        0x51 => 125,
        0x52 => 126,
        0xe0 => 59,
        0xe1 => 56,
        0xe2 => 58,
        0xe3 => 55,
        0x3a => 122,
        0x3b => 120,
        0x3c => 99,
        0x3d => 118,
        0x3e => 96,
        0x3f => 97,
        0x40 => 98,
        0x41 => 100,
        0x42 => 101,
        0x43 => 109,
        0x44 => 103,
        0x45 => 111,
        0x46 => 105,
        0x47 => 107,
        0x48 => 113,
        0x49 => 114,
        0x4a => 115,
        0x4b => 116,
        0x4c => 117,
        0x4d => 119,
        0x4e => 121,
        0x53 => 71,
        0x54 => 75,
        0x55 => 67,
        0x56 => 78,
        0x57 => 69,
        0x58 => 76,
        0x59 => 83,
        0x5a => 84,
        0x5b => 85,
        0x5c => 86,
        0x5d => 87,
        0x5e => 88,
        0x5f => 89,
        0x60 => 91,
        0x61 => 92,
        0x62 => 82,
        0x63 => 65,
        0x64 => 10,
        0x65 => 110,
        0x67 => 81,
        0x68 => 105,
        0x69 => 107,
        0x6a => 113,
        0x6b => 106,
        0x6c => 64,
        0x6d => 79,
        0x6e => 80,
        0x6f => 90,
        0xe4 => 62,
        0xe5 => 60,
        0xe6 => 61,
        0xe7 => 54,
        _ => return None,
    })
}

#[cfg(all(target_os = "macos", not(test)))]
fn post_native_input(
    event: DesktopInputEvent,
    pointer_position: Option<(i32, i32)>,
    _pressed_buttons: &[DesktopPointerButton],
    _pressed_keys: &[u16],
    _repeat: bool,
    _click_count: u32,
) -> Result<(), DesktopInputError> {
    unsafe {
        let event_ref = match event {
            DesktopInputEvent::PointerMove { x, y, .. } => CGEventCreateMouseEvent(
                std::ptr::null(),
                if _pressed_buttons.contains(&DesktopPointerButton::Primary) {
                    6
                } else if _pressed_buttons.contains(&DesktopPointerButton::Secondary) {
                    7
                } else if _pressed_buttons.contains(&DesktopPointerButton::Middle) {
                    27
                } else {
                    5
                },
                CGPoint {
                    x: f64::from(x),
                    y: f64::from(y),
                },
                if _pressed_buttons.contains(&DesktopPointerButton::Primary) {
                    0
                } else if _pressed_buttons.contains(&DesktopPointerButton::Secondary) {
                    1
                } else if _pressed_buttons.contains(&DesktopPointerButton::Middle) {
                    2
                } else {
                    0
                },
            ),
            DesktopInputEvent::PointerButton { button, down, .. } => {
                let (event_type, native_button) = match (button, down) {
                    (DesktopPointerButton::Primary, true) => (1, 0),
                    (DesktopPointerButton::Primary, false) => (2, 0),
                    (DesktopPointerButton::Secondary, true) => (3, 1),
                    (DesktopPointerButton::Secondary, false) => (4, 1),
                    (DesktopPointerButton::Middle, true) => (25, 2),
                    (DesktopPointerButton::Middle, false) => (26, 2),
                };
                let (x, y) =
                    pointer_position.ok_or(DesktopInputError::PointerPositionUnavailable)?;
                CGEventCreateMouseEvent(
                    std::ptr::null(),
                    event_type,
                    CGPoint {
                        x: f64::from(x),
                        y: f64::from(y),
                    },
                    native_button,
                )
            }
            DesktopInputEvent::Scroll {
                horizontal,
                vertical,
                ..
            } => CGEventCreateScrollWheelEvent(
                std::ptr::null(),
                1,
                2,
                -i32::from(vertical),
                -i32::from(horizontal),
            ),
            DesktopInputEvent::Key { key_code, down, .. } => CGEventCreateKeyboardEvent(
                std::ptr::null(),
                mac_virtual_key(key_code).ok_or(DesktopInputError::InjectionFailed)?,
                down,
            ),
        };
        if event_ref.is_null() {
            return Err(DesktopInputError::InjectionFailed);
        }
        let held = |key: u16| {
            _pressed_keys.contains(&key)
                && !matches!(event, DesktopInputEvent::Key { key_code, down: false, .. } if key_code == key)
        };
        let flags = (CGEventGetFlags(event_ref) & (1 << 16))
            | if held(0xe0) || held(0xe4) { 1 << 18 } else { 0 }
            | if held(0xe1) || held(0xe5) { 1 << 17 } else { 0 }
            | if held(0xe2) || held(0xe6) { 1 << 19 } else { 0 }
            | if held(0xe3) || held(0xe7) { 1 << 20 } else { 0 };
        CGEventSetFlags(event_ref, flags);
        if matches!(event, DesktopInputEvent::Key { down: true, .. }) {
            CGEventSetIntegerValueField(event_ref, 8, i64::from(_repeat));
        }
        if matches!(event, DesktopInputEvent::PointerButton { .. }) {
            CGEventSetIntegerValueField(event_ref, 1, i64::from(_click_count));
        }
        CGEventPost(0, event_ref);
        CFRelease(event_ref);
        Ok(())
    }
}

#[cfg(any(target_os = "linux", test))]
fn linux_key_name(usage: u16) -> Option<String> {
    if (0x04..=0x1d).contains(&usage) {
        return char::from(b'a' + (usage - 0x04) as u8).to_string().into();
    }
    if (0x1e..=0x26).contains(&usage) {
        return char::from(b'1' + (usage - 0x1e) as u8).to_string().into();
    }
    if usage == 0x27 {
        return Some("0".into());
    }
    Some(
        match usage {
            0x28 => "Return",
            0x29 => "Escape",
            0x2a => "BackSpace",
            0x2b => "Tab",
            0x2c => "space",
            0x4f => "Right",
            0x50 => "Left",
            0x51 => "Down",
            0x52 => "Up",
            0xe0 => "Control_L",
            0xe1 => "Shift_L",
            0xe2 => "Alt_L",
            0xe3 => "Super_L",
            0x2d => "minus",
            0x2e => "equal",
            0x2f => "bracketleft",
            0x30 => "bracketright",
            0x31 => "backslash",
            0x33 => "semicolon",
            0x34 => "apostrophe",
            0x35 => "grave",
            0x36 => "comma",
            0x37 => "period",
            0x38 => "slash",
            0x39 => "Caps_Lock",
            0x46 => "Print",
            0x47 => "Scroll_Lock",
            0x48 => "Pause",
            0x49 => "Insert",
            0x4a => "Home",
            0x4b => "Prior",
            0x4c => "Delete",
            0x4d => "End",
            0x4e => "Next",
            0x53 => "Num_Lock",
            0x54 => "KP_Divide",
            0x55 => "KP_Multiply",
            0x56 => "KP_Subtract",
            0x57 => "KP_Add",
            0x58 => "KP_Enter",
            0x62 => "KP_0",
            0x63 => "KP_Decimal",
            0x64 => "less",
            0x65 => "Menu",
            0x67 => "KP_Equal",
            0xe4 => "Control_R",
            0xe5 => "Shift_R",
            0xe6 => "Alt_R",
            0xe7 => "Super_R",
            0x59 => "KP_1",
            0x5a => "KP_2",
            0x5b => "KP_3",
            0x5c => "KP_4",
            0x5d => "KP_5",
            0x5e => "KP_6",
            0x5f => "KP_7",
            0x60 => "KP_8",
            0x61 => "KP_9",
            0x3a => "F1",
            0x3b => "F2",
            0x3c => "F3",
            0x3d => "F4",
            0x3e => "F5",
            0x3f => "F6",
            0x40 => "F7",
            0x41 => "F8",
            0x42 => "F9",
            0x43 => "F10",
            0x44 => "F11",
            0x45 => "F12",
            0x68 => "F13",
            0x69 => "F14",
            0x6a => "F15",
            0x6b => "F16",
            0x6c => "F17",
            0x6d => "F18",
            0x6e => "F19",
            0x6f => "F20",
            0x70 => "F21",
            0x71 => "F22",
            0x72 => "F23",
            0x73 => "F24",
            _ => return None,
        }
        .into(),
    )
}

#[cfg(all(target_os = "linux", not(test)))]
fn post_native_input(
    event: DesktopInputEvent,
    pointer_position: Option<(i32, i32)>,
    _pressed_buttons: &[DesktopPointerButton],
    _pressed_keys: &[u16],
    _repeat: bool,
    _click_count: u32,
) -> Result<(), DesktopInputError> {
    use x11::{xlib, xtest};
    unsafe {
        let display = xlib::XOpenDisplay(std::ptr::null());
        if display.is_null() {
            return Err(DesktopInputError::PermissionDenied);
        }
        let result = match event {
            DesktopInputEvent::PointerMove { x, y, .. } => {
                xtest::XTestFakeMotionEvent(display, -1, x, y, 0)
            }
            DesktopInputEvent::PointerButton { button, down, .. } => {
                let (x, y) =
                    pointer_position.ok_or(DesktopInputError::PointerPositionUnavailable)?;
                let motion = xtest::XTestFakeMotionEvent(display, -1, x, y, 0);
                if motion == 0 {
                    0
                } else {
                    let button = match button {
                        DesktopPointerButton::Primary => 1,
                        DesktopPointerButton::Secondary => 3,
                        DesktopPointerButton::Middle => 2,
                    };
                    xtest::XTestFakeButtonEvent(display, button, i32::from(down), 0)
                }
            }
            DesktopInputEvent::Scroll {
                horizontal,
                vertical,
                ..
            } => {
                let mut result = 1;
                if vertical != 0 {
                    let button = if vertical > 0 { 5 } else { 4 };
                    result = xtest::XTestFakeButtonEvent(display, button, 1, 0);
                    result &= xtest::XTestFakeButtonEvent(display, button, 0, 0);
                }
                if horizontal != 0 {
                    let button = if horizontal > 0 { 7 } else { 6 };
                    result &= xtest::XTestFakeButtonEvent(display, button, 1, 0);
                    result &= xtest::XTestFakeButtonEvent(display, button, 0, 0);
                }
                result
            }
            DesktopInputEvent::Key { key_code, down, .. } => {
                let name = linux_key_name(key_code).ok_or(DesktopInputError::InjectionFailed)?;
                let name =
                    std::ffi::CString::new(name).map_err(|_| DesktopInputError::InjectionFailed)?;
                let keysym = xlib::XStringToKeysym(name.as_ptr());
                if keysym == 0 {
                    0
                } else {
                    let native_key = xlib::XKeysymToKeycode(display, keysym);
                    if native_key == 0 {
                        0
                    } else {
                        xtest::XTestFakeKeyEvent(display, u32::from(native_key), i32::from(down), 0)
                    }
                }
            }
        };
        xlib::XFlush(display);
        xlib::XCloseDisplay(display);
        if result == 0 {
            Err(DesktopInputError::InjectionFailed)
        } else {
            Ok(())
        }
    }
}

#[cfg(any(target_os = "windows", test))]
fn windows_virtual_key(usage: u16) -> Option<u16> {
    Some(match usage {
        0x04..=0x1d => b'A' as u16 + (usage - 0x04),
        0x1e..=0x26 => b'1' as u16 + (usage - 0x1e),
        0x27 => b'0' as u16,
        0x28 => 0x0d,
        0x29 => 0x1b,
        0x2a => 0x08,
        0x2b => 0x09,
        0x2c => 0x20,
        0x4f => 0x27,
        0x50 => 0x25,
        0x51 => 0x28,
        0x52 => 0x26,
        0xe0 => 0xa2,
        0xe1 => 0xa0,
        0xe2 => 0xa4,
        0xe3 => 0x5b,
        0x2d => 189,
        0x2e => 187,
        0x2f => 219,
        0x30 => 221,
        0x31 => 220,
        0x33 => 186,
        0x34 => 222,
        0x35 => 192,
        0x36 => 188,
        0x37 => 190,
        0x38 => 191,
        0x39 => 20,
        0x46 => 44,
        0x47 => 145,
        0x48 => 19,
        0x49 => 45,
        0x4a => 36,
        0x4b => 33,
        0x4c => 46,
        0x4d => 35,
        0x4e => 34,
        0x53 => 144,
        0x54 => 111,
        0x55 => 106,
        0x56 => 109,
        0x57 => 107,
        0x58 => 13,
        0x62 => 96,
        0x63 => 110,
        0x64 => 226,
        0x65 => 93,
        0x67 => 187,
        0xe4 => 163,
        0xe5 => 161,
        0xe6 => 165,
        0xe7 => 92,
        0x59 => 97,
        0x5a => 98,
        0x5b => 99,
        0x5c => 100,
        0x5d => 101,
        0x5e => 102,
        0x5f => 103,
        0x60 => 104,
        0x61 => 105,
        0x3a => 112,
        0x3b => 113,
        0x3c => 114,
        0x3d => 115,
        0x3e => 116,
        0x3f => 117,
        0x40 => 118,
        0x41 => 119,
        0x42 => 120,
        0x43 => 121,
        0x44 => 122,
        0x45 => 123,
        0x68 => 124,
        0x69 => 125,
        0x6a => 126,
        0x6b => 127,
        0x6c => 128,
        0x6d => 129,
        0x6e => 130,
        0x6f => 131,
        0x70 => 132,
        0x71 => 133,
        0x72 => 134,
        0x73 => 135,
        _ => return None,
    })
}

#[cfg(all(target_os = "windows", not(test)))]
fn post_native_input(
    event: DesktopInputEvent,
    pointer_position: Option<(i32, i32)>,
    _pressed_buttons: &[DesktopPointerButton],
    _pressed_keys: &[u16],
    _repeat: bool,
    _click_count: u32,
) -> Result<(), DesktopInputError> {
    use std::mem::size_of;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
        KEYEVENTF_KEYUP, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN,
        MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
        MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL,
        MOUSEINPUT,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN, SM_CYVIRTUALSCREEN,
        SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
    };

    if let DesktopInputEvent::Scroll {
        sequence,
        horizontal,
        vertical,
    } = event
    {
        if horizontal != 0 && vertical != 0 {
            post_native_input(
                DesktopInputEvent::Scroll {
                    sequence,
                    horizontal,
                    vertical: 0,
                },
                pointer_position,
                _pressed_buttons,
                _pressed_keys,
                _repeat,
                _click_count,
            )?;
            return post_native_input(
                DesktopInputEvent::Scroll {
                    sequence,
                    horizontal: 0,
                    vertical,
                },
                pointer_position,
                _pressed_buttons,
                _pressed_keys,
                _repeat,
                _click_count,
            );
        }
    }

    // SendInput's absolute coordinates are normalized to the virtual desktop.
    // The capture/input protocol carries signed virtual-desktop points so
    // monitors placed left or above the primary display remain addressable.
    // Keep the conversion here so a Windows pointer move is never interpreted
    // as a relative delta.
    fn absolute_point(x: i32, y: i32) -> (i32, i32) {
        unsafe {
            let origin_x = GetSystemMetrics(SM_XVIRTUALSCREEN);
            let origin_y = GetSystemMetrics(SM_YVIRTUALSCREEN);
            let width = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(GetSystemMetrics(SM_CXSCREEN));
            let height = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(GetSystemMetrics(SM_CYSCREEN));
            let normalize = |value: i32, origin: i32, span: i32| {
                if span <= 1 {
                    0
                } else {
                    ((value - origin).clamp(0, span - 1) * 65_535) / (span - 1)
                }
            };
            (
                normalize(x, origin_x, width),
                normalize(y, origin_y, height),
            )
        }
    }

    unsafe {
        let input = match event {
            DesktopInputEvent::PointerMove { x, y, .. } => {
                let (absolute_x, absolute_y) = absolute_point(x, y);
                INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: absolute_x,
                            dy: absolute_y,
                            mouseData: 0,
                            dwFlags: MOUSEEVENTF_MOVE
                                | MOUSEEVENTF_ABSOLUTE
                                | MOUSEEVENTF_VIRTUALDESK,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                }
            }
            DesktopInputEvent::PointerButton { button, down, .. } => {
                let (x, y) =
                    pointer_position.ok_or(DesktopInputError::PointerPositionUnavailable)?;
                let flags = match (button, down) {
                    (DesktopPointerButton::Primary, true) => MOUSEEVENTF_LEFTDOWN,
                    (DesktopPointerButton::Primary, false) => MOUSEEVENTF_LEFTUP,
                    (DesktopPointerButton::Secondary, true) => MOUSEEVENTF_RIGHTDOWN,
                    (DesktopPointerButton::Secondary, false) => MOUSEEVENTF_RIGHTUP,
                    (DesktopPointerButton::Middle, true) => MOUSEEVENTF_MIDDLEDOWN,
                    (DesktopPointerButton::Middle, false) => MOUSEEVENTF_MIDDLEUP,
                };
                let (absolute_x, absolute_y) = absolute_point(x, y);
                INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: absolute_x,
                            dy: absolute_y,
                            mouseData: 0,
                            dwFlags: MOUSEEVENTF_MOVE
                                | MOUSEEVENTF_ABSOLUTE
                                | MOUSEEVENTF_VIRTUALDESK
                                | flags,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                }
            }
            DesktopInputEvent::Scroll {
                horizontal,
                vertical,
                ..
            } => INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: if horizontal != 0 {
                            i32::from(horizontal) as u32
                        } else {
                            (-i32::from(vertical)) as u32
                        },
                        dwFlags: if horizontal != 0 {
                            MOUSEEVENTF_HWHEEL
                        } else {
                            MOUSEEVENTF_WHEEL
                        },
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
            DesktopInputEvent::Key { key_code, down, .. } => INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: windows_virtual_key(key_code)
                            .ok_or(DesktopInputError::InjectionFailed)?,
                        wScan: 0,
                        dwFlags: (if down { 0 } else { KEYEVENTF_KEYUP })
                            | if matches!(
                                key_code,
                                0x49..=0x52 | 0x54 | 0x58 | 0xe4 | 0xe6 | 0xe3 | 0xe7
                            ) {
                                KEYEVENTF_EXTENDEDKEY
                            } else {
                                0
                            },
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
        };
        if SendInput(1, &input, size_of::<INPUT>() as i32) != 1 {
            return Err(DesktopInputError::InjectionFailed);
        }
        Ok(())
    }
}

#[cfg(all(target_os = "android", not(test)))]
fn post_native_input(
    event: DesktopInputEvent,
    position: Option<(i32, i32)>,
    pressed_buttons: &[DesktopPointerButton],
    pressed_keys: &[u16],
    _repeat: bool,
    _click_count: u32,
) -> Result<(), DesktopInputError> {
    crate::android_remote_control::enqueue_desktop_input(
        event,
        position,
        pressed_buttons,
        pressed_keys,
    )
}

#[cfg(all(
    not(test),
    not(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "windows",
        target_os = "android"
    ))
))]
fn post_native_input(
    _: DesktopInputEvent,
    _: Option<(i32, i32)>,
    _: &[DesktopPointerButton],
    _: &[u16],
    _: bool,
    _: u32,
) -> Result<(), DesktopInputError> {
    Err(DesktopInputError::Unsupported)
}

#[cfg(test)]
type RecordedInput = (DesktopInputEvent, Option<(i32, i32)>);
#[cfg(test)]
thread_local! {
    static TEST_INPUT: std::cell::RefCell<Vec<RecordedInput>> = const { std::cell::RefCell::new(Vec::new()) };
    static TEST_INPUT_METADATA: std::cell::RefCell<Vec<(bool, u32)>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn post_native_input(
    event: DesktopInputEvent,
    position: Option<(i32, i32)>,
    _: &[DesktopPointerButton],
    _: &[u16],
    repeat: bool,
    click_count: u32,
) -> Result<(), DesktopInputError> {
    TEST_INPUT.with(|events| events.borrow_mut().push((event, position)));
    TEST_INPUT_METADATA.with(|events| events.borrow_mut().push((repeat, click_count)));
    Ok(())
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct CGPoint {
    x: f64,
    y: f64,
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct CGSize {
    width: f64,
    height: f64,
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct CGRect {
    origin: CGPoint,
    size: CGSize,
}

#[cfg(target_os = "macos")]
#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn CGDisplayCreateImage(display: u32) -> *const std::ffi::c_void;
    fn CGImageGetWidth(image: *const std::ffi::c_void) -> usize;
    fn CGImageGetHeight(image: *const std::ffi::c_void) -> usize;
    fn CGImageGetBytesPerRow(image: *const std::ffi::c_void) -> usize;
    fn CGImageGetDataProvider(image: *const std::ffi::c_void) -> *const std::ffi::c_void;
    fn CGDataProviderCopyData(provider: *const std::ffi::c_void) -> *const std::ffi::c_void;
    fn CFDataGetLength(data: *const std::ffi::c_void) -> isize;
    fn CFDataGetBytePtr(data: *const std::ffi::c_void) -> *const u8;
    fn CFRelease(cf: *const std::ffi::c_void);
    fn CGPreflightScreenCaptureAccess() -> bool;
    fn CGGetActiveDisplayList(
        max_displays: u32,
        active_displays: *mut u32,
        display_count: *mut u32,
    ) -> i32;
    fn CGDisplayIsMain(display: u32) -> bool;
    fn CGDisplayPixelsWide(display: u32) -> usize;
    fn CGDisplayPixelsHigh(display: u32) -> usize;
    fn CGDisplayBounds(display: u32) -> CGRect;
    fn AXIsProcessTrusted() -> bool;
    #[cfg(not(test))]
    fn CGEventCreateMouseEvent(
        source: *const std::ffi::c_void,
        event_type: u32,
        position: CGPoint,
        button: u32,
    ) -> *const std::ffi::c_void;
    #[cfg(not(test))]
    fn CGEventCreateScrollWheelEvent(
        source: *const std::ffi::c_void,
        units: u32,
        wheel_count: u32,
        wheel1: i32,
        wheel2: i32,
    ) -> *const std::ffi::c_void;
    #[cfg(not(test))]
    fn CGEventCreateKeyboardEvent(
        source: *const std::ffi::c_void,
        virtual_key: u16,
        key_down: bool,
    ) -> *const std::ffi::c_void;
    #[cfg(not(test))]
    fn CGEventGetFlags(event: *const std::ffi::c_void) -> u64;
    #[cfg(not(test))]
    fn CGEventSetIntegerValueField(event: *const std::ffi::c_void, field: u32, value: i64);
    #[cfg(not(test))]
    fn CGEventSetFlags(event: *const std::ffi::c_void, flags: u64);
    #[cfg(not(test))]
    fn CGEventPost(tap: u32, event: *const std::ffi::c_void);
}

pub fn privacy_status() -> DesktopPrivacyStatus {
    #[cfg(target_os = "macos")]
    {
        // Both APIs are preflight checks: they don't request permission or
        // trigger capture. The app never calls CGRequestScreenCaptureAccess.
        let capture = unsafe { CGPreflightScreenCaptureAccess() };
        let accessibility = unsafe { AXIsProcessTrusted() };
        let capture_state = if capture {
            PermissionState::Granted
        } else {
            PermissionState::Denied
        };
        DesktopPrivacyStatus {
            platform: "macos".into(),
            screen_capture: capture_state.clone(),
            accessibility_input: if accessibility { PermissionState::Granted } else { PermissionState::Denied },
            screenshot_probe: capture_state,
            detail: "Read-only macOS privacy preflight; no capture, pixels, or input operation was performed.".into(),
        }
    }
    #[cfg(target_os = "linux")]
    {
        let display_available = linux_display_available();
        let input_available = linux_xtest_available();
        let state = |available| {
            if available {
                PermissionState::Granted
            } else {
                PermissionState::Denied
            }
        };
        DesktopPrivacyStatus {
            platform: "linux".into(),
            screen_capture: state(display_available),
            accessibility_input: state(input_available),
            screenshot_probe: state(display_available),
            detail: "Read-only X11 display/XTest probe; no capture, pixels, or input operation was performed. Wayland is supported only when an XWayland DISPLAY is available.".into(),
        }
    }
    #[cfg(target_os = "windows")]
    {
        let display_available = windows_display_available();
        let state = if display_available {
            PermissionState::Granted
        } else {
            PermissionState::Denied
        };
        DesktopPrivacyStatus {
            platform: "windows".into(),
            screen_capture: state.clone(),
            accessibility_input: state.clone(),
            screenshot_probe: state,
            detail: "Read-only Windows desktop/display probe; no capture, pixels, or input operation was performed.".into(),
        }
    }
    #[cfg(target_os = "android")]
    {
        let (screen, accessibility) = crate::android_remote_control::permissions();
        let screen_state = if screen {
            PermissionState::Granted
        } else {
            PermissionState::Denied
        };
        let accessibility_state = if accessibility {
            PermissionState::Granted
        } else {
            PermissionState::Denied
        };
        DesktopPrivacyStatus {
            platform: "android".into(),
            screen_capture: screen_state.clone(),
            accessibility_input: accessibility_state,
            screenshot_probe: screen_state,
            detail: "Read-only Android MediaProjection and AccessibilityService permission status.".into(),
        }
    }
    #[cfg(target_os = "ios")]
    {
        let state = if crate::native_video::ios::size().is_some() {
            PermissionState::Granted
        } else { PermissionState::Denied };
        DesktopPrivacyStatus {
            platform: "ios".into(), screen_capture: state.clone(), screenshot_probe: state,
            accessibility_input: PermissionState::Unsupported,
            detail: "ReplayKit shares the foreground app with local consent. View only.".into(),
        }
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "windows",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        DesktopPrivacyStatus {
            platform: std::env::consts::OS.into(),
            screen_capture: PermissionState::Unsupported,
            accessibility_input: PermissionState::Unsupported,
            screenshot_probe: PermissionState::Unsupported,
            detail: "Desktop capture/control is unsupported on this platform in this build; no fallback or simulated control is available.".into(),
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_display_available() -> bool {
    unsafe {
        let display = x11::xlib::XOpenDisplay(std::ptr::null());
        if display.is_null() {
            return false;
        }
        x11::xlib::XCloseDisplay(display);
        true
    }
}

#[cfg(target_os = "linux")]
fn linux_xtest_available() -> bool {
    use x11::{xlib, xtest};
    unsafe {
        let display = xlib::XOpenDisplay(std::ptr::null());
        if display.is_null() {
            return false;
        }
        let mut event_base = 0;
        let mut error_base = 0;
        let mut major = 0;
        let mut minor = 0;
        let available = xtest::XTestQueryExtension(
            display,
            &mut event_base,
            &mut error_base,
            &mut major,
            &mut minor,
        ) != 0;
        xlib::XCloseDisplay(display);
        available
    }
}

#[cfg(target_os = "windows")]
fn windows_display_available() -> bool {
    // Input must never wait on the DXGI capture worker. The desktop DC
    // and dimensions are already the fallback test for an available desktop.
    // Only enumerate outputs on machines where this quick probe fails.
    use windows_sys::Win32::Graphics::Gdi::{GetDC, ReleaseDC};
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};
    unsafe {
        let width = GetSystemMetrics(SM_CXSCREEN);
        let height = GetSystemMetrics(SM_CYSCREEN);
        let dc = GetDC(0);
        let available = width > 0 && height > 0 && dc != 0;
        if dc != 0 {
            ReleaseDC(0, dc);
        }
        if available {
            return true;
        }
    }
    windows_displays().is_ok_and(|displays| !displays.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_binding(name: &str) -> GrantBinding {
        GrantBinding {
            access_grant_id: name.into(),
            session_grant_id: "session".into(),
            nonce: "test-nonce-12345678".into(),
        }
    }
    fn held_input(gate: &DesktopControlGate, binding: &GrantBinding) {
        gate.allow_bound_input(binding.clone());
        let mut inner = gate.inner.lock().unwrap();
        let input = inner.input_rate_limits.get_mut(binding).unwrap();
        input
            .post(DesktopInputEvent::PointerMove {
                sequence: 1,
                x: -50,
                y: 10,
            })
            .unwrap();
        input
            .post(DesktopInputEvent::PointerButton {
                sequence: 2,
                button: DesktopPointerButton::Secondary,
                down: true,
            })
            .unwrap();
        input
            .post(DesktopInputEvent::Key {
                sequence: 3,
                key_code: 0xe5,
                down: true,
            })
            .unwrap();
        input
            .post(DesktopInputEvent::Key {
                sequence: 4,
                key_code: 0x04,
                down: true,
            })
            .unwrap();
    }
    fn released() -> Vec<(DesktopInputEvent, Option<(i32, i32)>)> {
        TEST_INPUT.with(|events| {
            events
                .borrow()
                .iter()
                .copied()
                .filter(|(event, _)| {
                    matches!(
                        event,
                        DesktopInputEvent::Key { down: false, .. }
                            | DesktopInputEvent::PointerButton { down: false, .. }
                    )
                })
                .collect()
        })
    }

    #[test]
    fn binding_revocation_releases_keys_and_buttons_without_real_os_input() {
        let gate = DesktopControlGate::default();
        let binding = test_binding("a");
        held_input(&gate, &binding);
        gate.allow_bound_input(binding.clone()); // permission refresh preserves state and replay fence
        assert_eq!(
            gate.inner.lock().unwrap().input_rate_limits[&binding].highest_sequence,
            Some(4)
        );
        gate.revoke_bound_input(&binding);
        let ups = released();
        assert_eq!(ups.len(), 3);
        assert!(matches!(
            ups[0].0,
            DesktopInputEvent::Key {
                key_code: 0x04,
                down: false,
                ..
            }
        ));
        assert_eq!(ups[2].1, Some((-50, 10)));
        gate.revoke_bound_input(&binding);
        assert_eq!(released().len(), 3);
    }

    #[test]
    fn grant_revocation_also_releases_direct_bindings_without_pending_sessions() {
        let gate = DesktopControlGate::default();
        let a = test_binding("a");
        let b = test_binding("b");
        held_input(&gate, &a);
        held_input(&gate, &b);
        gate.cancel_access_grant("a");
        assert_eq!(released().len(), 3);
        assert!(gate
            .inner
            .lock()
            .unwrap()
            .input_rate_limits
            .contains_key(&b));
        gate.cancel_all();
        assert_eq!(released().len(), 6);
    }

    #[test]
    fn permission_reduction_releases_input_but_preserves_replay_fence() {
        let gate = DesktopControlGate::default();
        let binding = test_binding("a");
        held_input(&gate, &binding);
        gate.release_bound_input(&binding);
        assert_eq!(released().len(), 3);
        let mut inner = gate.inner.lock().unwrap();
        let input = inner.input_rate_limits.get_mut(&binding).unwrap();
        assert_eq!(
            input.post(DesktopInputEvent::Key {
                sequence: 4,
                key_code: 4,
                down: true
            }),
            Err(DesktopInputError::Replay)
        );
        input
            .post(DesktopInputEvent::Key {
                sequence: 5,
                key_code: 4,
                down: true,
            })
            .unwrap();
        input.count = 120;
        input
            .post(DesktopInputEvent::Key {
                sequence: 6,
                key_code: 4,
                down: false,
            })
            .unwrap();
        assert!(input.pressed_keys.is_empty());
    }

    #[test]
    fn native_repeat_and_click_count_preserve_gesture_semantics() {
        let mut input = InputRateLimiter::default();
        input
            .post(DesktopInputEvent::Key {
                sequence: 1,
                key_code: 4,
                down: true,
            })
            .unwrap();
        input
            .post(DesktopInputEvent::Key {
                sequence: 2,
                key_code: 4,
                down: true,
            })
            .unwrap();
        input
            .post(DesktopInputEvent::PointerMove {
                sequence: 3,
                x: 20,
                y: 20,
            })
            .unwrap();
        for (sequence, down) in [(4, true), (5, false), (6, true), (7, false)] {
            input
                .post(DesktopInputEvent::PointerButton {
                    sequence,
                    button: DesktopPointerButton::Primary,
                    down,
                })
                .unwrap();
        }
        TEST_INPUT_METADATA.with(|metadata| {
            let metadata = metadata.borrow();
            assert!(!metadata[0].0);
            assert!(metadata[1].0);
            assert_eq!(
                metadata[3..].iter().map(|item| item.1).collect::<Vec<_>>(),
                vec![1, 1, 2, 2]
            );
        });
        input.release_pressed();
    }

    #[test]
    fn common_hid_keys_have_cross_platform_mappings() {
        for usage in (0x04..=0x31)
            .chain(0x33..=0x65)
            .chain([0x67])
            .chain(0x68..=0x6f)
            .chain(0xe0..=0xe7)
        {
            assert!(mac_virtual_key(usage).is_some(), "macOS {usage:x}");
            assert!(linux_key_name(usage).is_some(), "Linux {usage:x}");
            assert!(windows_virtual_key(usage).is_some(), "Windows {usage:x}");
        }
        assert_eq!(mac_virtual_key(0xe5), Some(60));
        assert_eq!(windows_virtual_key(0xe6), Some(0xa5));
        assert_eq!(linux_key_name(0x58).as_deref(), Some("KP_Enter"));
    }

    #[test]
    fn jpeg_preview_is_genuinely_compressed_bounded_and_decodable() {
        let (width, height) = (2560_u32, 1440_u32);
        let mut pixels = vec![0; width as usize * height as usize * 4];
        for (index, pixel) in pixels.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            pixel.copy_from_slice(&[
                (index % 256) as u8,
                (index / width as usize % 256) as u8,
                80,
                255,
            ]);
        }
        // Exercise the actual bounded capture path used for Retina displays.
        let capture = bounded_bgra_frame(width, height, width as usize * 4, &pixels).unwrap();
        let raw_bytes = capture.pixels.len();
        let mut preview = jpeg_preview(capture, 70).unwrap();
        assert!(preview.width <= 1920 && preview.height <= 1080);
        assert!(preview.pixels.len() < raw_bytes / 4);
        preview.sequence = 42;
        let encoded = preview.encode().unwrap();
        assert_eq!(encoded[4], 2);
        assert_eq!(MediaFrame::decode(&encoded).unwrap(), preview);
        let decoded =
            image::load_from_memory_with_format(&preview.pixels, image::ImageFormat::Jpeg).unwrap();
        assert_eq!(
            (decoded.width(), decoded.height()),
            (preview.width, preview.height)
        );
        preview.width += 1;
        assert!(preview.validate().is_err());
        assert!(crate::ctun::DisplayCaptureRequest { display_index: 0 }
            .encode_preview(0)
            .is_err());
        let request = crate::ctun::DisplayCaptureRequest { display_index: 3 }
            .encode_preview(80)
            .unwrap();
        assert_eq!(
            crate::ctun::DisplayCaptureRequest::decode_preview(&request).unwrap(),
            (
                crate::ctun::DisplayCaptureRequest { display_index: 3 },
                false,
                Some(80)
            )
        );
    }

    #[test]
    fn jpeg_preview_low_bandwidth_scales_1080p_down_to_720p_and_shrinks_payload() {
        let (width, height) = (1920_u32, 1080_u32);
        let mut pixels = vec![0; width as usize * height as usize * 4];
        for (index, pixel) in pixels.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let x = (index % width as usize) as u8;
            let y = (index / width as usize) as u8;
            pixel.copy_from_slice(&[x ^ y, x.wrapping_mul(3), y.wrapping_mul(5), 255]);
        }
        let high_capture = CapturedScreenFrame {
            width,
            height,
            stride: width * 4,
            pixels: pixels.clone(),
        };
        let low_capture = CapturedScreenFrame {
            width,
            height,
            stride: width * 4,
            pixels,
        };
        let balanced = jpeg_preview(high_capture, 70).unwrap();
        let low_bw = jpeg_preview(low_capture, 45).unwrap();
        assert_eq!((balanced.width, balanced.height), (1920, 1080));
        assert_eq!((low_bw.width, low_bw.height), (1280, 720));
        assert!(low_bw.pixels.len() < balanced.pixels.len());
        let decoded =
            image::load_from_memory_with_format(&low_bw.pixels, image::ImageFormat::Jpeg).unwrap();
        assert_eq!((decoded.width(), decoded.height()), (1280, 720));
    }

    #[test]
    fn jpeg_preview_bounded_respects_explicit_resolution_caps() {
        let (width, height) = (1920_u32, 1080_u32);
        let pixels = vec![120_u8; width as usize * height as usize * 4];
        let frame_900 = CapturedScreenFrame {
            width,
            height,
            stride: width * 4,
            pixels: pixels.clone(),
        };
        let frame_720 = CapturedScreenFrame {
            width,
            height,
            stride: width * 4,
            pixels,
        };
        let cap_900 = jpeg_preview_bounded(frame_900, 70, Some((1600, 900))).unwrap();
        assert_eq!((cap_900.width, cap_900.height), (1600, 900));
        let cap_720 = jpeg_preview_bounded(frame_720, 70, Some((1280, 720))).unwrap();
        assert_eq!((cap_720.width, cap_720.height), (1280, 720));
    }

    #[test]
    fn capture_geometry_is_bounded_before_native_allocation() {
        assert!(validate_capture_geometry(1920, 1080, 1920 * 4).is_ok());
        assert!(validate_capture_geometry(16_384, 16_384, 16_384 * 4).is_err());
        assert!(validate_capture_geometry(1920, 1080, 1920 * 4 - 1).is_err());
    }

    #[test]
    fn high_resolution_displays_fit_the_existing_media_budget() {
        for (width, height) in [
            (1920, 1080),
            (2048, 1080),
            (2560, 1440),
            (3024, 1964),
            (3840, 2160),
            (2160, 3840),
            (7680, 4320),
            (16_384, 16_384),
        ] {
            assert!(validate_source_geometry(width, height, width as usize * 4).is_ok());
            let (scaled_width, scaled_height) = bounded_capture_dimensions(width, height).unwrap();
            assert!(scaled_width <= width && scaled_height <= height);
            assert!(validate_capture_geometry(
                scaled_width,
                scaled_height,
                scaled_width as usize * 4
            )
            .is_ok());
            // Integer rounding may change the aspect ratio by at most one
            // output pixel on either axis.
            let error = (i64::from(scaled_width) * i64::from(height)
                - i64::from(scaled_height) * i64::from(width))
            .abs();
            assert!(error <= i64::from(width.max(height)));
        }
        assert_eq!(
            bounded_capture_dimensions(1920, 1080).unwrap(),
            (1920, 1080)
        );
        assert!(bounded_capture_dimensions(0, 1080).is_err());
        assert!(bounded_capture_dimensions(16_385, 1080).is_err());
        assert!(validate_source_geometry(1, 2, usize::MAX).is_err());
    }

    #[test]
    fn bounded_capture_strips_padding_and_rejects_truncated_sources() {
        let source = [
            1, 2, 3, 4, 5, 6, 7, 8, 99, 99, 99, 99, 9, 10, 11, 12, 13, 14, 15, 16,
        ];
        let frame = bounded_bgra_frame(2, 2, 12, &source).unwrap();
        assert_eq!((frame.width, frame.height, frame.stride), (2, 2, 8));
        assert_eq!(frame.pixels, (1..=16).collect::<Vec<u8>>());
        assert!(bounded_bgra_frame(2, 2, 12, &source[..19]).is_err());
        assert!(bounded_bgra_frame(2, 2, 7, &source).is_err());
    }

    #[test]
    fn retina_capture_samples_correct_pixels_and_encodes_without_raising_limits() {
        let (width, height, stride) = (2560_u32, 1440_u32, 2560_usize * 4 + 16);
        let mut source = vec![0; stride * height as usize];
        for y in 0..height as usize {
            for x in 0..width as usize {
                source[y * stride + x * 4..y * stride + x * 4 + 4]
                    .copy_from_slice(&[x as u8, y as u8, 42, 255]);
            }
        }
        let frame = bounded_bgra_frame(width, height, stride, &source).unwrap();
        assert!(frame.width < width && frame.height < height);
        assert!(frame.pixels.len() <= MAX_CAPTURE_BYTES);
        for (x, y) in [
            (0, 0),
            (frame.width / 2, frame.height / 2),
            (frame.width - 1, frame.height - 1),
        ] {
            let offset = (y * frame.stride + x * 4) as usize;
            assert_eq!(
                &frame.pixels[offset..offset + 4],
                &[
                    (x as u64 * width as u64 / frame.width as u64) as u8,
                    (y as u64 * height as u64 / frame.height as u64) as u8,
                    42,
                    255
                ]
            );
        }
        let media = MediaFrame {
            sequence: 1,
            captured_at_micros: 1,
            width: frame.width,
            height: frame.height,
            stride: frame.stride,
            pixel_format: 1,
            pixels: frame.pixels,
        };
        let encoded = media.encode().unwrap();
        assert!(encoded.len() <= 8 * 1024 * 1024);
        assert_eq!(MediaFrame::decode(&encoded).unwrap().pixels, media.pixels);
    }

    #[test]
    fn exact_binding_needs_endpoint_consent_and_never_opens_a_path() {
        let gate = DesktopControlGate::default();
        let request = gate
            .request(
                "grant-a".into(),
                AccountId("controller".into()),
                DeviceId("endpoint".into()),
                DesktopMode::ScreenShare,
                30,
            )
            .unwrap();
        assert_eq!(
            gate.pending_binding(&request.request_id, false),
            Err(DesktopDenial::LocalConsentRequired)
        );
        assert_eq!(
            gate.pending_binding(&request.request_id, true).unwrap().0,
            "grant-a"
        );
        let stopped = gate.cancel(&request.request_id).unwrap();
        assert_eq!(stopped.state, DesktopSessionState::Cancelled);
        assert_eq!(stopped.path_state, "not_opened");
    }

    #[test]
    fn global_cancellation_closes_pending_and_streaming_sessions() {
        let gate = DesktopControlGate::default();
        let pending = gate
            .request(
                "grant-a".into(),
                AccountId("controller".into()),
                DeviceId("endpoint".into()),
                DesktopMode::ScreenShare,
                30,
            )
            .unwrap();
        let streaming = gate
            .request(
                "grant-b".into(),
                AccountId("controller".into()),
                DeviceId("endpoint".into()),
                DesktopMode::ScreenShare,
                30,
            )
            .unwrap();
        {
            let mut inner = gate.inner.lock().unwrap();
            inner
                .sessions
                .get_mut(&streaming.request_id)
                .unwrap()
                .status
                .state = DesktopSessionState::Streaming;
        }
        gate.cancel_all();
        assert_eq!(
            gate.status(&pending.request_id).unwrap().state,
            DesktopSessionState::Cancelled
        );
        assert_eq!(
            gate.status(&streaming.request_id).unwrap().state,
            DesktopSessionState::Cancelled
        );
    }

    #[test]
    fn stale_streaming_status_is_cancelled_and_cannot_admit_frames() {
        let gate = DesktopControlGate::default();
        let request = gate
            .request(
                "grant-a".into(),
                AccountId("controller".into()),
                DeviceId("endpoint".into()),
                DesktopMode::ScreenShare,
                1,
            )
            .unwrap();
        {
            let mut inner = gate.inner.lock().unwrap();
            let session = inner.sessions.get_mut(&request.request_id).unwrap();
            session.status.state = DesktopSessionState::Streaming;
            session.status.path_state = "ctun_media".into();
            session.status.expires_at = Utc::now() - Duration::seconds(1);
        }
        let status = gate.status(&request.request_id).unwrap();
        assert_eq!(status.state, DesktopSessionState::Cancelled);
        assert_eq!(status.path_state, "not_opened");
        assert!(gate.streaming_access_grant(&request.request_id).is_err());
    }

    #[test]
    fn desktop_input_replay_and_rate_limits_are_bounded_per_binding() {
        let mut limiter = InputRateLimiter::default();
        assert_eq!(
            limiter
                .admit(DesktopInputEvent::Key {
                    sequence: 1,
                    key_code: 1,
                    down: true,
                })
                .unwrap(),
            None
        );
        assert_eq!(
            limiter.admit(DesktopInputEvent::Key {
                sequence: 1,
                key_code: 1,
                down: false,
            }),
            Err(DesktopInputError::Replay)
        );
        for sequence in 2..=120 {
            assert_eq!(
                limiter
                    .admit(DesktopInputEvent::Key {
                        sequence,
                        key_code: 1,
                        down: true,
                    })
                    .unwrap(),
                None
            );
        }
        assert_eq!(
            limiter.admit(DesktopInputEvent::Key {
                sequence: 121,
                key_code: 1,
                down: true,
            }),
            Err(DesktopInputError::RateLimited)
        );
    }

    #[test]
    fn pointer_buttons_require_and_reuse_a_grant_bound_pointer_position() {
        let mut limiter = InputRateLimiter::default();
        assert_eq!(
            limiter.admit(DesktopInputEvent::PointerButton {
                sequence: 1,
                button: DesktopPointerButton::Primary,
                down: true,
            }),
            Err(DesktopInputError::PointerPositionUnavailable)
        );
        assert_eq!(
            limiter
                .admit(DesktopInputEvent::PointerMove {
                    sequence: 2,
                    x: 400,
                    y: 300,
                })
                .unwrap(),
            Some((400, 300))
        );
        assert_eq!(
            limiter
                .admit(DesktopInputEvent::PointerButton {
                    sequence: 3,
                    button: DesktopPointerButton::Primary,
                    down: true,
                })
                .unwrap(),
            Some((400, 300))
        );
    }

    #[test]
    fn rejected_admission_is_explicit_not_a_fake_session() {
        let gate = DesktopControlGate::default();
        let request = gate
            .request(
                "grant-a".into(),
                AccountId("controller".into()),
                DeviceId("endpoint".into()),
                DesktopMode::DesktopControl,
                30,
            )
            .unwrap();
        let status = gate.reject_transport(&request.request_id).unwrap();
        assert_eq!(status.state, DesktopSessionState::Rejected);
        assert!(status.rejection_reason.unwrap().contains("no screen share"));
    }

    #[test]
    fn windows_display_merge_prefers_dxgi_and_preserves_primary_and_gdi_fallback() {
        let dxgi = vec![
            WindowsDisplayInfo {
                left: 1920,
                top: 0,
                right: 3840,
                bottom: 1080,
                primary: false,
                device_name: r"\\.\DISPLAY2".into(),
            },
            WindowsDisplayInfo {
                left: 0,
                top: 0,
                right: 1920,
                bottom: 1080,
                primary: false,
                device_name: r"\\.\DISPLAY1".into(),
            },
        ];
        let gdi = vec![
            WindowsDisplayInfo {
                left: 0,
                top: 0,
                right: 1920,
                bottom: 1080,
                primary: true,
                device_name: r"\\.\DISPLAY1".into(),
            },
            WindowsDisplayInfo {
                left: 3840,
                top: 0,
                right: 5120,
                bottom: 720,
                primary: false,
                device_name: r"\\.\DISPLAY3".into(),
            },
        ];
        let merged = merge_windows_displays(dxgi, gdi);
        assert_eq!(merged.len(), 3);
        assert!(merged[0].primary);
        assert_eq!(merged[0].device_name, r"\\.\DISPLAY1");
        assert_eq!(merged[1].device_name, r"\\.\DISPLAY2");
        assert_eq!(merged[2].device_name, r"\\.\DISPLAY3");
    }

    #[test]
    fn all_black_frame_detector_ignores_alpha_and_detects_non_black_pixels() {
        let mut pixels = vec![0_u8; 32 * 32 * 4];
        for px in pixels.chunks_exact_mut(4) {
            px[3] = 255;
        }
        let black = CapturedScreenFrame {
            width: 32,
            height: 32,
            stride: 32 * 4,
            pixels: pixels.clone(),
        };
        assert!(is_frame_all_black(&black));

        pixels[0] = 12;
        let non_black = CapturedScreenFrame {
            width: 32,
            height: 32,
            stride: 32 * 4,
            pixels,
        };
        assert!(!is_frame_all_black(&non_black));
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "windows",
        target_os = "android"
    )))]
    #[test]
    fn unsupported_platform_capture_never_returns_a_placeholder_frame() {
        assert!(matches!(
            capture_main_display_frame(),
            Err(ScreenCaptureError::Unsupported)
        ));
    }
}
