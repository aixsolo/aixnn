//! Android remote-control bridge between Kotlin platform services and Rust CTUN transport.
//!
//! Coordinates two Android-specific capabilities without embedding Android UI inside Rust:
//! 1. Latest RGBA_8888 screen frames pushed by `ScreenCaptureService` (`MediaProjection`) are
//!    bounded and converted to packed BGRA (`CapturedScreenFrame`) to match CTUN's `pixel_format = 1`
//!    and `jpeg_preview` expectations.
//! 2. Typed `DesktopInputEvent` values validated by `DesktopControlGate` are serialized as compact
//!    JSON control commands polled by `AixnnNativeBridge` and executed via `AixnnAccessibilityService`.

use crate::ctun::{DesktopInputEvent, DesktopPointerButton};
use crate::desktop_control::{
    bounded_capture_dimensions, validate_source_geometry, CapturedScreenFrame, DesktopInputError,
    ScreenCaptureError,
};
use serde_json::json;
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, Ordering},
        Condvar, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

const MAX_COMMAND_QUEUE: usize = 64;

/// Logical/physical Android display metrics reported by Kotlin WindowManager.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AndroidDisplayMetrics {
    pub width: u32,
    pub height: u32,
    pub density_dpi: u32,
}

impl Default for AndroidDisplayMetrics {
    fn default() -> Self {
        Self {
            width: 1080,
            height: 1920,
            density_dpi: 420,
        }
    }
}

/// Platform-neutral Android key/navigation action derived from USB HID keyboard usage codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AndroidKeyAction {
    Text(char),
    Backspace,
    Enter,
    GlobalBack,
    GlobalHome,
    GlobalRecents,
}

struct QueuedCommand {
    is_pointer_move: bool,
    payload: String,
}

struct FrameSlot {
    sequence: u64,
    frame: Option<CapturedScreenFrame>,
    updated_at: Option<Instant>,
}

struct AndroidRemoteState {
    screen_capture_granted: AtomicBool,
    accessibility_granted: AtomicBool,
    display_metrics: Mutex<AndroidDisplayMetrics>,
    frame_slot: (Mutex<FrameSlot>, Condvar),
    command_queue: (Mutex<VecDeque<QueuedCommand>>, Condvar),
}

impl Default for AndroidRemoteState {
    fn default() -> Self {
        Self {
            screen_capture_granted: AtomicBool::new(false),
            accessibility_granted: AtomicBool::new(false),
            display_metrics: Mutex::new(AndroidDisplayMetrics::default()),
            frame_slot: (
                Mutex::new(FrameSlot {
                    sequence: 0,
                    frame: None,
                    updated_at: None,
                }),
                Condvar::new(),
            ),
            command_queue: (Mutex::new(VecDeque::new()), Condvar::new()),
        }
    }
}

fn state() -> &'static AndroidRemoteState {
    static STATE: OnceLock<AndroidRemoteState> = OnceLock::new();
    STATE.get_or_init(AndroidRemoteState::default)
}

/// Returns `(screen_capture_granted, accessibility_granted)`.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn permissions() -> (bool, bool) {
    let s = state();
    (
        s.screen_capture_granted.load(Ordering::Acquire),
        s.accessibility_granted.load(Ordering::Acquire),
    )
}

/// Updates live permission status reported by Android Kotlin services.
/// Clearing `screen_capture_granted` drops any buffered frame immediately so
/// revoked capture can never leak a stale screenshot.
pub fn set_permissions(screen_capture: bool, accessibility: bool) {
    let s = state();
    s.screen_capture_granted
        .store(screen_capture, Ordering::Release);
    s.accessibility_granted
        .store(accessibility, Ordering::Release);
    if !screen_capture {
        if let Ok(mut slot) = s.frame_slot.0.lock() {
            slot.frame = None;
            slot.updated_at = None;
        }
        s.frame_slot.1.notify_all();
    }
}

/// Returns the current primary display dimensions reported by Android.
pub fn display_metrics() -> AndroidDisplayMetrics {
    state()
        .display_metrics
        .lock()
        .map(|metrics| *metrics)
        .unwrap_or_default()
}

/// Updates primary display dimensions (ignored if zero/out-of-bounds).
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn set_display_metrics(width: u32, height: u32, density_dpi: u32) {
    if validate_source_geometry(width, height, width as usize * 4).is_err() || density_dpi == 0 {
        return;
    }
    if let Ok(mut metrics) = state().display_metrics.lock() {
        *metrics = AndroidDisplayMetrics {
            width,
            height,
            density_dpi,
        };
    }
}

/// Converts Android `PixelFormat.RGBA_8888` bytes into bounded packed BGRA
/// (`CapturedScreenFrame`) so both `jpeg_preview` and lossless CTUN screenshots
/// render exact colors without row-padding artifacts.
pub fn rgba_to_bounded_bgra_frame(
    width: u32,
    height: u32,
    row_stride: usize,
    rgba: &[u8],
) -> Result<CapturedScreenFrame, ScreenCaptureError> {
    validate_source_geometry(width, height, row_stride)?;
    let required = (height as usize - 1)
        .checked_mul(row_stride)
        .and_then(|offset| offset.checked_add(width as usize * 4))
        .ok_or(ScreenCaptureError::InvalidImage)?;
    if rgba.len() < required {
        return Err(ScreenCaptureError::InvalidImage);
    }
    let (output_width, output_height) = bounded_capture_dimensions(width, height)?;
    let output_stride = output_width as usize * 4;
    let mut pixels = vec![0u8; output_stride * output_height as usize];
    for y in 0..output_height as usize {
        let source_y = if output_height == height {
            y
        } else {
            y * height as usize / output_height as usize
        };
        let row_offset = source_y * row_stride;
        for x in 0..output_width as usize {
            let source_x = if output_width == width {
                x
            } else {
                x * width as usize / output_width as usize
            };
            let src = row_offset + source_x * 4;
            let dst = y * output_stride + x * 4;
            // Android ImageReader delivers RGBA; desktop_control expects BGRA.
            pixels[dst] = rgba[src + 2];
            pixels[dst + 1] = rgba[src + 1];
            pixels[dst + 2] = rgba[src];
            pixels[dst + 3] = rgba[src + 3];
        }
    }
    Ok(CapturedScreenFrame {
        width: output_width,
        height: output_height,
        stride: output_stride as u32,
        pixels,
    })
}

/// Stores a newly captured RGBA frame and wakes any blocked capture reader.
pub fn push_rgba_frame(
    width: u32,
    height: u32,
    row_stride: usize,
    rgba: &[u8],
) -> Result<(), ScreenCaptureError> {
    let frame = rgba_to_bounded_bgra_frame(width, height, row_stride, rgba)?;
    let s = state();
    let (lock, cv) = &s.frame_slot;
    let mut slot = lock.lock().map_err(|_| ScreenCaptureError::Unavailable)?;
    if !s.screen_capture_granted.load(Ordering::Acquire) {
        return Err(ScreenCaptureError::PermissionDenied);
    }
    slot.sequence = slot.sequence.saturating_add(1);
    slot.frame = Some(frame);
    slot.updated_at = Some(Instant::now());
    cv.notify_all();
    Ok(())
}

/// Returns the newest captured frame when MediaProjection permission is active,
/// waiting briefly if the first frame right after consent is still arriving.
pub fn capture_latest_frame(wait_timeout: Duration) -> Result<CapturedScreenFrame, ScreenCaptureError> {
    let s = state();
    if !s.screen_capture_granted.load(Ordering::Acquire) {
        return Err(ScreenCaptureError::PermissionDenied);
    }
    let (lock, cv) = &s.frame_slot;
    let mut slot = lock.lock().map_err(|_| ScreenCaptureError::Unavailable)?;
    if slot.frame.is_none() && !wait_timeout.is_zero() {
        let deadline = Instant::now() + wait_timeout;
        while slot.frame.is_none() && s.screen_capture_granted.load(Ordering::Acquire) {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (guard, timeout_res) = cv
                .wait_timeout(slot, remaining)
                .map_err(|_| ScreenCaptureError::Unavailable)?;
            slot = guard;
            if timeout_res.timed_out() {
                break;
            }
        }
    }
    if !s.screen_capture_granted.load(Ordering::Acquire) {
        return Err(ScreenCaptureError::PermissionDenied);
    }
    slot.frame.clone().ok_or(ScreenCaptureError::Unavailable)
}

fn enqueue_queued_command(command: QueuedCommand) {
    let (lock, cv) = &state().command_queue;
    if let Ok(mut queue) = lock.lock() {
        if queue.len() >= MAX_COMMAND_QUEUE {
            // Prefer evicting stale pointer-move samples before dropping taps/keys.
            if let Some(move_idx) = queue.iter().position(|item| item.is_pointer_move) {
                queue.remove(move_idx);
            } else {
                queue.pop_front();
            }
        }
        queue.push_back(command);
        cv.notify_all();
    }
}

/// Polls the next native command for Kotlin execution, waiting up to `timeout`.
pub fn poll_command(timeout: Duration) -> Option<String> {
    let (lock, cv) = &state().command_queue;
    let mut queue = lock.lock().ok()?;
    if queue.is_empty() && !timeout.is_zero() {
        let (guard, _) = cv.wait_timeout(queue, timeout).ok()?;
        queue = guard;
    }
    queue.pop_front().map(|item| item.payload)
}

#[cfg(target_os = "android")]
pub fn set_viewer_fullscreen(enabled: bool, orientation: &str) {
    enqueue_queued_command(QueuedCommand {
        is_pointer_move: false,
        payload: json!({ "type": "viewer_fullscreen", "enabled": enabled, "orientation": orientation }).to_string(),
    });
}

/// Requests Android UI to launch the MediaProjection consent dialog.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn request_screen_capture() {
    enqueue_queued_command(QueuedCommand {
        is_pointer_move: false,
        payload: json!({ "type": "request_screen_capture" }).to_string(),
    });
}

/// Requests Android ScreenCaptureService to stop foreground projection.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn stop_screen_capture() {
    enqueue_queued_command(QueuedCommand {
        is_pointer_move: false,
        payload: json!({ "type": "stop_screen_capture" }).to_string(),
    });
}

/// Opens Android Accessibility Settings so the user can enable Aixnn input injection.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn open_accessibility_settings() {
    enqueue_queued_command(QueuedCommand {
        is_pointer_move: false,
        payload: json!({ "type": "open_accessibility_settings" }).to_string(),
    });
}

/// Requests Android native bridge to hand a verified cached APK to the system package installer.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn install_apk(path: &str) {
    enqueue_queued_command(QueuedCommand {
        is_pointer_move: false,
        payload: json!({ "type": "install_apk", "path": path }).to_string(),
    });
}

/// Maps USB HID keyboard usage codes to Android accessibility actions or text characters.
pub fn hid_usage_to_android_action(usage: u16, shift: bool) -> Option<AndroidKeyAction> {
    match usage {
        0x29 => Some(AndroidKeyAction::GlobalBack),
        0x4A | 0xE3 | 0xE7 => Some(AndroidKeyAction::GlobalHome),
        0x65 => Some(AndroidKeyAction::GlobalRecents),
        0x2A => Some(AndroidKeyAction::Backspace),
        0x28 | 0x58 => Some(AndroidKeyAction::Enter),
        0x2C => Some(AndroidKeyAction::Text(' ')),
        0x04..=0x1D => {
            let offset = (usage - 0x04) as u8;
            let base = if shift { b'A' } else { b'a' };
            Some(AndroidKeyAction::Text((base + offset) as char))
        }
        0x1E..=0x27 => {
            let unshifted = [b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'0'];
            let shifted = [b'!', b'@', b'#', b'$', b'%', b'^', b'&', b'*', b'(', b')'];
            let idx = (usage - 0x1E) as usize;
            Some(AndroidKeyAction::Text(if shift {
                shifted[idx] as char
            } else {
                unshifted[idx] as char
            }))
        }
        0x2D => Some(AndroidKeyAction::Text(if shift { '_' } else { '-' })),
        0x2E => Some(AndroidKeyAction::Text(if shift { '+' } else { '=' })),
        0x2F => Some(AndroidKeyAction::Text(if shift { '{' } else { '[' })),
        0x30 => Some(AndroidKeyAction::Text(if shift { '}' } else { ']' })),
        0x31 => Some(AndroidKeyAction::Text(if shift { '|' } else { '\\' })),
        0x33 => Some(AndroidKeyAction::Text(if shift { ':' } else { ';' })),
        0x34 => Some(AndroidKeyAction::Text(if shift { '"' } else { '\'' })),
        0x35 => Some(AndroidKeyAction::Text(if shift { '~' } else { '`' })),
        0x36 => Some(AndroidKeyAction::Text(if shift { '<' } else { ',' })),
        0x37 => Some(AndroidKeyAction::Text(if shift { '>' } else { '.' })),
        0x38 => Some(AndroidKeyAction::Text(if shift { '?' } else { '/' })),
        0x54 => Some(AndroidKeyAction::Text('/')),
        0x55 => Some(AndroidKeyAction::Text('*')),
        0x56 => Some(AndroidKeyAction::Text('-')),
        0x57 => Some(AndroidKeyAction::Text('+')),
        0x59..=0x61 => Some(AndroidKeyAction::Text((b'1' + (usage - 0x59) as u8) as char)),
        0x62 => Some(AndroidKeyAction::Text('0')),
        0x63 => Some(AndroidKeyAction::Text('.')),
        _ => None,
    }
}

/// Converts a validated CTUN `DesktopInputEvent` into a Kotlin command when
/// `AixnnAccessibilityService` is enabled.
pub fn enqueue_desktop_input(
    event: DesktopInputEvent,
    pointer_position: Option<(i32, i32)>,
    _pressed_buttons: &[DesktopPointerButton],
    pressed_keys: &[u16],
) -> Result<(), DesktopInputError> {
    if permissions() != (true, true) {
        return Err(DesktopInputError::PermissionDenied);
    }
    let command = match event {
        DesktopInputEvent::PointerMove { x, y, .. } => QueuedCommand {
            is_pointer_move: true,
            payload: json!({
                "type": "pointer_move",
                "x": x,
                "y": y,
            })
            .to_string(),
        },
        DesktopInputEvent::PointerButton { button, down, .. } => {
            let (x, y) = pointer_position.unwrap_or((0, 0));
            let button_name = match button {
                DesktopPointerButton::Primary => "primary",
                DesktopPointerButton::Secondary => "secondary",
                DesktopPointerButton::Middle => "middle",
            };
            QueuedCommand {
                is_pointer_move: false,
                payload: json!({
                    "type": "pointer_button",
                    "button": button_name,
                    "down": down,
                    "x": x,
                    "y": y,
                })
                .to_string(),
            }
        }
        DesktopInputEvent::Scroll {
            horizontal,
            vertical,
            ..
        } => {
            let (x, y) = pointer_position.unwrap_or_else(|| {
                let m = display_metrics();
                ((m.width / 2) as i32, (m.height / 2) as i32)
            });
            QueuedCommand {
                is_pointer_move: false,
                payload: json!({
                    "type": "scroll",
                    "x": x,
                    "y": y,
                    "dx": horizontal,
                    "dy": vertical,
                })
                .to_string(),
            }
        }
        DesktopInputEvent::Key { key_code, down, .. } => {
            // Only inject character/navigation actions on key-down to avoid duplicate
            // accessibility actions; modifiers (Shift) remain tracked in `pressed_keys`.
            if !down {
                return Ok(());
            }
            let shift = pressed_keys.contains(&0xE1) || pressed_keys.contains(&0xE5);
            let Some(action) = hid_usage_to_android_action(key_code, shift) else {
                return Ok(());
            };
            let payload = match action {
                AndroidKeyAction::Text(ch) => json!({
                    "type": "key",
                    "action": "text",
                    "text": ch.to_string(),
                }),
                AndroidKeyAction::Backspace => json!({ "type": "key", "action": "backspace" }),
                AndroidKeyAction::Enter => json!({ "type": "key", "action": "enter" }),
                AndroidKeyAction::GlobalBack => json!({ "type": "key", "action": "global_back" }),
                AndroidKeyAction::GlobalHome => json!({ "type": "key", "action": "global_home" }),
                AndroidKeyAction::GlobalRecents => {
                    json!({ "type": "key", "action": "global_recents" })
                }
            };
            QueuedCommand {
                is_pointer_move: false,
                payload: payload.to_string(),
            }
        }
    };
    enqueue_queued_command(command);
    Ok(())
}

#[cfg(target_os = "android")]
mod jni_bridge {
    use super::*;
    use jni::objects::{JByteArray, JClass, JObject};
    use jni::sys::{jboolean, jint, jobject};
    use jni::JNIEnv;

    #[no_mangle]
    pub extern "system" fn Java_com_aixnew_aixnn_AixnnNativeBridge_nativeHardwareAvc(
        mut env: JNIEnv, _class: JClass, name: jni::objects::JString, color: jint,
    ) {
        if matches!(color, 19 | 21) {
            if let Ok(value) = env.get_string(&name) {
                let _ = crate::native_video::ANDROID_ENCODER.set((color, value.into()));
            }
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_aixnew_aixnn_AixnnNativeBridge_nativeCaptureInterval(
        _env: JNIEnv, _class: JClass,
    ) -> jint {
        if crate::native_video::ACTIVE_STREAMS.load(Ordering::Relaxed) > 0 { 6 } else { 66 }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_aixnew_aixnn_AixnnNativeBridge_nativeSetPermissions(
        _env: JNIEnv,
        _class: JClass,
        screen_capture: jboolean,
        accessibility: jboolean,
    ) {
        set_permissions(screen_capture != 0, accessibility != 0);
        crate::android_diag_log(&format!(
            "android_remote_control permissions: screen_capture={} accessibility={}",
            screen_capture != 0,
            accessibility != 0
        ));
    }

    #[no_mangle]
    pub extern "system" fn Java_com_aixnew_aixnn_AixnnNativeBridge_nativeSetDisplayMetrics(
        _env: JNIEnv,
        _class: JClass,
        width: jint,
        height: jint,
        density_dpi: jint,
    ) {
        if width > 0 && height > 0 && density_dpi > 0 {
            set_display_metrics(width as u32, height as u32, density_dpi as u32);
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_aixnew_aixnn_AixnnNativeBridge_nativePushScreenFrame(
        env: JNIEnv,
        _class: JClass,
        width: jint,
        height: jint,
        row_stride: jint,
        rgba: JByteArray,
    ) {
        if width <= 0 || height <= 0 || row_stride <= 0 {
            return;
        }
        if let Ok(bytes) = env.convert_byte_array(&rgba) {
            let _ = push_rgba_frame(width as u32, height as u32, row_stride as usize, &bytes);
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_aixnew_aixnn_AixnnNativeBridge_nativePollCommand(
        env: JNIEnv,
        _class: JClass,
        timeout_ms: jint,
    ) -> jobject {
        let wait = Duration::from_millis(timeout_ms.clamp(0, 5000) as u64);
        match poll_command(wait) {
            Some(cmd) => env
                .new_string(cmd)
                .map(|s| s.into_raw())
                .unwrap_or_else(|_| JObject::null().into_raw()),
            None => JObject::null().into_raw(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_guard() -> std::sync::MutexGuard<'static, ()> {
        // Tests share process-global state; serialize mutations across parallel test threads.
        static GUARD: OnceLock<Mutex<()>> = OnceLock::new();
        GUARD
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn rgba_to_bgra_swaps_channels_and_strips_row_padding() {
        let _g = test_guard();
        // 2x2 RGBA image with row_stride = 12 (8 pixel bytes + 4 bytes alignment padding per row)
        let mut rgba = vec![0u8; 24];
        // Row 0: Pixel(0,0) = RGBA(10, 20, 30, 255), Pixel(1,0) = RGBA(40, 50, 60, 255)
        rgba[0..8].copy_from_slice(&[10, 20, 30, 255, 40, 50, 60, 255]);
        // Row 1 (starts at byte 12): Pixel(0,1) = RGBA(70, 80, 90, 255), Pixel(1,1) = RGBA(100, 110, 120, 255)
        rgba[12..20].copy_from_slice(&[70, 80, 90, 255, 100, 110, 120, 255]);

        let frame = rgba_to_bounded_bgra_frame(2, 2, 12, &rgba).unwrap();
        assert_eq!(frame.width, 2);
        assert_eq!(frame.height, 2);
        assert_eq!(frame.stride, 8);
        assert_eq!(
            frame.pixels,
            vec![
                30, 20, 10, 255, 60, 50, 40, 255, // Row 0 BGRA
                90, 80, 70, 255, 120, 110, 100, 255 // Row 1 BGRA
            ]
        );
    }

    #[test]
    fn hid_usage_maps_text_backspace_enter_and_global_nav() {
        assert_eq!(
            hid_usage_to_android_action(0x04, false),
            Some(AndroidKeyAction::Text('a'))
        );
        assert_eq!(
            hid_usage_to_android_action(0x04, true),
            Some(AndroidKeyAction::Text('A'))
        );
        assert_eq!(
            hid_usage_to_android_action(0x1E, true),
            Some(AndroidKeyAction::Text('!'))
        );
        assert_eq!(
            hid_usage_to_android_action(0x2A, false),
            Some(AndroidKeyAction::Backspace)
        );
        assert_eq!(
            hid_usage_to_android_action(0x28, false),
            Some(AndroidKeyAction::Enter)
        );
        assert_eq!(
            hid_usage_to_android_action(0x29, false),
            Some(AndroidKeyAction::GlobalBack)
        );
        assert_eq!(
            hid_usage_to_android_action(0xE3, false),
            Some(AndroidKeyAction::GlobalHome)
        );
    }

    #[test]
    fn capture_latest_frame_enforces_permission_and_returns_pushed_frame() {
        let _g = test_guard();
        set_permissions(false, false);
        assert!(matches!(
            capture_latest_frame(Duration::ZERO),
            Err(ScreenCaptureError::PermissionDenied)
        ));

        set_permissions(true, false);
        push_rgba_frame(1, 1, 4, &[200, 100, 50, 255]).unwrap();
        let captured = capture_latest_frame(Duration::from_millis(50)).unwrap();
        assert_eq!(captured.pixels, vec![50, 100, 200, 255]);

        set_permissions(false, false);
        assert!(matches!(
            capture_latest_frame(Duration::ZERO),
            Err(ScreenCaptureError::PermissionDenied)
        ));
    }

    #[test]
    fn command_queue_delivers_and_enforces_accessibility_gate() {
        let _g = test_guard();
        // Drain any leftover commands from prior tests.
        while poll_command(Duration::ZERO).is_some() {}

        set_permissions(false, false);
        let denied = enqueue_desktop_input(
            DesktopInputEvent::PointerMove {
                sequence: 1,
                x: 100,
                y: 200,
            },
            Some((100, 200)),
            &[],
            &[],
        );
        assert_eq!(denied, Err(DesktopInputError::PermissionDenied));

        set_permissions(false, true);
        assert_eq!(
            enqueue_desktop_input(
                DesktopInputEvent::PointerMove { sequence: 2, x: 5, y: 6 },
                Some((5, 6)), &[], &[],
            ),
            Err(DesktopInputError::PermissionDenied)
        );
        set_permissions(true, true);
        enqueue_desktop_input(
            DesktopInputEvent::PointerMove {
                sequence: 2,
                x: 320,
                y: 640,
            },
            Some((320, 640)),
            &[],
            &[],
        )
        .unwrap();
        let polled = poll_command(Duration::from_millis(50)).unwrap();
        assert!(polled.contains("\"pointer_move\""));
        assert!(polled.contains("320"));
        set_permissions(false, false);
    }

    #[test]
    fn install_apk_enqueues_expected_command() {
        let _g = test_guard();
        while poll_command(Duration::ZERO).is_some() {}

        let apk_path = "/data/user/0/com.aixnew.aixnn/cache/updates/AixNN_0.1.6_arm64.apk";
        install_apk(apk_path);
        let polled = poll_command(Duration::from_millis(50)).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&polled).unwrap();
        assert_eq!(parsed["type"], "install_apk");
        assert_eq!(parsed["path"], apk_path);
    }
}
