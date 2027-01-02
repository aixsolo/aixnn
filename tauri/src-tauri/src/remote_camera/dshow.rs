//! Enumerate native DirectShow video devices before selecting the first camera.
//! Enumeration opens no capture stream. Output, lifetime, and device names are bounded.
#[cfg(target_os = "windows")]
use std::{
    io::Read,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
#[cfg(target_os = "windows")]
const MAX_DISCOVERY_BYTES: usize = 64 * 1024;
pub(super) fn video_devices(output: &str) -> Vec<String> {
    let mut devices = Vec::new();
    let mut video_section = false;
    for line in output.lines() {
        // Only consume FFmpeg's device logger, never unrelated quoted errors.
        let Some((prefix, entry)) = line.split_once(']') else {
            continue;
        };
        if !prefix.starts_with("[dshow @ ") {
            continue;
        }
        let entry = entry.trim();
        if entry.starts_with("DirectShow video devices") {
            video_section = true;
            continue;
        }
        if entry.starts_with("DirectShow audio devices") {
            video_section = false;
            continue;
        }
        if !entry.starts_with('"') {
            continue;
        } // skips alternative device names
        let Some(close) = entry.rfind('"').filter(|&index| index > 0) else {
            continue;
        };
        let suffix = entry[close + 1..].trim();
        let video_type = suffix
            .strip_prefix('(')
            .and_then(|value| value.strip_suffix(')'))
            .is_some_and(|types| types.split(',').any(|kind| kind.trim() == "video"));
        if !(video_type || suffix.is_empty() && video_section) {
            continue;
        }
        let name = &entry[1..close];
        // FFmpeg's DirectShow input grammar splits ':' into additional devices.
        // Skip such a name rather than risk selecting an audio source as well.
        if !name.is_empty()
            && name.len() <= 1024
            && !name.contains(':')
            && !name.chars().any(char::is_control)
        {
            devices.push(name.to_owned());
            if devices.len() == 32 {
                break;
            }
        }
    }
    devices
}
#[cfg(test)]
fn first_video_device(output: &str) -> Option<String> {
    video_devices(output).into_iter().next()
}
#[cfg(target_os = "windows")]
pub(super) fn discover(should_stop: impl Fn() -> bool) -> Result<Vec<String>, String> {
    if should_stop() {
        return Err("Camera discovery cancelled".into());
    }
    let mut command = Command::new("ffmpeg");
    command
        .args([
            "-nostdin",
            "-hide_banner",
            "-f",
            "dshow",
            "-list_devices",
            "true",
            "-i",
            "dummy",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // Prevent DirectShow camera discovery via ffmpeg.exe from flashing a console window on Windows.
    crate::configure_background_command(&mut command);
    let mut child = command.spawn().map_err(|_| {
        "Windows camera capture requires FFmpeg with DirectShow support on PATH".to_string()
    })?;
    crate::child_process_guard::bind_child_to_app_lifecycle(&mut child)?;
    let stderr = child
        .stderr
        .take()
        .ok_or("Camera discovery output unavailable")?;
    let (send, receive) = mpsc::sync_channel(1);
    let reader = thread::spawn(move || {
        let mut bytes = Vec::with_capacity(4096);
        let result = stderr
            .take(MAX_DISCOVERY_BYTES as u64 + 1)
            .read_to_end(&mut bytes);
        let _ = send.send(result.map(|_| bytes));
    });
    let started = Instant::now();
    let result = loop {
        if should_stop() {
            break Err("Camera discovery cancelled".into());
        }
        if started.elapsed() >= Duration::from_secs(5) {
            break Err("Windows camera discovery timed out".into());
        }
        match receive.recv_timeout(Duration::from_millis(25)) {
            Ok(Ok(bytes)) if bytes.len() <= MAX_DISCOVERY_BYTES => {
                break std::str::from_utf8(&bytes)
                    .map(video_devices)
                    .map_err(|_| "Invalid camera discovery text".into());
            }
            Ok(_) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                break Err("Windows camera discovery output unavailable or exceeds limit".into())
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    };
    // list_devices normally exits with failure after listing; exit status is not
    // an availability signal. Always reap it, including timeout and cancellation.
    let _ = child.kill();
    let _ = child.wait();
    drop(receive);
    let _ = reader.join();
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn discovers_all_video_devices_without_audio() {
        let listing = "[dshow @ a] \"Cam A\" (video)\n[dshow @ a] \"Mic\" (audio)\n[dshow @ a] \"Cam B\" (video)\n[dshow @ a] \"Cam A\" (video)";
        assert_eq!(video_devices(listing), vec!["Cam A", "Cam B", "Cam A"]);
    }
    #[test]
    fn modern_listing_selects_video_only_and_preserves_native_quotes() {
        let listing = "[dshow @ 0x123] \"Microphone (USB)\" (audio)\n[dshow @ 0x123] Alternative name \"@device_cm_audio\"\n[dshow @ 0x123] \"Camera \"Pro\" USB\" (video)\n[dshow @ 0x123] \"Second camera\" (video)";
        assert_eq!(
            first_video_device(listing).as_deref(),
            Some("Camera \"Pro\" USB")
        );
    }
    #[test]
    fn legacy_listing_obeys_audio_video_headings_and_ignores_alternatives() {
        let listing = "[dshow @ abc] DirectShow audio devices\n[dshow @ abc] \"Mic\"\n[dshow @ abc] DirectShow video devices (some may be both video and audio devices)\n[dshow @ abc] Alternative name \"@device_cam\"\n[dshow @ abc] \"Integrated Camera\"\n[dshow @ abc] DirectShow audio devices\n[dshow @ abc] \"Another Mic\"";
        assert_eq!(
            first_video_device(listing).as_deref(),
            Some("Integrated Camera")
        );
        assert_eq!(
            first_video_device("[dshow @ a] DirectShow audio devices\n[dshow @ a] \"Only Mic\""),
            None
        );
    }
    #[test]
    fn multi_media_camera_remains_video_only() {
        assert_eq!(
            first_video_device("[dshow @ a] \"Webcam\" (video, audio)").as_deref(),
            Some("Webcam")
        );
    }
    #[test]
    fn malformed_nonvideo_and_device_grammar_injection_are_rejected() {
        for listing in [
            "[other @ a] \"Camera\" (video)",
            "[dshow @ a] \"Camera\" (audio)",
            "[dshow @ a] \"Unterminated (video)",
            "[dshow @ a] \"Cam:audio=Mic\" (video)",
            "[dshow @ a] \"\" (video)",
        ] {
            assert_eq!(first_video_device(listing), None);
        }
    }
}
