//! Optional FFmpeg adapter: fixed default device, no shell, paths or user arguments.
//! Missing FFmpeg or unsupported device drivers produce Unavailable, never fake frames.
use super::{Arc, Capture, MAX_JPEG_BYTES};
use std::{
    io::Read,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
pub(super) fn capture(capture: Arc<Capture>) -> Result<(), String> {
    if capture.should_stop() {
        return Ok(());
    }
    let mut command = Command::new("ffmpeg");
    // Suppress Windows console window allocation when capturing frames via ffmpeg.exe.
    crate::configure_background_command(&mut command);
    command.args(["-nostdin", "-hide_banner", "-loglevel", "error"]);
    #[cfg(target_os = "linux")]
    {
        let device = linux_devices()?
            .into_iter()
            .nth(capture.device_index as usize)
            .ok_or("Selected camera is unavailable")?;
        command
            .args(["-f", "v4l2", "-video_size", "640x480", "-i"])
            .arg(device);
    }
    #[cfg(target_os = "windows")]
    {
        let devices = super::dshow::discover(|| capture.should_stop())?;
        let device = devices
            .get(capture.device_index as usize)
            .ok_or("Selected camera is unavailable")?;
        let ordinal = devices[..capture.device_index as usize]
            .iter()
            .filter(|name| *name == device)
            .count();
        command.arg("-video_device_number").arg(ordinal.to_string());
        if capture.should_stop() {
            return Ok(());
        }
        command
            .args(["-f", "dshow", "-i"])
            .arg(format!("video={device}"));
    }
    command.args([
        "-an",
        "-vf",
        "scale=640:480,fps=5",
        "-c:v",
        "mjpeg",
        "-q:v",
        "6",
        "-f",
        "image2pipe",
        "pipe:1",
    ]);
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| {
            "Camera capture requires FFmpeg on PATH with the operating system camera input enabled"
                .to_string()
        })?;
    crate::child_process_guard::bind_child_to_app_lifecycle(&mut child)?;
    let mut output = child.stdout.take().ok_or("Camera output unavailable")?;
    let (send, receive) = mpsc::sync_channel(1);
    let reader = thread::spawn(move || {
        let mut jpeg = Vec::with_capacity(32 * 1024);
        let mut chunk = [0u8; 8192];
        let mut previous = 0;
        let mut collecting = false;
        while let Ok(count) = output.read(&mut chunk) {
            if count == 0 {
                break;
            }
            for &byte in &chunk[..count] {
                if previous == 255 && byte == 216 {
                    jpeg.clear();
                    jpeg.push(255);
                    collecting = true;
                }
                if collecting {
                    jpeg.push(byte);
                    if jpeg.len() > MAX_JPEG_BYTES {
                        jpeg.clear();
                        collecting = false;
                    } else if previous == 255 && byte == 217 {
                        let frame = std::mem::take(&mut jpeg);
                        // A full channel drops this frame; the producer cannot block teardown.
                        if let Err(mpsc::TrySendError::Disconnected(_)) = send.try_send(frame) {
                            return;
                        }
                        collecting = false;
                    }
                }
                previous = byte;
            }
        }
    });
    let mut last_frame = Instant::now();
    let result = loop {
        if capture.should_stop() {
            break Ok(());
        }
        match receive.recv_timeout(Duration::from_millis(50)) {
            Ok(jpeg) => { capture.running(); capture.push(&jpeg); last_frame = Instant::now(); }
            Err(mpsc::RecvTimeoutError::Disconnected) => break Err("The default camera could not provide JPEG frames; check camera access, device availability and FFmpeg camera support".into()),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if last_frame.elapsed() > Duration::from_secs(8) {
            break Err("Default camera stopped producing frames".into());
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    drop(receive);
    let _ = reader.join();
    result
}

#[cfg(target_os = "linux")]
fn linux_devices() -> Result<Vec<std::path::PathBuf>, String> {
    use std::os::unix::fs::FileTypeExt;
    let mut devices = Vec::new();
    for number in 0..64 {
        let path = std::path::PathBuf::from(format!("/dev/video{number}"));
        // sysfs capability index 0 is the primary video node, avoiding metadata-only nodes.
        if std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_char_device())
            && std::fs::read_to_string(format!("/sys/class/video4linux/video{number}/index"))
                .is_ok_and(|index| index.trim() == "0")
        {
            devices.push(path);
            if devices.len() == 32 {
                break;
            }
        }
    }
    Ok(devices)
}
pub(super) fn devices() -> Result<Vec<super::CameraDevice>, String> {
    #[cfg(target_os = "windows")]
    let names = super::dshow::discover(|| false)?;
    #[cfg(target_os = "linux")]
    let names: Vec<String> = linux_devices()?
        .iter()
        .map(|path| {
            let node = path.file_name().unwrap().to_string_lossy();
            std::fs::read_to_string(format!("/sys/class/video4linux/{node}/name"))
                .unwrap_or_else(|_| "Camera".into())
                .trim()
                .chars()
                .take(128)
                .collect()
        })
        .collect();
    Ok(names
        .into_iter()
        .enumerate()
        .map(|(index, name)| super::CameraDevice {
            index: index as u32,
            name,
        })
        .collect())
}
