//! Thread-confined native H.264 encoders. Only compressed access units cross
//! into async CTUN. Dropping the receiver cancels capture and releases the GPU.
use crate::{desktop_control as capture, desktop_stream::Preview};
use std::{
    ffi::{c_char, c_void, CString},
    ptr::NonNull,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

extern "C" {
    fn ax_open(
        w: i32,
        h: i32,
        fps: i32,
        bitrate: i32,
        backend: i32,
        device: *const c_char,
    ) -> *mut c_void;
    fn ax_encode(session: *mut c_void, bgra: *const u8, out: *mut u8, capacity: i32) -> i32;
    #[cfg(windows)]
    fn ax_presented(session: *mut c_void) -> i32;
    #[cfg(windows)]
    fn ax_using_wgc(session: *mut c_void) -> i32;
    #[cfg(windows)]
    fn ax_capture_error(session: *mut c_void) -> i32;
    fn ax_close(session: *mut c_void);
}
struct Encoder(NonNull<c_void>);
impl Drop for Encoder {
    fn drop(&mut self) {
        unsafe { ax_close(self.0.as_ptr()) }
    }
}
pub(crate) struct Unit {
    pub w: u16,
    pub h: u16,
    pub data: Vec<u8>,
    #[cfg(windows)]
    presented: i32,
}
#[cfg(target_os = "android")]
pub(crate) static ANDROID_ENCODER: std::sync::OnceLock<(i32, String)> = std::sync::OnceLock::new();

#[cfg(target_os = "android")]
pub(crate) static ACTIVE_STREAMS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(target_os = "android")]
struct ActiveStream;
#[cfg(target_os = "android")]
impl Drop for ActiveStream {
    fn drop(&mut self) {
        ACTIVE_STREAMS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

fn backends() -> Vec<(i32, &'static str)> {
    #[cfg(windows)]
    return vec![(0, "NVENC"), (1, "MediaFoundation")];
    #[cfg(target_vendor = "apple")]
    return vec![(0, "VideoToolbox")];
    #[cfg(target_os = "android")]
    return ANDROID_ENCODER
        .get()
        .map(|(fmt, _)| vec![(*fmt, "MediaCodec")])
        .unwrap_or_default();
    #[cfg(target_os = "linux")]
    return vec![
        (0, "nvh264enc"),
        (1, "vah264enc"),
        (2, "vaapih264enc"),
        (3, "qsvh264enc"),
        (4, "v4l2h264enc"),
    ];
}
fn dimensions(width: u32, height: u32, opts: Preview) -> (u16, u16) {
    let scale = (f64::from(opts.width) / width as f64)
        .min(f64::from(opts.height) / height as f64)
        .min(2560.0 / width.max(height) as f64)
        .min(1440.0 / width.min(height) as f64)
        .min(1.);
    (
        (width as f64 * scale) as u16 & !1,
        (height as f64 * scale) as u16 & !1,
    )
}
fn packed(
    frame: &capture::CapturedScreenFrame,
    w: u16,
    h: u16,
) -> Option<std::borrow::Cow<'_, [u8]>> {
    let (w, h) = (w as usize, h as usize);
    let (sw, sh, stride) = (
        frame.width as usize,
        frame.height as usize,
        frame.stride as usize,
    );
    if sw == 0
        || sh == 0
        || stride < sw.checked_mul(4)?
        || frame.pixels.len() < sh.checked_mul(stride)?
    {
        return None;
    }
    if sw == w && sh == h && stride == w * 4 {
        return Some((&frame.pixels[..]).into());
    }
    let mut result = vec![0; w * h * 4];
    let offsets: Vec<_> = (0..w).map(|x| x * sw / w * 4).collect();
    for (y, row) in result.chunks_exact_mut(w * 4).enumerate() {
        let src = &frame.pixels[(y * sh / h) * stride..];
        for (&offset, dst) in offsets.iter().zip(row.chunks_exact_mut(4)) {
            dst.copy_from_slice(&src[offset..offset + 4]);
        }
    }
    Some(result.into())
}

fn headers(data: &[u8]) -> (bool, bool, bool) {
    let (mut sps, mut pps, mut idr) = (false, false, false);
    for unit in data.windows(4).filter(|s| s[..3] == [0, 0, 1]) {
        match unit[3] & 31 {
            7 => sps = true,
            8 => pps = true,
            5 => idr = true,
            _ => {}
        }
    }
    (sps, pps, idr)
}

pub(crate) fn start(
    opts: Preview,
    permitted: impl Fn() -> bool + Send + 'static,
) -> mpsc::Receiver<Unit> {
    let (tx, rx) = mpsc::channel(1);
    let runtime = tokio::runtime::Handle::current();
    let run = move || {
        let active = || !tx.is_closed() && permitted();
        if !active()
            || capture::privacy_status().screen_capture != capture::PermissionState::Granted
        {
            return;
        }
        let Ok(displays) = capture::enumerate_displays() else {
            return;
        };
        let Some(display) = displays.iter().find(|d| d.index == opts.display) else {
            return;
        };
        #[cfg(not(target_os = "android"))]
        let (w, h) = dimensions(display.width, display.height, opts);
        // Android reports physical touch coordinates separately from the
        // MediaProjection buffer. Never upscale a bounded capture.
        #[cfg(target_os = "android")]
        let (w, h) = {
            let Ok(source) = capture::capture_display_frame(display.index) else {
                return;
            };
            dimensions(source.width, source.height, opts)
        };
        if w < 16 || h < 16 {
            return;
        }
        let rate = (i32::from(opts.quality) * i32::from(opts.fps) / 280).clamp(3, 48) * 1_000_000;
        let mut bits = vec![0; crate::desktop_stream::MAX_PACKET];
        for (backend, label) in backends() {
            if !active() {
                return;
            }
            #[cfg(windows)]
            let name = capture::stream_output(opts.display)
                .filter(|&(_, width, height)| backend == 0 && (width, height) == (w, h))
                .map(|(index, _, _)| index.to_string());
            #[cfg(target_os = "android")]
            let name = ANDROID_ENCODER.get().map(|(_, name)| name.clone());
            #[cfg(not(any(windows, target_os = "android")))]
            let name: Option<String> = None;
            let device = name.and_then(|s| CString::new(s).ok());
            let mut direct = cfg!(windows) && backend == 0 && device.is_some();
            let Some(handle) = NonNull::new(unsafe {
                ax_open(
                    w.into(),
                    h.into(),
                    opts.fps.into(),
                    rate,
                    backend,
                    device.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                )
            }) else {
                continue;
            };
            let encoder = Encoder(handle);
            #[cfg(target_os = "android")]
            let _stream = {
                ACTIVE_STREAMS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                ActiveStream
            };
            let mut first = true;
            let mut next = Instant::now();
            let mut last = next;
            let mut empty = 0;
            let mut sample = next;
            let mut encoded = 0u32;
            let mut byte_count = 0usize;
            #[cfg(windows)]
            let mut fresh = 0u32;
            #[cfg(windows)]
            let mut uploading = false;
            while active() {
                std::thread::sleep(next.saturating_duration_since(Instant::now()));
                // Reserve space before capture. Blocking after encoding would
                // retain an additional stale reference picture during stalls.
                let permit = match tx.try_reserve() {
                    Ok(permit) => permit,
                    Err(mpsc::error::TrySendError::Closed(_)) => return,
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        let Ok(permit) = runtime.block_on(tx.reserve()) else {
                            return;
                        };
                        permit
                    }
                };
                if !active() {
                    return;
                }
                next = (next + opts.period()).max(Instant::now());
                #[cfg(any(target_vendor = "apple", target_os = "android"))]
                if capture::privacy_status().screen_capture != capture::PermissionState::Granted {
                    return;
                }
                let frame = if direct {
                    None
                } else {
                    let Ok(frame) = capture::capture_display_frame(opts.display) else {
                        return;
                    };
                    Some(frame)
                };
                let input = frame.as_ref().and_then(|f| packed(f, w, h));
                if !direct && input.is_none() {
                    return;
                }
                let encode = |input: *const u8, bits: &mut [u8]| unsafe {
                    ax_encode(
                        encoder.0.as_ptr(),
                        input,
                        bits.as_mut_ptr(),
                        bits.len() as i32,
                    )
                };
                let n = encode(input.as_ref().map_or(std::ptr::null(), |buf| buf.as_ptr()), &mut bits);
                #[cfg(windows)]
                let n = if n == -3 && direct {
                    if !uploading {
                        let code = unsafe { ax_capture_error(encoder.0.as_ptr()) } as u32;
                        capture::append_desktop_stream_diag(&format!(
                            "preview GPU warming up hr=0x{code:08x}, temporary GDI upload"
                        ));
                        uploading = true;
                    }
                    if !active() {
                        return;
                    }
                    let Ok(raw) = capture::capture_preview_upload(opts.display) else {
                        if last.elapsed() >= Duration::from_millis(850) {
                            return;
                        }
                        continue;
                    };
                    let Some(buf) = packed(&raw, w, h) else { return };
                    if !active() {
                        return;
                    }
                    encode(buf.as_ptr(), &mut bits)
                } else {
                    if uploading && n > 0 {
                        capture::append_desktop_stream_diag("preview GPU capture recovered on existing encoder");
                        uploading = false;
                    }
                    n
                };
                #[cfg(windows)]
                let gpu = direct && !uploading;
                #[cfg(not(windows))]
                let gpu = direct;
                if n == -2 && direct {
                    // After ACCESS_LOST the old duplication is unusable. End
                    // this GOP so the client re-subscribes with a fresh output,
                    // encoder and IDR instead of staying on CPU readback.
                    if !first {
                        capture::append_desktop_stream_diag("preview GPU capture lost, restarting stream");
                        return;
                    }
                    capture::append_desktop_stream_diag("preview GPU unavailable at startup, using upload");
                    direct = false;
                    continue;
                }
                if n < 0 || n as usize > bits.len() {
                    break;
                }
                if n == 0 {
                    empty += 1;
                    if empty > 16 || last.elapsed() > Duration::from_millis(850) {
                        break;
                    }
                    continue;
                }
                last = Instant::now();
                empty = 0;
                let data = &bits[..n as usize];
                if first {
                    if headers(data) != (true, true, true) {
                        break;
                    }
                    capture::append_desktop_stream_diag(&format!(
                        "preview encoder={label} size={w}x{h} fps={} gpu_capture={gpu}",
                        opts.fps
                    ));
                    #[cfg(windows)]
                    if gpu && unsafe { ax_using_wgc(encoder.0.as_ptr()) } != 0 {
                        capture::append_desktop_stream_diag("preview capture=WindowsGraphicsCapture");
                    }
                    first = false;
                }
                encoded += 1;
                byte_count += data.len();
                #[cfg(windows)]
                if gpu && unsafe { ax_presented(encoder.0.as_ptr()) } > 0 {
                    fresh += 1;
                }
                let elapsed = sample.elapsed().as_secs_f64();
                if elapsed >= 5.0 {
                    #[cfg(windows)]
                    let source = if gpu { format!("{:.1}", fresh as f64 / elapsed) } else { "unknown".into() };
                    #[cfg(not(windows))]
                    let source = "unknown";
                    capture::append_desktop_stream_diag(&format!(
                        "stream encoder={label} gpu_capture={gpu} source_fps={source} encoded_fps={:.1} mbps={:.2}",
                        encoded as f64 / elapsed, byte_count as f64 * 8e-6 / elapsed
                    ));
                    sample = Instant::now();
                    encoded = 0;
                    byte_count = 0;
                    #[cfg(windows)]
                    { fresh = 0; }
                }
                if !active() {
                    return;
                }
                permit.send(Unit {
                    w,
                    h,
                    data: data.to_vec(),
                    #[cfg(windows)]
                    presented: unsafe { ax_presented(encoder.0.as_ptr()) },
                });
            }
            if !first {
                return;
            }
        }
        capture::append_desktop_stream_diag("preview native unavailable, falling back to JPEG");
    };
    // WGC requires an MTA. A reused worker may have initialized a different
    // COM apartment for another native API. Give every Windows stream its own.
    #[cfg(windows)]
    if std::thread::Builder::new().name("aixnn-video".into()).spawn(run).is_err() {
        capture::append_desktop_stream_diag("preview capture thread unavailable");
    }
    #[cfg(not(windows))]
    tokio::task::spawn_blocking(run);
    rx
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encoded_geometry_is_even_and_bounded() {
        let p = Preview {
            token: 1,
            display: 0,
            fps: 144,
            width: 1920,
            height: 1080,
            quality: 70,
            avc: true,
        };
        assert_eq!(dimensions(3840, 2160, p), (1920, 1080));
        assert_eq!(dimensions(1080, 1920, p), (606, 1080));
        assert_eq!(dimensions(641, 481, p), (640, 480));
        let sharp = Preview { width: 2560, height: 1440, quality: 85, ..p };
        assert_eq!(dimensions(2560, 1440, sharp), (2560, 1440));
        assert_eq!(dimensions(1920, 1080, sharp), (1920, 1080));
        assert_eq!(dimensions(3840, 2160, sharp), (2560, 1440));
    }

    #[test]
    fn annex_b_requires_parameter_sets_and_idr() {
        assert_eq!(
            headers(&[0, 0, 0, 1, 103, 0, 0, 1, 104, 0, 0, 1, 101]),
            (true, true, true)
        );
        assert_eq!(headers(&[0, 0, 1, 65]), (false, false, false));
    }
    #[test]
    fn scales_and_removes_row_padding() {
        let f = capture::CapturedScreenFrame {
            width: 2,
            height: 2,
            stride: 12,
            pixels: (0..24).collect(),
        };
        assert_eq!(&*packed(&f, 1, 2).unwrap(), &[0, 1, 2, 3, 12, 13, 14, 15]);
        assert_eq!(&*packed(&f, 2, 1).unwrap(), &[0, 1, 2, 3, 4, 5, 6, 7]);
    }
}

#[cfg(target_os = "ios")]
pub(crate) mod ios;
#[tauri::command]
pub(crate) fn set_ios_app_sharing(
    window: tauri::WebviewWindow,
    enabled: bool,
) -> Result<(), String> {
    if window.label() != "main" {
        return Err("Only the local settings window can start sharing".into());
    }
    #[cfg(target_os = "ios")]
    {
        ios::toggle(enabled);
        Ok(())
    }
    #[cfg(not(target_os = "ios"))]
    {
        let _ = enabled;
        Err("ReplayKit is available on iOS only".into())
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) mod linux_health;

#[tauri::command]
pub(crate) async fn linux_video_health(refresh: bool) -> Result<serde_json::Value, String> {
    #[cfg(target_os = "linux")]
    {
        tauri::async_runtime::spawn_blocking(move || {
            serde_json::json!(linux_health::check(refresh))
        })
        .await
        .map_err(|e| e.to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = refresh;
        Ok(serde_json::Value::Null)
    }
}

/// Run the normal capture and encoder locally without storing or sending pixels.
#[cfg(windows)]
pub fn benchmark() -> i32 {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
    else {
        return 1;
    };
    rt.block_on(async {
        let opts = Preview { token: 0, display: 0, fps: 144, width: 1920, height: 1080, quality: 70, avc: true };
        let mut stream = start(opts, || true);
        let Ok(Some(first)) = tokio::time::timeout(Duration::from_secs(5), stream.recv()).await else {
            capture::append_desktop_stream_diag("benchmark failed to start");
            return 1;
        };
        let begin = Instant::now();
        let (mut frames, mut bytes, mut fresh) = (0u32, 0usize, Some(0u32));
        while begin.elapsed() < Duration::from_secs(10) {
            let Ok(Some(unit)) = tokio::time::timeout(Duration::from_secs(2), stream.recv()).await else {
                capture::append_desktop_stream_diag("benchmark interrupted");
                return 1;
            };
            frames += 1;
            bytes += unit.data.len();
            fresh = fresh.and_then(|n| u32::try_from(unit.presented).ok().map(|v| n + v));
        }
        let elapsed = begin.elapsed().as_secs_f64();
        drop(stream);
        capture::append_desktop_stream_diag(&format!(
            "benchmark size={}x{} frames={frames} seconds={elapsed:.3} encoded_fps={:.2} dxgi_present_fps={} mbps={:.2}",
            first.w, first.h, frames as f64 / elapsed,
            fresh.map(|n| format!("{:.2}", n as f64 / elapsed)).unwrap_or_else(|| "unknown".into()),
            bytes as f64 * 8e-6 / elapsed
        ));
        0
    })
}
