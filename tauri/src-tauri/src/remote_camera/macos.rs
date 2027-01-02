use super::{Arc, Capture};
use std::{ffi::c_void, thread, time::Duration};
extern "C" {
    fn aix_camera_create(
        callback: extern "C" fn(*mut c_void, *const u8, usize),
        context: *mut c_void,
        device_index: u32,
    ) -> *mut c_void;
    fn aix_camera_devices(buffer: *mut u8, capacity: usize) -> usize;
    fn aix_camera_state(camera: *mut c_void) -> i32;
    fn aix_camera_destroy(camera: *mut c_void);
    fn aix_camera_request_permission();
}
extern "C" fn frame(context: *mut c_void, data: *const u8, count: usize) {
    if context.is_null() || data.is_null() || count > 256 * 1024 {
        return;
    }
    // destroy drains the serial native callback queue before context is freed.
    let capture = unsafe { &*(context as *const Arc<Capture>) };
    capture.push(unsafe { std::slice::from_raw_parts(data, count) });
}
pub(super) fn capture(capture: Arc<Capture>) -> Result<(), String> {
    if capture.should_stop() {
        return Ok(());
    }
    let mut context = Box::new(capture.clone());
    let native = unsafe {
        aix_camera_create(
            frame,
            (&mut *context as *mut Arc<Capture>).cast(),
            capture.device_index,
        )
    };
    if native.is_null() {
        return Err("Camera could not initialize".into());
    }
    struct Native(*mut c_void);
    impl Drop for Native {
        fn drop(&mut self) {
            unsafe {
                aix_camera_destroy(self.0);
            }
        }
    }
    let native = Native(native);
    while !capture.should_stop() {
        match unsafe { aix_camera_state(native.0) } {
            1 => capture.running(),
            -2 => return Err("Allow Camera access for this app in macOS Privacy & Security before sharing the camera".into()),
            -3 => return Err("The default camera is unavailable, busy, or permission was revoked".into()),
            _ => return Err("Camera capture stopped".into())
        }
        thread::sleep(Duration::from_millis(20));
    }
    drop(native);
    drop(context);
    Ok(())
}
pub(super) fn request_permission() {
    unsafe {
        aix_camera_request_permission();
    }
}

pub(super) fn devices() -> Result<Vec<super::CameraDevice>, String> {
    let mut buffer = vec![0; 32 * 1024];
    let count = unsafe { aix_camera_devices(buffer.as_mut_ptr(), buffer.len()) };
    if count == 0 || count > buffer.len() {
        return Err("Camera listing requires Camera permission".into());
    }
    serde_json::from_slice(&buffer[..count]).map_err(|_| "Invalid native camera listing".into())
}
