use super::{Arc, AudioSource, Capture};
use std::{
    ffi::c_void,
    thread,
    time::{Duration, Instant},
};
extern "C" {
    fn aix_microphone_create(
        callback: extern "C" fn(*mut c_void, *const i16, usize),
        context: *mut c_void,
    ) -> *mut c_void;
    fn aix_microphone_state(capture: *mut c_void) -> i32;
    fn aix_microphone_destroy(capture: *mut c_void);
    fn aix_microphone_request_permission() -> i32;
    fn aix_audio_create(
        callback: extern "C" fn(*mut c_void, *const i16, usize),
        context: *mut c_void,
    ) -> *mut c_void;
    fn aix_audio_state(capture: *mut c_void) -> i32;
    fn aix_audio_destroy(capture: *mut c_void);
}
extern "C" fn samples(context: *mut c_void, data: *const i16, count: usize) {
    if context.is_null() || data.is_null() || count > 9600 || !count.is_multiple_of(2) {
        return;
    }
    // The Objective-C bridge synchronizes its serial output queue before
    // destroy returns, and will never call this with the context afterward.
    let capture = unsafe { &*(context as *const Arc<Capture>) };
    capture.push(unsafe { std::slice::from_raw_parts(data, count) });
}
pub(super) fn capture(capture: Arc<Capture>) -> Result<(), String> {
    if capture.should_stop() {
        return Ok(());
    }
    let mut context = Box::new(capture.clone());
    let microphone = capture.source == AudioSource::Microphone;
    let native = unsafe {
        if microphone {
            aix_microphone_create(samples, (&mut *context as *mut Arc<Capture>).cast())
        } else {
            aix_audio_create(samples, (&mut *context as *mut Arc<Capture>).cast())
        }
    };
    if native.is_null() {
        return Err("System audio requires macOS 13 or later".into());
    }
    struct Native(*mut c_void, bool);
    impl Drop for Native {
        fn drop(&mut self) {
            unsafe {
                if self.1 {
                    aix_microphone_destroy(self.0);
                } else {
                    aix_audio_destroy(self.0);
                }
            }
        }
    }
    let native = Native(native, microphone);
    let started = Instant::now();
    while !capture.should_stop() {
        match unsafe { if microphone { aix_microphone_state(native.0) } else { aix_audio_state(native.0) } } {
            1 => capture.running(),
            -2 if microphone => return Err("Allow Microphone for this app in macOS Privacy & Security before sharing the microphone".into()),
            -3 if microphone => return Err("The default microphone is unavailable or could not start".into()),
            -4 if microphone => return Err("Unable to convert microphone audio to 48 kHz stereo".into()),
            -2 => return Err("Allow Screen & System Audio Recording for this app in macOS Privacy & Security before sharing system audio".into()),
            -3 => return Err("ScreenCaptureKit could not start or continue system audio capture".into()),
            -4 => return Err("ScreenCaptureKit returned an unsupported audio format".into()),
            2 => break,
            _ if started.elapsed() >= Duration::from_secs(8) => return Err("ScreenCaptureKit system audio startup timed out".into()),
            _ => {},
        }
        thread::sleep(Duration::from_millis(10));
    }
    // Drop the bridge before the callback context, including all error paths.
    drop(native);
    drop(context);
    Ok(())
}

pub(super) fn request_microphone_permission() -> Result<bool, String> {
    Ok(unsafe { aix_microphone_request_permission() } != 0)
}
