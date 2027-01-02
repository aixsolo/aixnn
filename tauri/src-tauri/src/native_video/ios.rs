use crate::desktop_control::{CapturedScreenFrame, ScreenCaptureError};
extern "C" {
    fn ax_replay_frame(dest: *mut u8, capacity: i32, w: *mut i32, h: *mut i32) -> i32;
    fn ax_replay_set(start: i32);
}
pub(crate) fn toggle(enabled: bool) {
    unsafe { ax_replay_set(enabled as i32) }
}
pub(crate) fn size() -> Option<(u32, u32)> {
    let (mut w, mut h) = (0, 0);
    (unsafe { ax_replay_frame(std::ptr::null_mut(), 0, &mut w, &mut h) } == 1)
        .then_some((w as u32, h as u32))
}
pub(crate) fn frame() -> Result<CapturedScreenFrame, ScreenCaptureError> {
    let (mut w, mut h) = (0, 0);
    let mut pixels = vec![0; 1920 * 1080 * 4];
    if unsafe { ax_replay_frame(pixels.as_mut_ptr(), pixels.len() as i32, &mut w, &mut h) } != 1 {
        return Err(ScreenCaptureError::PermissionDenied);
    }
    pixels.truncate((w * h * 4) as usize);
    Ok(CapturedScreenFrame {
        width: w as u32,
        height: h as u32,
        stride: w as u32 * 4,
        pixels,
    })
}
