//! 统一的子进程生命周期守卫：
//! 1. 维护全局退出标记 `APP_SHUTTING_DOWN`，防止退出瞬间由后台任务（如 CPA 自动更新）竞态拉起新子进程；
//! 2. 在 Windows 上创建带 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的全局 Job Object，保证主进程正常退出、
//!    托盘退出、自动更新重启甚至异常崩溃/强杀时，内核都会同步回收全部受管子进程（如 `cli-proxy-api`、
//!    `aix-control`、`uxplay`、`ffmpeg` 等）。

use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};

static APP_SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

/// 标记应用进入退出阶段；此后所有新拉起的受管子进程都会被立即终止并拒绝托管。
pub(crate) fn mark_app_shutting_down() {
    APP_SHUTTING_DOWN.store(true, Ordering::Release);
}

/// 查询应用是否正在退出。
pub(crate) fn is_app_shutting_down() -> bool {
    APP_SHUTTING_DOWN.load(Ordering::Acquire)
}

#[cfg(windows)]
fn assign_child_to_windows_job(child: &Child) {
    use std::os::windows::io::AsRawHandle;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    // 单例 Job 句柄故意随主进程存活至退出，由操作系统在句柄关闭时触发 KILL_ON_JOB_CLOSE。
    static JOB_HANDLE: OnceLock<isize> = OnceLock::new();
    let raw_job = *JOB_HANDLE.get_or_init(|| unsafe {
        let job: HANDLE = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job == 0 {
            return 0;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            CloseHandle(job);
            return 0;
        }
        job as isize
    });
    if raw_job == 0 {
        return;
    }
    // 部分旧版 Windows 或受限容器环境可能禁止嵌套 Job；尽力绑定而不中断业务流程。
    unsafe {
        let _ = AssignProcessToJobObject(raw_job as HANDLE, child.as_raw_handle() as HANDLE);
    }
}

/// 将子进程绑定到应用生命周期（测试可直接传入 `shutting_down` 避免污染全局状态）。
fn bind_child_with_shutdown_state(child: &mut Child, shutting_down: bool) -> Result<(), String> {
    #[cfg(windows)]
    assign_child_to_windows_job(child);

    if shutting_down {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Application is shutting down".to_owned());
    }
    Ok(())
}

/// 在 `Command::spawn()` 成功后立即调用，将子进程纳入应用退出守卫。
pub(crate) fn bind_child_to_app_lifecycle(child: &mut Child) -> Result<(), String> {
    bind_child_with_shutdown_state(child, is_app_shutting_down())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    fn spawn_short_sleeper() -> Child {
        #[cfg(windows)]
        {
            Command::new("cmd")
                .args(["/C", "ping -n 10 127.0.0.1 >NUL"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn sleeper")
        }
        #[cfg(not(windows))]
        {
            Command::new("/bin/sleep")
                .arg("10")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn sleeper")
        }
    }

    #[test]
    fn bind_child_allows_spawn_when_not_shutting_down() {
        let mut child = spawn_short_sleeper();
        let result = bind_child_with_shutdown_state(&mut child, false);
        assert!(result.is_ok());
        assert!(child.try_wait().unwrap().is_none());
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn bind_child_kills_immediately_when_shutting_down() {
        let mut child = spawn_short_sleeper();
        let result = bind_child_with_shutdown_state(&mut child, true);
        assert!(result.is_err());
        assert!(child.try_wait().unwrap().is_some());
    }
}
