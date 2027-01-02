//! Native POSIX PTY allocation for Android.
//!
//! `portable-pty` invokes `libc::openpty`, which is absent from Rust's Android
//! `libc` bindings. Android Bionic provides `posix_openpt` / `grantpt` / `unlockpt`
//! / `ptsname_r`, so this module allocates and attaches a controlling PTY directly.

use std::{
    collections::HashMap,
    ffi::CStr,
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    os::unix::process::CommandExt,
    path::Path,
    process::{Child, Command, Stdio},
};

pub(crate) struct AndroidPtyMaster {
    fd: OwnedFd,
}

impl AndroidPtyMaster {
    /// Resizes the PTY window dimensions via `TIOCSWINSZ`.
    pub(crate) fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
        let ws = libc::winsize {
            ws_row: rows.clamp(2, 500),
            ws_col: cols.clamp(2, 500),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), libc::TIOCSWINSZ as _, &ws) };
        if rc == -1 {
            return Err(format!("Failed to resize PTY: {}", io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Clones an independent `File` handle for concurrent reading or writing.
    pub(crate) fn try_clone_file(&self) -> Result<File, String> {
        let dup_fd = unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(format!(
                "Failed to duplicate PTY master fd: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(unsafe { File::from_raw_fd(dup_fd) })
    }
}

/// Opens a POSIX PTY pair, sets its initial window size, and spawns `program` attached
/// to the slave PTS as its controlling terminal.
pub(crate) fn open_pty_and_spawn(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    env: &HashMap<String, String>,
    cols: u16,
    rows: u16,
) -> Result<(AndroidPtyMaster, Child), String> {
    let master_raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master_raw < 0 {
        return Err(format!(
            "Failed to open PTY master (posix_openpt): {}",
            io::Error::last_os_error()
        ));
    }
    let master_fd = unsafe { OwnedFd::from_raw_fd(master_raw) };

    if unsafe { libc::grantpt(master_fd.as_raw_fd()) } != 0 {
        return Err(format!("grantpt failed: {}", io::Error::last_os_error()));
    }
    if unsafe { libc::unlockpt(master_fd.as_raw_fd()) } != 0 {
        return Err(format!("unlockpt failed: {}", io::Error::last_os_error()));
    }

    let mut name_buf = [0 as libc::c_char; 256];
    if unsafe { libc::ptsname_r(master_fd.as_raw_fd(), name_buf.as_mut_ptr(), name_buf.len()) } != 0 {
        return Err(format!("ptsname_r failed: {}", io::Error::last_os_error()));
    }
    let slave_path = unsafe { CStr::from_ptr(name_buf.as_ptr()) };

    let slave_raw = unsafe {
        libc::open(
            slave_path.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if slave_raw < 0 {
        return Err(format!(
            "Failed to open PTY slave {}: {}",
            slave_path.to_string_lossy(),
            io::Error::last_os_error()
        ));
    }
    let slave_fd = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    let master = AndroidPtyMaster { fd: master_fd };
    master.resize(cols, rows)?;

    let slave_raw_for_child: RawFd = slave_fd.as_raw_fd();
    let master_raw_for_child: RawFd = master.fd.as_raw_fd();

    let mut cmd = Command::new(program);
    cmd.args(args);
    if let Some(dir) = cwd.filter(|p| p.is_dir()) {
        cmd.current_dir(dir);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // SAFETY: `pre_exec` runs between `fork` and `exec` using async-signal-safe libc calls.
    unsafe {
        cmd.pre_exec(move || {
            for sig in [
                libc::SIGCHLD,
                libc::SIGHUP,
                libc::SIGINT,
                libc::SIGQUIT,
                libc::SIGTERM,
                libc::SIGALRM,
            ] {
                libc::signal(sig, libc::SIG_DFL);
            }
            let empty_set: libc::sigset_t = std::mem::zeroed();
            libc::sigprocmask(libc::SIG_SETMASK, &empty_set, std::ptr::null_mut());

            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(slave_raw_for_child, libc::TIOCSCTTY as _, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::dup2(slave_raw_for_child, libc::STDIN_FILENO) == -1
                || libc::dup2(slave_raw_for_child, libc::STDOUT_FILENO) == -1
                || libc::dup2(slave_raw_for_child, libc::STDERR_FILENO) == -1
            {
                return Err(io::Error::last_os_error());
            }
            if slave_raw_for_child > libc::STDERR_FILENO {
                libc::close(slave_raw_for_child);
            }
            if master_raw_for_child > libc::STDERR_FILENO {
                libc::close(master_raw_for_child);
            }
            Ok(())
        });
    }

    let child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn Android PTY shell ({program}): {e}"))?;
    drop(slave_fd);

    Ok((master, child))
}
