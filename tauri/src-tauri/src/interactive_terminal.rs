//! Interactive OpenSSH PTYs bound to the exact authorized CTUN session.
//!
//! The peer selects a terminal ID, never a host, account, executable or command.
//! The router supplies its endpoint-owned SSH target and must authorize the
//! Terminal stream and `ssh.terminal`/`device.connect` capability before calling
//! `handle_frame`. Blocking PTY work runs outside Tokio workers.
use crate::{
    ctun::{CtunConnection, CtunFrame, CtunStreamKind, GrantBinding},
    ssh_session::{validate_target, SshTarget},
};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    io::{Read, Write},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender},
        Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const PREFIX: &[u8] = b"AIXTERM1\n";
const MAX_SESSIONS: usize = 8;
const OUTPUT_CAP: usize = 256 * 1024;
const READ_CAP: usize = 32 * 1024;
const INPUT_CAP: usize = 8 * 1024;
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteTerminalRequest {
    pub request_id: String,
    #[serde(flatten)]
    pub operation: TerminalOperation,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum TerminalOperation {
    Open {
        terminal_id: String,
        cols: u16,
        rows: u16,
    },
    Read {
        terminal_id: String,
        cursor: u64,
    },
    Write {
        terminal_id: String,
        sequence: u64,
        data: Vec<u8>,
    },
    Resize {
        terminal_id: String,
        cols: u16,
        rows: u16,
    },
    Close {
        terminal_id: String,
    },
}
impl TerminalOperation {
    pub fn terminal_id(&self) -> &str {
        match self {
            Self::Open { terminal_id, .. }
            | Self::Read { terminal_id, .. }
            | Self::Write { terminal_id, .. }
            | Self::Resize { terminal_id, .. }
            | Self::Close { terminal_id } => terminal_id,
        }
    }
}
impl RemoteTerminalRequest {
    pub fn validate(&self) -> Result<(), String> {
        let valid_id = |id: &str| {
            !id.is_empty()
                && id.len() <= 96
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        };
        if !valid_id(&self.request_id) || !valid_id(self.operation.terminal_id()) {
            return Err("Invalid terminal request ID".into());
        }
        match &self.operation {
            TerminalOperation::Open { cols, rows, .. }
            | TerminalOperation::Resize { cols, rows, .. }
                if !(2..=500).contains(cols) || !(2..=500).contains(rows) =>
            {
                Err("Terminal dimensions must be between 2 and 500".into())
            }
            TerminalOperation::Write { data, sequence, .. }
                if data.is_empty() || data.len() > INPUT_CAP || *sequence == 0 =>
            {
                Err(
                    "Terminal input exceeds the bounded input limit or has an invalid sequence"
                        .into(),
                )
            }
            _ => Ok(()),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteTerminalResponse {
    pub request_id: String,
    pub terminal_id: String,
    pub data: Vec<u8>,
    pub cursor: u64,
    pub closed: bool,
    pub exit_code: Option<u32>,
    pub message: Option<String>,
}

#[derive(Default)]
struct Output {
    bytes: VecDeque<u8>,
    base: u64,
    delivered: u64,
    closed: bool,
    exit_code: Option<u32>,
    message: Option<String>,
}
impl Output {
    // An acknowledgement only discards bytes the client has actually received.
    // Repeating a read after a lost reply returns exactly the same byte range.
    fn read(&mut self, cursor: u64) -> Result<(Vec<u8>, u64), String> {
        if cursor < self.base || cursor > self.delivered {
            return Err("Invalid terminal output cursor".into());
        }
        let ack = (cursor - self.base) as usize;
        self.bytes.drain(..ack);
        self.base = cursor;
        let data: Vec<u8> = self.bytes.iter().copied().take(READ_CAP).collect();
        let end = cursor + data.len() as u64;
        self.delivered = self.delivered.max(end);
        Ok((data, end))
    }
}
struct Session {
    binding: GrantBinding,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    master: Arc<Mutex<Option<Box<dyn MasterPty + Send>>>>,
    #[cfg(target_os = "android")]
    /// Android Bionic POSIX PTY master owned directly without portable-pty.
    master: Arc<Mutex<Option<crate::android_pty::AndroidPtyMaster>>>,
    output: Arc<(Mutex<Output>, Condvar)>,
    input: SyncSender<Vec<u8>>,
    last_sequence: Mutex<u64>,
    stopped: Arc<AtomicBool>,
    last_activity: Arc<Mutex<Instant>>,
    deadline: Instant,
    initial_size: (u16, u16),
}
impl Session {
    fn stop(&self, reason: &str) {
        self.stopped.store(true, Ordering::Release);
        if let Ok(mut output) = self.output.0.lock() {
            output.closed = true;
            output.message.get_or_insert_with(|| reason.into());
        }
        self.output.1.notify_all();
    }
    fn authorized(&self, binding: &GrantBinding) -> Result<(), String> {
        if &self.binding != binding {
            return Err("Terminal belongs to a different authorization session".into());
        }
        if Instant::now() >= self.deadline {
            self.stop("Terminal authorization expired");
            return Err("Terminal authorization expired".into());
        }
        *self
            .last_activity
            .lock()
            .map_err(|_| "Terminal state unavailable")? = Instant::now();
        Ok(())
    }
}
#[derive(Default)]
struct Inner {
    sessions: HashMap<String, Arc<Session>>,
    revoked: HashMap<GrantBinding, Instant>,
    reject_until: Option<Instant>,
}
impl Inner {
    fn revoke(&mut self, binding: &GrantBinding) {
        let now = Instant::now();
        self.revoked.retain(|_, expiry| *expiry > now);
        let expiry = now + Duration::from_secs(3600);
        if self.revoked.len() >= 4096 && !self.revoked.contains_key(binding) {
            // Fail closed during an abnormal revocation burst; never evict an
            // unexpired tombstone and accidentally permit a racing open.
            self.reject_until = Some(expiry);
        } else {
            self.revoked.insert(binding.clone(), expiry);
        }
    }
}
#[derive(Default)]
pub struct TerminalManager {
    inner: Mutex<Inner>,
}
impl TerminalManager {
    pub fn cancel_binding(&self, binding: &GrantBinding) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.revoke(binding);
            inner.sessions.retain(|_, session| {
                if &session.binding == binding {
                    session.stop("Terminal authorization revoked");
                    false
                } else {
                    true
                }
            });
        }
    }
    /// Stop current PTYs on an SSH permission toggle without permanently
    /// revoking the still-live CTUN binding. The router rechecks permission
    /// after handle_frame to close an Open racing with this toggle.
    pub fn stop_binding(&self, binding: &GrantBinding) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.sessions.retain(|_, session| {
                if &session.binding == binding {
                    session.stop("SSH permission disabled");
                    false
                } else {
                    true
                }
            });
        }
    }
    pub fn cancel_all(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            let bindings: Vec<_> = inner.sessions.values().map(|s| s.binding.clone()).collect();
            for binding in bindings {
                inner.revoke(&binding);
            }
            for (_, session) in inner.sessions.drain() {
                session.stop("Terminal connection closed");
            }
        }
    }
    /// Must run on a blocking worker. The endpoint owns `target` and `expires_at`.
    pub fn execute(
        &self,
        binding: &GrantBinding,
        target: &SshTarget,
        expires_at: u64,
        request: RemoteTerminalRequest,
    ) -> Result<RemoteTerminalResponse, String> {
        request.validate()?;
        let terminal_id = request.operation.terminal_id().to_owned();
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "Terminal registry unavailable")?;
        inner.revoked.retain(|_, expiry| *expiry > Instant::now());
        if inner
            .reject_until
            .is_some_and(|until| until > Instant::now())
            || inner.revoked.contains_key(binding)
        {
            return Err("Terminal authorization revoked".into());
        }
        if expires_at <= unix_now() {
            return Err("Terminal authorization expired".into());
        }
        if let TerminalOperation::Open { cols, rows, .. } = request.operation {
            if !inner.sessions.contains_key(&terminal_id) {
                // Closed sessions are retained until their output is read or capacity
                // is needed, preserving the final status without unbounded growth.
                if inner.sessions.len() >= MAX_SESSIONS {
                    inner
                        .sessions
                        .retain(|_, s| !s.stopped.load(Ordering::Acquire));
                }
                if inner.sessions.len() >= MAX_SESSIONS {
                    return Err("Too many interactive terminals".into());
                }
                let deadline = Instant::now()
                    + Duration::from_secs((expires_at.saturating_sub(unix_now())).min(3600));
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                let session =
                    start_session(binding.clone(), ssh_command(target)?, cols, rows, deadline)?;
                #[cfg(target_os = "android")]
                let session = {
                    let _ = target;
                    start_android_session(binding.clone(), cols, rows, deadline)?
                };
                #[cfg(target_os = "ios")]
                let session = {
                    let _ = (target, cols, rows, deadline);
                    return Err("Interactive shell is restricted by the iOS app sandbox.".into());
                };
                inner
                    .sessions
                    .insert(terminal_id.clone(), Arc::new(session));
            }
        }
        let Some(session) = inner.sessions.get(&terminal_id).cloned() else {
            if matches!(request.operation, TerminalOperation::Close { .. }) {
                return Ok(RemoteTerminalResponse {
                    request_id: request.request_id,
                    terminal_id,
                    data: vec![],
                    cursor: 0,
                    closed: true,
                    exit_code: None,
                    message: None,
                });
            }
            return Err("Interactive terminal not found".into());
        };
        session.authorized(binding)?;
        if matches!(request.operation, TerminalOperation::Close { .. }) {
            session.stop("Terminal closed");
            inner.sessions.remove(&terminal_id);
        }
        drop(inner);
        let mut data = Vec::new();
        let mut cursor = 0;
        let reading = matches!(request.operation, TerminalOperation::Read { .. });
        let closing = matches!(request.operation, TerminalOperation::Close { .. });
        match request.operation {
            TerminalOperation::Open { cols, rows, .. } => {
                if session.initial_size != (cols, rows) {
                    return Err("Terminal ID already used with different dimensions".into());
                }
            }
            TerminalOperation::Read {
                cursor: requested, ..
            } => {
                let mut output = session
                    .output
                    .0
                    .lock()
                    .map_err(|_| "Terminal output unavailable")?;
                (data, cursor) = output.read(requested)?;
                session.output.1.notify_all();
            }
            TerminalOperation::Write { .. } | TerminalOperation::Resize { .. }
                if session.stopped.load(Ordering::Acquire) => {}
            TerminalOperation::Write {
                data: input,
                sequence,
                ..
            } => {
                let mut previous = session
                    .last_sequence
                    .lock()
                    .map_err(|_| "Terminal input unavailable")?;
                if sequence > *previous {
                    if sequence != *previous + 1 {
                        return Err("Terminal input sequence is out of order".into());
                    }
                    session
                        .input
                        .try_send(input)
                        .map_err(|_| "Terminal input queue is full; retry this sequence")?;
                    *previous = sequence;
                }
            }
            TerminalOperation::Resize { cols, rows, .. } => {
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                session
                    .master
                    .lock()
                    .map_err(|_| "Terminal PTY unavailable")?
                    .as_ref()
                    .ok_or("Terminal has closed")?
                    .resize(pty_size(cols, rows))
                    .map_err(|e| e.to_string())?;
                #[cfg(target_os = "android")]
                session
                    .master
                    .lock()
                    .map_err(|_| "Terminal PTY unavailable")?
                    .as_ref()
                    .ok_or("Terminal has closed")?
                    .resize(cols, rows)?;
                #[cfg(target_os = "ios")]
                let _ = (cols, rows);
            }
            TerminalOperation::Close { .. } => {}
        }
        let output = session
            .output
            .0
            .lock()
            .map_err(|_| "Terminal output unavailable")?;
        Ok(RemoteTerminalResponse {
            request_id: request.request_id,
            terminal_id,
            // A fast-exiting SSH process may have final output pending when
            // Open/Write returns. Only Read can acknowledge that final tail.
            closed: closing
                || (output.closed
                    && if reading {
                        cursor >= output.base + output.bytes.len() as u64
                    } else {
                        output.bytes.is_empty()
                    }),
            data,
            cursor,
            exit_code: output.exit_code,
            message: output.message.clone(),
        })
    }
}
impl Drop for TerminalManager {
    fn drop(&mut self) {
        self.cancel_all();
    }
}
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn pty_size(cols: u16, rows: u16) -> PtySize {
    PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    }
}
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn ssh_command(target: &SshTarget) -> Result<CommandBuilder, String> {
    validate_target(target).map_err(|e| e.to_string())?;
    let mut command = CommandBuilder::new(if cfg!(windows) { "ssh.exe" } else { "ssh" });
    command.args([
        "-tt",
        "-o",
        "BatchMode=yes",
        "-o",
        "NumberOfPasswordPrompts=0",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=2",
        "-o",
        "EscapeChar=none",
        "-p",
    ]);
    command.arg(target.port.to_string());
    command.arg("--");
    command.arg(format!("{}@{}", target.user, target.host));
    command.env("TERM", "xterm-256color");
    Ok(command)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn start_session(
    binding: GrantBinding,
    command: CommandBuilder,
    cols: u16,
    rows: u16,
    deadline: Instant,
) -> Result<Session, String> {
    let pair = native_pty_system()
        .openpty(pty_size(cols, rows))
        .map_err(|e| e.to_string())?;
    // On Unix cloned descriptors share O_NONBLOCK. Both worker loops below
    // handle WouldBlock and observe cancellation, even if a descendant keeps
    // a slave descriptor alive after the original SSH process exits.
    #[cfg(unix)]
    if let Some(fd) = pair.master.as_raw_fd() {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
        }
    }
    let mut reader = pair.master.try_clone_reader().map_err(|e| e.to_string())?;
    let mut writer = pair.master.take_writer().map_err(|e| e.to_string())?;
    let mut child = pair
        .slave
        .spawn_command(command)
        .map_err(|e| e.to_string())?;
    drop(pair.slave);
    let master = Arc::new(Mutex::new(Some(pair.master)));
    let stopped = Arc::new(AtomicBool::new(false));
    let output = Arc::new((Mutex::new(Output::default()), Condvar::new()));
    let activity = Arc::new(Mutex::new(Instant::now()));
    let (input, receiver) = mpsc::sync_channel::<Vec<u8>>(16);
    let reader_stop = stopped.clone();
    let reader_output = output.clone();
    let reader_thread = thread::spawn(move || {
        let mut buffer = [0; 8192];
        // ConPTY must keep draining during ClosePseudoConsole; otherwise
        // Windows can deadlock flushing its final console output.
        while cfg!(windows) || !reader_stop.load(Ordering::Acquire) {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    let (lock, ready) = &*reader_output;
                    let Ok(mut state) = lock.lock() else {
                        break;
                    };
                    while state.bytes.len() + count > OUTPUT_CAP
                        && !reader_stop.load(Ordering::Acquire)
                    {
                        let Ok((next, _)) = ready.wait_timeout(state, Duration::from_millis(50))
                        else {
                            return;
                        };
                        state = next;
                    }
                    if reader_stop.load(Ordering::Acquire) {
                        #[cfg(windows)]
                        continue;
                        #[cfg(not(windows))]
                        break;
                    }
                    state.bytes.extend(&buffer[..count]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10))
                }
                Err(_) => break,
            }
        }
        if let Ok(mut state) = reader_output.0.lock() {
            state.closed = true;
        }
    });
    let writer_stop = stopped.clone();
    let writer_thread = thread::spawn(move || {
        while !writer_stop.load(Ordering::Acquire) {
            match receiver.recv_timeout(Duration::from_millis(50)) {
                Ok(data) => {
                    let mut offset = 0;
                    while offset < data.len() && !writer_stop.load(Ordering::Acquire) {
                        match writer.write(&data[offset..]) {
                            Ok(0) => {
                                writer_stop.store(true, Ordering::Release);
                                break;
                            }
                            Ok(count) => offset += count,
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(10))
                            }
                            Err(_) => {
                                writer_stop.store(true, Ordering::Release);
                                break;
                            }
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });
    let monitor_stop = stopped.clone();
    let monitor_output = output.clone();
    let monitor_activity = activity.clone();
    let monitor_master = master.clone();
    thread::spawn(move || {
        let mut exited_at = None;
        loop {
            let idle = monitor_activity
                .lock()
                .map(|last| last.elapsed() >= IDLE_TIMEOUT)
                .unwrap_or(true);
            if Instant::now() >= deadline || idle {
                monitor_stop.store(true, Ordering::Release);
                if let Ok(mut state) = monitor_output.0.lock() {
                    state.message = Some(
                        if idle {
                            "Terminal closed after inactivity"
                        } else {
                            "Terminal authorization expired"
                        }
                        .into(),
                    );
                }
            }
            if monitor_stop.load(Ordering::Acquire) {
                break;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    if let Ok(mut state) = monitor_output.0.lock() {
                        state.exit_code = Some(status.exit_code());
                    }
                    let since = exited_at.get_or_insert_with(Instant::now);
                    let backpressured = monitor_output
                        .0
                        .lock()
                        .map(|s| s.bytes.len() + 8192 > OUTPUT_CAP)
                        .unwrap_or(false);
                    if backpressured {
                        *since = Instant::now();
                    }
                    if reader_thread.is_finished()
                        || (!backpressured && since.elapsed() >= Duration::from_secs(2))
                    {
                        break;
                    }
                }
                Ok(None) => {}
                Err(_) => break,
            }
            thread::sleep(Duration::from_millis(20));
        }
        monitor_stop.store(true, Ordering::Release);
        monitor_output.1.notify_all();
        // portable-pty's Unix kill starts with SIGHUP; a busy foreground
        // child may outlive its shell. The PTY leader is created with setsid,
        // so terminate that isolated process group, never our own group.
        #[cfg(unix)]
        if exited_at.is_none() {
            if let Some(pid) = child.process_id().filter(|pid| *pid > 1) {
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                    libc::kill(pid as i32, libc::SIGKILL);
                }
            }
        }
        #[cfg(windows)]
        let _ = child.kill();
        // Reap without an unbounded wait in a teardown worker.
        for _ in 0..100 {
            if !matches!(child.try_wait(), Ok(None)) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        #[cfg(windows)]
        {
            cancel_worker_io(&writer_thread);
            // The reader above now discards output while the ConPTY host
            // flushes and closes. Only then cancel any remaining pipe read.
            if let Ok(mut pty) = monitor_master.lock() {
                pty.take();
            }
        }
        // Cancel Windows synchronous pipe I/O using the dedicated worker's
        // thread handle. Repeated cancellation closes the read-start race.
        for _ in 0..100 {
            cancel_worker_io(&reader_thread);
            cancel_worker_io(&writer_thread);
            if reader_thread.is_finished() && writer_thread.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        if reader_thread.is_finished() {
            let _ = reader_thread.join();
        }
        if writer_thread.is_finished() {
            let _ = writer_thread.join();
        }
        if let Ok(mut state) = monitor_output.0.lock() {
            state.closed = true;
        }
        if let Ok(mut pty) = monitor_master.lock() {
            pty.take();
        }
    });
    Ok(Session {
        binding,
        master,
        output,
        input,
        last_sequence: Mutex::new(0),
        stopped,
        last_activity: activity,
        deadline,
        initial_size: (cols, rows),
    })
}
#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
fn cancel_worker_io(_: &thread::JoinHandle<()>) {}

/// Spawns an interactive `/system/bin/sh` session bound to an Android POSIX PTY
/// so remote `AIXTERM1` terminal clients work without an external OpenSSH binary.
#[cfg(target_os = "android")]
fn start_android_session(
    binding: GrantBinding,
    cols: u16,
    rows: u16,
    deadline: Instant,
) -> Result<Session, String> {
    use std::os::fd::AsRawFd;

    let home = crate::shared_files::mobile_default_home()
        .unwrap_or_else(|| std::path::PathBuf::from("/data/local/tmp"));
    let mut env = HashMap::new();
    env.insert("TERM".into(), "xterm-256color".into());
    env.insert("HOME".into(), home.to_string_lossy().into_owned());
    let path = std::env::var("PATH").unwrap_or_else(|_| {
        "/product/bin:/system_ext/bin:/system/bin:/system/xbin:/vendor/bin".into()
    });
    env.insert("PATH".into(), path);

    let (pty, mut child) = crate::android_pty::open_pty_and_spawn(
        "/system/bin/sh",
        &["-i"],
        Some(home.as_path()),
        &env,
        cols,
        rows,
    )?;

    let mut reader = pty.try_clone_file()?;
    let mut writer = pty.try_clone_file()?;
    // Set O_NONBLOCK on the shared PTY master fd so worker threads can check
    // cancellation and inactivity timeouts rather than blocking forever on reads.
    unsafe {
        let flags = libc::fcntl(reader.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0
        {
            return Err(std::io::Error::last_os_error().to_string());
        }
    }

    let master = Arc::new(Mutex::new(Some(pty)));
    let stopped = Arc::new(AtomicBool::new(false));
    let output = Arc::new((Mutex::new(Output::default()), Condvar::new()));
    let activity = Arc::new(Mutex::new(Instant::now()));
    let (input, receiver) = mpsc::sync_channel::<Vec<u8>>(16);

    let reader_stop = stopped.clone();
    let reader_output = output.clone();
    let reader_thread = thread::spawn(move || {
        let mut buffer = [0; 8192];
        while !reader_stop.load(Ordering::Acquire) {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    let (lock, ready) = &*reader_output;
                    let Ok(mut state) = lock.lock() else {
                        break;
                    };
                    while state.bytes.len() + count > OUTPUT_CAP
                        && !reader_stop.load(Ordering::Acquire)
                    {
                        let Ok((next, _)) = ready.wait_timeout(state, Duration::from_millis(50))
                        else {
                            return;
                        };
                        state = next;
                    }
                    if reader_stop.load(Ordering::Acquire) {
                        break;
                    }
                    state.bytes.extend(&buffer[..count]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10))
                }
                Err(_) => break,
            }
        }
        if let Ok(mut state) = reader_output.0.lock() {
            state.closed = true;
        }
    });

    let writer_stop = stopped.clone();
    let writer_thread = thread::spawn(move || {
        while !writer_stop.load(Ordering::Acquire) {
            match receiver.recv_timeout(Duration::from_millis(50)) {
                Ok(data) => {
                    let mut offset = 0;
                    while offset < data.len() && !writer_stop.load(Ordering::Acquire) {
                        match writer.write(&data[offset..]) {
                            Ok(0) => {
                                writer_stop.store(true, Ordering::Release);
                                break;
                            }
                            Ok(count) => offset += count,
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(10))
                            }
                            Err(_) => {
                                writer_stop.store(true, Ordering::Release);
                                break;
                            }
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });

    let monitor_stop = stopped.clone();
    let monitor_output = output.clone();
    let monitor_activity = activity.clone();
    let monitor_master = master.clone();
    thread::spawn(move || {
        let mut exited_at = None;
        loop {
            let idle = monitor_activity
                .lock()
                .map(|last| last.elapsed() >= IDLE_TIMEOUT)
                .unwrap_or(true);
            if Instant::now() >= deadline || idle {
                monitor_stop.store(true, Ordering::Release);
                if let Ok(mut state) = monitor_output.0.lock() {
                    state.message = Some(
                        if idle {
                            "Terminal closed after inactivity"
                        } else {
                            "Terminal authorization expired"
                        }
                        .into(),
                    );
                }
            }
            if monitor_stop.load(Ordering::Acquire) {
                break;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    if let Ok(mut state) = monitor_output.0.lock() {
                        state.exit_code = status.code().map(|code| code as u32);
                    }
                    let since = exited_at.get_or_insert_with(Instant::now);
                    let backpressured = monitor_output
                        .0
                        .lock()
                        .map(|s| s.bytes.len() + 8192 > OUTPUT_CAP)
                        .unwrap_or(false);
                    if backpressured {
                        *since = Instant::now();
                    }
                    if reader_thread.is_finished()
                        || (!backpressured && since.elapsed() >= Duration::from_secs(2))
                    {
                        break;
                    }
                }
                Ok(None) => {}
                Err(_) => break,
            }
            thread::sleep(Duration::from_millis(20));
        }
        monitor_stop.store(true, Ordering::Release);
        monitor_output.1.notify_all();
        if exited_at.is_none() {
            let pid = child.id() as i32;
            if pid > 1 {
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                    libc::kill(pid, libc::SIGKILL);
                }
            }
        }
        for _ in 0..100 {
            if !matches!(child.try_wait(), Ok(None)) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        for _ in 0..100 {
            if reader_thread.is_finished() && writer_thread.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        if reader_thread.is_finished() {
            let _ = reader_thread.join();
        }
        if writer_thread.is_finished() {
            let _ = writer_thread.join();
        }
        if let Ok(mut state) = monitor_output.0.lock() {
            state.closed = true;
        }
        if let Ok(mut pty) = monitor_master.lock() {
            pty.take();
        }
    });

    Ok(Session {
        binding,
        master,
        output,
        input,
        last_sequence: Mutex::new(0),
        stopped,
        last_activity: activity,
        deadline,
        initial_size: (cols, rows),
    })
}
#[cfg(windows)]
fn cancel_worker_io(worker: &thread::JoinHandle<()>) {
    use std::os::windows::io::AsRawHandle;
    // Kernel32 API is present on every supported Windows version; this avoids
    // depending on a higher-level shell or passing through a command string.
    #[link(name = "kernel32")]
    extern "system" {
        fn CancelSynchronousIo(thread: *mut std::ffi::c_void) -> i32;
    }
    unsafe {
        CancelSynchronousIo(worker.as_raw_handle());
    }
}

/// The router has already verified the exact grant and stream capability.
pub async fn handle_frame(
    manager: Arc<TerminalManager>,
    target: SshTarget,
    frame: CtunFrame,
    expires_at: u64,
) -> Result<CtunFrame, String> {
    if frame.kind != CtunStreamKind::Terminal
        || !frame.payload.starts_with(PREFIX)
        || frame.payload.len() > 48 * 1024
    {
        return Err("Invalid interactive terminal frame".into());
    }
    let request: RemoteTerminalRequest = serde_json::from_slice(&frame.payload[PREFIX.len()..])
        .map_err(|_| "Invalid interactive terminal request")?;
    let binding = frame.binding.clone();
    let request_id = request.request_id.clone();
    let terminal_id = request.operation.terminal_id().to_owned();
    let result = tokio::task::spawn_blocking(move || {
        manager.execute(&binding, &target, expires_at, request)
    })
    .await
    .map_err(|_| "Terminal worker failed")?;
    let response = result.unwrap_or_else(|message| RemoteTerminalResponse {
        request_id,
        terminal_id,
        data: vec![],
        cursor: 0,
        closed: true,
        exit_code: None,
        message: Some(message),
    });
    let mut payload = PREFIX.to_vec();
    payload.extend(serde_json::to_vec(&response).map_err(|e| e.to_string())?);
    Ok(CtunFrame {
        kind: CtunStreamKind::Terminal,
        binding: frame.binding,
        payload,
    })
}
/// The caller serializes CTUN RPCs with its connection request lock.
pub async fn request(
    connection: &CtunConnection,
    binding: GrantBinding,
    request: RemoteTerminalRequest,
) -> Result<RemoteTerminalResponse, String> {
    request.validate()?;
    let mut payload = PREFIX.to_vec();
    payload.extend(serde_json::to_vec(&request).map_err(|e| e.to_string())?);
    connection
        .send(CtunFrame {
            kind: CtunStreamKind::Terminal,
            binding: binding.clone(),
            payload,
        })
        .await
        .map_err(|e| e.to_string())?;
    let frame = connection.recv().await.map_err(|e| e.to_string())?;
    if frame.binding != binding || frame.kind != CtunStreamKind::Terminal {
        return Err("Interactive terminal response binding mismatch".into());
    }
    crate::tool_response::check(&frame.payload)?;
    if !frame.payload.starts_with(PREFIX) {
        return Err("Invalid interactive terminal response prefix".into());
    }
    let response: RemoteTerminalResponse = serde_json::from_slice(&frame.payload[PREFIX.len()..])
        .map_err(|_| "Invalid interactive terminal response")?;
    if response.request_id != request.request_id
        || response.terminal_id != request.operation.terminal_id()
        || response.data.len() > READ_CAP
    {
        return Err("Interactive terminal response mismatch".into());
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn binding(nonce: &str) -> GrantBinding {
        GrantBinding {
            session_grant_id: "session".into(),
            access_grant_id: "grant".into(),
            nonce: nonce.into(),
        }
    }
    fn target() -> SshTarget {
        SshTarget {
            host: "127.0.0.1".into(),
            user: "test_user".into(),
            port: 2222,
        }
    }
    fn request_for(operation: TerminalOperation) -> RemoteTerminalRequest {
        RemoteTerminalRequest {
            request_id: "request-1".into(),
            operation,
        }
    }
    #[test]
    fn output_ack_retries_and_bounds() {
        let mut output = Output::default();
        output.bytes.extend(b"hello world");
        assert_eq!(output.read(0).unwrap(), (b"hello world".to_vec(), 11));
        assert_eq!(output.read(0).unwrap(), (b"hello world".to_vec(), 11));
        assert_eq!(output.read(5).unwrap(), (b" world".to_vec(), 11));
        assert!(output.read(4).is_err());
        assert!(output.read(12).is_err());
        assert!(output.read(11).unwrap().0.is_empty());
    }
    #[test]
    fn rejects_oversized_inputs_dimensions_and_injected_fields() {
        assert!(request_for(TerminalOperation::Write {
            terminal_id: "t".into(),
            sequence: 1,
            data: vec![1; INPUT_CAP + 1]
        })
        .validate()
        .is_err());
        assert!(request_for(TerminalOperation::Open {
            terminal_id: "t".into(),
            cols: 501,
            rows: 24
        })
        .validate()
        .is_err());
        assert!(serde_json::from_str::<RemoteTerminalRequest>(r#"{"request_id":"r","operation":"open","terminal_id":"t","cols":80,"rows":24,"host":"evil"}"#).is_err());
    }
    #[test]
    fn ssh_auth_and_argument_boundaries_are_preserved() {
        let command = ssh_command(&target()).unwrap();
        let args: Vec<_> = command
            .get_argv()
            .iter()
            .map(|s| s.to_string_lossy().to_string())
            .collect();
        assert!(args.contains(&"StrictHostKeyChecking=yes".into()));
        assert!(args.contains(&"BatchMode=yes".into()));
        assert!(args.contains(&"-tt".into()));
        assert_eq!(
            &args[args.len() - 3..],
            ["2222", "--", "test_user@127.0.0.1"]
        );
        assert!(ssh_command(&SshTarget {
            user: "test;whoami".into(),
            ..target()
        })
        .is_err());
    }
    #[test]
    fn revoked_and_expired_bindings_cannot_open() {
        let manager = TerminalManager::default();
        let bound = binding("nonce-a");
        manager.cancel_binding(&bound);
        let operation = TerminalOperation::Open {
            terminal_id: "t".into(),
            cols: 80,
            rows: 24,
        };
        assert!(manager
            .execute(
                &bound,
                &target(),
                unix_now() + 60,
                request_for(operation.clone())
            )
            .unwrap_err()
            .contains("revoked"));
        assert!(manager
            .execute(&binding("nonce-b"), &target(), 0, request_for(operation))
            .unwrap_err()
            .contains("expired"));
    }
    #[cfg(unix)]
    fn local_session(command: &str) -> Session {
        let mut builder = CommandBuilder::new("/bin/sh");
        builder.args(["-c", command]);
        start_session(
            binding("nonce-a"),
            builder,
            80,
            24,
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap()
    }
    #[cfg(unix)]
    #[test]
    fn pty_echo_resize_binding_and_teardown() {
        let session = Arc::new(local_session(
            "stty -echo; printf 'READY\\n'; read line; printf 'GOT:%s\\n' \"$line\"; stty size",
        ));
        let manager = TerminalManager::default();
        manager
            .inner
            .lock()
            .unwrap()
            .sessions
            .insert("test".into(), session.clone());
        assert!(session.authorized(&binding("nonce-b")).is_err());
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if session
                .output
                .0
                .lock()
                .unwrap()
                .bytes
                .iter()
                .copied()
                .collect::<Vec<_>>()
                .windows(5)
                .any(|s| s == b"READY")
            {
                break;
            }
            assert!(Instant::now() < deadline, "PTY ready timeout");
            thread::sleep(Duration::from_millis(10));
        }
        manager
            .execute(
                &binding("nonce-a"),
                &target(),
                unix_now() + 10,
                request_for(TerminalOperation::Resize {
                    terminal_id: "test".into(),
                    cols: 100,
                    rows: 40,
                }),
            )
            .unwrap();
        for _ in 0..2 {
            manager
                .execute(
                    &binding("nonce-a"),
                    &target(),
                    unix_now() + 10,
                    request_for(TerminalOperation::Write {
                        terminal_id: "test".into(),
                        sequence: 1,
                        data: b"hello\n".to_vec(),
                    }),
                )
                .unwrap();
        }
        while !session.output.0.lock().unwrap().closed {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        let text = String::from_utf8(
            session
                .output
                .0
                .lock()
                .unwrap()
                .bytes
                .iter()
                .copied()
                .collect(),
        )
        .unwrap();
        assert!(text.contains("GOT:hello"), "{text}");
        assert!(text.contains("40 100"), "{text}");
        manager.cancel_binding(&binding("nonce-a"));
        assert!(session.stopped.load(Ordering::Acquire));
    }
    #[cfg(unix)]
    #[test]
    fn output_is_bounded_and_cancel_closes_pty() {
        let session = local_session("yes output");
        thread::sleep(Duration::from_millis(150));
        assert!(session.output.0.lock().unwrap().bytes.len() <= OUTPUT_CAP);
        session.stop("test cancellation");
        let deadline = Instant::now() + Duration::from_secs(3);
        while session.master.lock().unwrap().is_some() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
    }
    #[cfg(unix)]
    #[test]
    fn large_output_drains_without_loss_after_backpressure() {
        let session = local_session("head -c 600000 /dev/zero");
        thread::sleep(Duration::from_millis(150));
        let mut cursor = 0;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut output = session.output.0.lock().unwrap();
            let (bytes, end) = output.read(cursor).unwrap();
            assert!(bytes.iter().all(|byte| *byte == 0));
            cursor = end;
            let done = output.closed && bytes.is_empty();
            drop(output);
            session.output.1.notify_all();
            if done {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "PTY output drain timed out at {cursor}"
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(cursor, 600000);
        session.stop("test complete");
    }
    #[cfg(unix)]
    #[test]
    fn deadline_and_permission_stop_close_local_pty() {
        let mut command = CommandBuilder::new("/bin/sh");
        command.args(["-c", "sleep 10"]);
        let session = start_session(
            binding("expiry"),
            command,
            80,
            24,
            Instant::now() + Duration::from_millis(50),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !session.stopped.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        assert!(session
            .output
            .0
            .lock()
            .unwrap()
            .message
            .as_deref()
            .unwrap()
            .contains("expired"));
        let manager = TerminalManager::default();
        let bound = binding("nonce-a");
        let other = Arc::new(local_session("sleep 10"));
        manager
            .inner
            .lock()
            .unwrap()
            .sessions
            .insert("t".into(), other.clone());
        manager.stop_binding(&bound);
        assert!(other.stopped.load(Ordering::Acquire));
        assert!(!manager.inner.lock().unwrap().revoked.contains_key(&bound));
    }
    #[cfg(unix)]
    #[test]
    fn fast_exit_does_not_close_open_response_before_final_output_is_read() {
        let session = Arc::new(local_session("printf final-output"));
        let deadline = Instant::now() + Duration::from_secs(3);
        while !session.output.0.lock().unwrap().closed {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        let manager = TerminalManager::default();
        manager
            .inner
            .lock()
            .unwrap()
            .sessions
            .insert("t".into(), session);
        let open = manager
            .execute(
                &binding("nonce-a"),
                &target(),
                unix_now() + 10,
                request_for(TerminalOperation::Open {
                    terminal_id: "t".into(),
                    cols: 80,
                    rows: 24,
                }),
            )
            .unwrap();
        assert!(!open.closed, "pending exit output must be drained");
        let read = manager
            .execute(
                &binding("nonce-a"),
                &target(),
                unix_now() + 10,
                request_for(TerminalOperation::Read {
                    terminal_id: "t".into(),
                    cursor: 0,
                }),
            )
            .unwrap();
        assert_eq!(read.data, b"final-output");
        assert!(read.closed);
    }
}
