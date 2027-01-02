//! Policy-facing local OpenSSH/SFTP launcher.
//!
//! No shell is ever invoked.  SSH authentication is deliberately delegated to
//! the operating system's existing agent and known-hosts configuration; this
//! module does not accept, persist, or log passwords, private keys, passphrases
//! or bearer tokens.
use crate::ctun::GrantBinding;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    env, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_FILE_BYTES: usize = 1024 * 1024;
const MAX_OPERATIONS: usize = 8;
const ALLOWED_SFTP_ROOTS: &[&str] = &["/srv/aixnn", "/tmp/aixnn"];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SshTarget {
    pub host: String,
    pub user: String,
    pub port: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalAction {
    SystemInfo,
    CurrentDirectory,
    CurrentIdentity,
    /// A caller-approved command without shell metacharacters.  OpenSSH still
    /// executes it through the target account's configured command shell, but
    /// the local/CTUN boundary rejects operators, substitutions and control
    /// characters before the request can leave the endpoint.
    Command {
        command: String,
    },
}
impl TerminalAction {
    fn command(&self) -> String {
        match self {
            Self::SystemInfo => "uname -a".into(),
            Self::CurrentDirectory => "pwd".into(),
            Self::CurrentIdentity => "id".into(),
            Self::Command { command } => command.clone(),
        }
    }
}

/// Validate a user-supplied command before it is passed to OpenSSH.  The
/// capability/grant remains the authorization boundary; this lexical gate
/// prevents a UI or peer payload from turning a single command into a shell
/// script or from embedding control characters in the SSH request.
pub fn validate_command(command: &str) -> Result<(), SshError> {
    if command.is_empty()
        || command.len() > 4096
        || command.contains('\0')
        || command.contains('\n')
        || command.contains('\r')
        || command.chars().any(|character| {
            !character.is_ascii_alphanumeric()
                && !character.is_ascii_whitespace()
                && !matches!(
                    character,
                    '.' | '/' | '_' | ':' | '-' | '=' | ',' | '@' | '%' | '+'
                )
        })
    {
        return Err(SshError::InvalidCommand);
    }
    let mut tokens = command.split_ascii_whitespace();
    let Some(program) = tokens.next() else {
        return Err(SshError::InvalidCommand);
    };
    if program == "." || program == ".." || program.contains("..") {
        return Err(SshError::InvalidCommand);
    }
    if tokens.any(|token| token == "." || token == ".." || token.contains("..")) {
        return Err(SshError::InvalidCommand);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SftpOperation {
    List,
    Read,
    Write,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SshCommandResult {
    pub operation_id: String,
    pub status: OperationStatus,
    pub output: String,
    pub message: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SftpResult {
    pub operation_id: String,
    pub status: OperationStatus,
    pub entries: Vec<String>,
    pub bytes: Option<Vec<u8>>,
    pub bytes_transferred: usize,
    pub total_bytes: Option<usize>,
    pub resumable: bool,
    pub resumed_from: usize,
    pub message: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    Running,
    Completed,
    Cancelled,
    TimedOut,
    Failed,
    Unavailable,
    Backpressured,
}
#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("SSH target is invalid")]
    InvalidTarget,
    #[error("SFTP path is outside the configured allowlist")]
    PathDenied,
    #[error("SFTP writes are limited to {MAX_FILE_BYTES} bytes")]
    InputTooLarge,
    #[error("operation queue is full")]
    Backpressured,
    #[error("operation not found")]
    MissingOperation,
    #[error("a command is already active for this target")]
    Busy,
    #[error("local temporary file error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SFTP resume payload does not match the original task payload")]
    ResumePayloadMismatch,
    #[error("SSH command is empty, too long, or contains unsupported shell syntax")]
    InvalidCommand,
}

#[derive(Default)]
struct Inner {
    next: u64,
    active: HashMap<String, bool>,
    targets: HashMap<String, String>,
    bindings: HashMap<GrantBinding, Vec<String>>,
    progress: HashMap<String, OperationProgress>,
}
#[derive(Default)]
pub struct SshManager {
    inner: Mutex<Inner>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OperationProgress {
    pub operation_id: String,
    pub status: OperationStatus,
    pub bytes_transferred: usize,
    pub total_bytes: Option<usize>,
    pub message: String,
}
impl SshManager {
    #[cfg(test)]
    fn begin(&self, target: &SshTarget) -> Result<String, SshError> {
        let key = format!("{}@{}:{}", target.user, target.host, target.port);
        let mut inner = self.inner.lock().map_err(|_| SshError::Backpressured)?;
        if inner.active.len() >= MAX_OPERATIONS {
            return Err(SshError::Backpressured);
        }
        if inner.targets.values().any(|v| v == &key) {
            return Err(SshError::Busy);
        }
        let id = format!("ssh-op-{}", inner.next);
        inner.next += 1;
        inner.active.insert(id.clone(), false);
        inner.targets.insert(id.clone(), key);
        inner.progress.insert(
            id.clone(),
            OperationProgress {
                operation_id: id.clone(),
                status: OperationStatus::Running,
                bytes_transferred: 0,
                total_bytes: None,
                message: "Operation is running".into(),
            },
        );
        Ok(id)
    }
    fn begin_bound(
        &self,
        target: &SshTarget,
        binding: Option<&GrantBinding>,
    ) -> Result<String, SshError> {
        let key = format!("{}@{}:{}", target.user, target.host, target.port);
        let mut inner = self.inner.lock().map_err(|_| SshError::Backpressured)?;
        if inner.active.len() >= MAX_OPERATIONS {
            return Err(SshError::Backpressured);
        }
        if inner.targets.values().any(|value| value == &key) {
            return Err(SshError::Busy);
        }
        let id = format!("ssh-op-{}", inner.next);
        inner.next += 1;
        inner.active.insert(id.clone(), false);
        inner.targets.insert(id.clone(), key);
        inner.progress.insert(
            id.clone(),
            OperationProgress {
                operation_id: id.clone(),
                status: OperationStatus::Running,
                bytes_transferred: 0,
                total_bytes: None,
                message: "Operation is running".into(),
            },
        );
        if let Some(binding) = binding {
            inner
                .bindings
                .entry(binding.clone())
                .or_default()
                .push(id.clone());
        }
        Ok(id)
    }
    pub fn cancel_binding(&self, binding: &GrantBinding) {
        if let Ok(mut inner) = self.inner.lock() {
            let ids = inner.bindings.remove(binding).unwrap_or_default();
            for id in ids {
                if let Some(cancelled) = inner.active.get_mut(&id) {
                    *cancelled = true;
                }
            }
        }
    }
    pub fn cancel(&self, id: &str) -> Result<(), SshError> {
        let mut inner = self.inner.lock().map_err(|_| SshError::MissingOperation)?;
        let cancelled = inner.active.get_mut(id).ok_or(SshError::MissingOperation)?;
        *cancelled = true;
        Ok(())
    }
    pub fn progress(&self, id: &str) -> Result<OperationProgress, SshError> {
        let inner = self.inner.lock().map_err(|_| SshError::MissingOperation)?;
        inner
            .progress
            .get(id)
            .cloned()
            .ok_or(SshError::MissingOperation)
    }
    fn set_progress(
        &self,
        id: &str,
        status: OperationStatus,
        bytes: usize,
        total: Option<usize>,
        message: impl Into<String>,
    ) {
        if let Ok(mut inner) = self.inner.lock() {
            if let Some(progress) = inner.progress.get_mut(id) {
                progress.status = status;
                progress.bytes_transferred = bytes;
                progress.total_bytes = total;
                progress.message = message.into();
            }
        }
    }
    fn cancelled(&self, id: &str) -> bool {
        self.inner
            .lock()
            .ok()
            .and_then(|i| i.active.get(id).copied())
            .unwrap_or(true)
    }
    fn finish(&self, id: &str) {
        if let Ok(mut i) = self.inner.lock() {
            i.active.remove(id);
            i.targets.remove(id);
            for ids in i.bindings.values_mut() {
                ids.retain(|bound_id| bound_id != id);
            }
            i.bindings.retain(|_, ids| !ids.is_empty());
        }
    }
}

pub fn executable_on_path(program: &str) -> Option<PathBuf> {
    env::var_os("PATH").and_then(|paths| {
        env::split_paths(&paths).find_map(|dir| {
            let candidate = dir.join(program);
            candidate.is_file().then_some(candidate)
        })
    })
}
pub fn validate_target(target: &SshTarget) -> Result<(), SshError> {
    let valid = |value: &str, max: usize, allowed: fn(char) -> bool| {
        !value.is_empty() && value.len() <= max && value.chars().all(allowed)
    };
    if target.port == 0
        || !valid(&target.host, 253, |c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':')
        })
        || !valid(&target.user, 64, |c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
        })
    {
        return Err(SshError::InvalidTarget);
    }
    Ok(())
}
fn target_arg(target: &SshTarget) -> String {
    format!("{}@{}", target.user, target.host)
}
fn base_args(target: &SshTarget, timeout: Duration) -> Vec<String> {
    let seconds = timeout.as_secs().clamp(1, 60).to_string();
    vec![
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "NumberOfPasswordPrompts=0".into(),
        "-o".into(),
        "KbdInteractiveAuthentication=no".into(),
        "-o".into(),
        "PasswordAuthentication=no".into(),
        "-o".into(),
        "StrictHostKeyChecking=yes".into(),
        "-o".into(),
        format!("ConnectTimeout={seconds}"),
        "-o".into(),
        format!("Port={}", target.port),
    ]
}
fn sftp_args(target: &SshTarget, timeout: Duration) -> Vec<String> {
    let mut args = base_args(target, timeout);
    args.insert(0, "-b".into());
    args.insert(1, "-".into());
    args.push(target_arg(target));
    args
}
enum Run {
    Done(String),
    Cancelled,
    TimedOut,
    Failed(String),
}

struct OutputDrain {
    captured: Arc<Mutex<Vec<u8>>>,
    finished: mpsc::Receiver<()>,
    stopped: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

#[cfg(unix)]
trait OutputReader: Read + Send + std::os::fd::AsRawFd {}
#[cfg(unix)]
impl<T: Read + Send + std::os::fd::AsRawFd> OutputReader for T {}
#[cfg(windows)]
trait OutputReader: Read + Send + std::os::windows::io::AsRawHandle {}
#[cfg(windows)]
impl<T: Read + Send + std::os::windows::io::AsRawHandle> OutputReader for T {}

impl OutputDrain {
    fn start(reader: impl OutputReader + 'static) -> std::io::Result<Self> {
        #[cfg(unix)]
        unsafe {
            let flags = libc::fcntl(reader.as_raw_fd(), libc::F_GETFL);
            if flags < 0
                || libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        let captured = Arc::new(Mutex::new(Vec::new()));
        let output = captured.clone();
        let (done, finished) = mpsc::channel();
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = stopped.clone();
        let worker = thread::spawn(move || {
            let mut reader = reader;
            let mut buffer = [0u8; 8192];
            while !stop.load(Ordering::Acquire) {
                #[cfg(windows)]
                {
                    let mut available = 0;
                    let readable = unsafe {
                        windows_sys::Win32::System::Pipes::PeekNamedPipe(
                            reader.as_raw_handle() as _,
                            std::ptr::null_mut(),
                            0,
                            std::ptr::null_mut(),
                            &mut available,
                            std::ptr::null_mut(),
                        )
                    };
                    if readable == 0 {
                        break;
                    }
                    if available == 0 {
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                }
                match reader.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => {
                        if let Ok(mut bytes) = output.lock() {
                            let keep = count.min(MAX_OUTPUT_BYTES.saturating_sub(bytes.len()));
                            bytes.extend_from_slice(&buffer[..keep]);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        #[cfg(unix)]
                        unsafe {
                            let mut descriptor = libc::pollfd {
                                fd: reader.as_raw_fd(),
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            libc::poll(&mut descriptor, 1, 10);
                        }
                        #[cfg(windows)]
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            let _ = done.send(());
        });
        Ok(Self {
            captured,
            finished,
            stopped,
            worker: Some(worker),
        })
    }

    fn collect(self) -> Vec<u8> {
        // A remote child may leave a descendant holding its output pipe.
        // Wait briefly for buffered output; Drop then cancels the reader even
        // if another process still holds the pipe open.
        let _ = self.finished.recv_timeout(Duration::from_millis(100));
        let output = self
            .captured
            .lock()
            .map(|bytes| bytes.clone())
            .unwrap_or_default();
        output
    }
}
impl Drop for OutputDrain {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            // Unix nonblocking reads poll stop every 10 ms. Windows uses an
            // exclusive pipe reader with PeekNamedPipe; synchronous-handle
            // cancellation still needs verification on Windows.
            let _ = worker.join();
        }
    }
}

fn run(
    program: &Path,
    args: &[String],
    input: Option<&[u8]>,
    manager: &SshManager,
    id: &str,
    timeout: Duration,
) -> Run {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Suppress Windows console allocation for background ssh.exe / sftp.exe invocations.
    crate::configure_background_command(&mut command);
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => return Run::Failed(format!("Unable to start local OpenSSH client: {e}")),
    };
    // Drain both streams while the process runs. Waiting for exit first can
    // deadlock as soon as either OS pipe fills; retain only bounded output.
    let drains = child
        .stdout
        .take()
        .map(OutputDrain::start)
        .transpose()
        .and_then(|stdout| {
            child
                .stderr
                .take()
                .map(OutputDrain::start)
                .transpose()
                .map(|stderr| (stdout, stderr))
        });
    let (stdout, stderr) = match drains {
        Ok(drains) => drains,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            return Run::Failed(format!("Unable to capture OpenSSH output: {error}"));
        }
    };
    if let Some(bytes) = input {
        if let Some(mut stdin) = child.stdin.take() {
            if stdin.write_all(bytes).is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return Run::Failed("Unable to provide SFTP batch input".into());
            }
        }
    }
    let started = Instant::now();
    loop {
        if manager.cancelled(id) {
            let _ = child.kill();
            let _ = child.wait();
            return Run::Cancelled;
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Run::TimedOut;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = stdout.map(OutputDrain::collect).unwrap_or_default();
                if let Some(stderr) = stderr {
                    let errors = stderr.collect();
                    let remaining = MAX_OUTPUT_BYTES.saturating_sub(out.len());
                    out.extend_from_slice(&errors[..errors.len().min(remaining)]);
                }
                let text =
                    String::from_utf8_lossy(&out[..out.len().min(MAX_OUTPUT_BYTES)]).into_owned();
                return if status.success() {
                    Run::Done(text)
                } else {
                    Run::Failed(if text.is_empty() {
                        "OpenSSH command failed".into()
                    } else {
                        text
                    })
                };
            }
            Ok(None) => thread::sleep(Duration::from_millis(25)),
            Err(e) => {
                // A wait/monitoring error does not tell us whether the child
                // is still alive.  Close the process explicitly before
                // returning so a failed cancellation/timeout observer cannot
                // leave an SSH or SFTP subprocess behind.
                let _ = child.kill();
                let _ = child.wait();
                return Run::Failed(format!("Unable to monitor OpenSSH command: {e}"));
            }
        }
    }
}
fn resolve_remote_path(
    client: &Path,
    target: &SshTarget,
    remote: &str,
    manager: &SshManager,
    id: &str,
    timeout: Duration,
) -> Run {
    run(
        client,
        &sftp_args(target, timeout),
        Some(format!("realpath {remote}\n").as_bytes()),
        manager,
        id,
        timeout,
    )
}
fn remaining_timeout(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(1))
}
fn parse_resolved_remote_path(output: &str) -> Result<String, SshError> {
    output
        .lines()
        .find_map(|line| line.strip_prefix("Remote real path: ").map(str::trim))
        .ok_or(SshError::PathDenied)
        .and_then(safe_remote_path)
}
fn safe_remote_path(path: &str) -> Result<String, SshError> {
    if path.len() > 1024
        || !path.starts_with('/')
        || path.contains('\0')
        || path.split('/').any(|p| p == "..")
        || !path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
    {
        return Err(SshError::PathDenied);
    }
    let normalized = path.trim_end_matches('/');
    if ALLOWED_SFTP_ROOTS
        .iter()
        .any(|root| normalized == *root || normalized.starts_with(&format!("{root}/")))
    {
        Ok(normalized.to_owned())
    } else {
        Err(SshError::PathDenied)
    }
}

/// Quote a path for the OpenSSH SFTP batch language.  Remote paths are
/// currently restricted to a shell-safe allowlist, but local staging paths
/// are controlled by the operating system and may contain spaces or quotes.
fn sftp_batch_path(path: &str) -> String {
    format!("'{}'", path.replace('\'', "'\\''"))
}

fn stage_directory(operation_id: &str) -> Result<PathBuf, SshError> {
    let directory = env::temp_dir().join(format!("aixnn-{operation_id}"));
    match fs::symlink_metadata(&directory) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(SshError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "SFTP staging path is not a private directory",
            )))
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&directory)?,
        Err(error) => return Err(error.into()),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    }
    Ok(directory)
}

fn prepare_or_validate_write_payload(
    staged: &Path,
    staged_digest: &Path,
    payload: &[u8],
    resume: bool,
) -> Result<(), SshError> {
    if !resume || !staged.exists() {
        fs::write(staged, payload)?;
        fs::write(
            staged_digest,
            format!("{:x}", Sha256::digest(payload)).as_bytes(),
        )?;
        return Ok(());
    }
    let expected = format!("{:x}", Sha256::digest(payload));
    let actual = fs::read_to_string(staged_digest)?;
    if actual.trim() != expected
        || fs::metadata(staged)
            .map(|metadata| metadata.len() as usize != payload.len())
            .unwrap_or(true)
    {
        return Err(SshError::ResumePayloadMismatch);
    }
    Ok(())
}

pub fn run_terminal(
    manager: &SshManager,
    target: &SshTarget,
    action: TerminalAction,
    timeout: Duration,
) -> Result<SshCommandResult, SshError> {
    run_terminal_bound(manager, target, action, timeout, None)
}

pub fn run_terminal_bound(
    manager: &SshManager,
    target: &SshTarget,
    action: TerminalAction,
    timeout: Duration,
    binding: Option<&GrantBinding>,
) -> Result<SshCommandResult, SshError> {
    validate_target(target)?;
    if let TerminalAction::Command { command } = &action {
        validate_command(command)?;
    }
    let id = manager.begin_bound(target, binding)?;
    let Some(client) = executable_on_path("ssh") else {
        manager.finish(&id);
        return Ok(SshCommandResult {
            operation_id: id,
            status: OperationStatus::Unavailable,
            output: String::new(),
            message: "OpenSSH client (ssh) was not found on PATH; no connection was attempted."
                .into(),
        });
    };
    let mut args = base_args(target, timeout);
    args.push(target_arg(target));
    args.push(action.command());
    let result = match run(&client, &args, None, manager, &id, timeout) {
        Run::Done(output) => SshCommandResult {
            operation_id: id.clone(),
            status: OperationStatus::Completed,
            output,
            message: "Controlled SSH command completed.".into(),
        },
        Run::Cancelled => SshCommandResult {
            operation_id: id.clone(),
            status: OperationStatus::Cancelled,
            output: String::new(),
            message: "SSH command was cancelled and its child process was stopped.".into(),
        },
        Run::TimedOut => SshCommandResult {
            operation_id: id.clone(),
            status: OperationStatus::TimedOut,
            output: String::new(),
            message: "SSH command timed out and its child process was stopped.".into(),
        },
        Run::Failed(message) => SshCommandResult {
            operation_id: id.clone(),
            status: OperationStatus::Failed,
            output: String::new(),
            message,
        },
    };
    manager.finish(&id);
    Ok(result)
}
pub fn run_sftp(
    manager: &SshManager,
    target: &SshTarget,
    operation: SftpOperation,
    remote_path: &str,
    write_bytes: Option<&[u8]>,
    timeout: Duration,
) -> Result<SftpResult, SshError> {
    run_sftp_bound(
        manager,
        target,
        operation,
        remote_path,
        write_bytes,
        timeout,
        None,
    )
}

pub fn run_sftp_bound(
    manager: &SshManager,
    target: &SshTarget,
    operation: SftpOperation,
    remote_path: &str,
    write_bytes: Option<&[u8]>,
    timeout: Duration,
    binding: Option<&GrantBinding>,
) -> Result<SftpResult, SshError> {
    run_sftp_bound_task(
        manager,
        target,
        operation,
        remote_path,
        write_bytes,
        timeout,
        binding,
        None,
        false,
    )
}

/// Executes a bounded transfer with an optional caller-owned task key. When a
/// task is interrupted, its private staging file is retained and OpenSSH's
/// `reget`/`reput` continuation is used on the next attempt. The task key is
/// validated and never becomes a remote path or command fragment.
#[allow(clippy::too_many_arguments)]
pub fn run_sftp_bound_task(
    manager: &SshManager,
    target: &SshTarget,
    operation: SftpOperation,
    remote_path: &str,
    write_bytes: Option<&[u8]>,
    timeout: Duration,
    binding: Option<&GrantBinding>,
    task_id: Option<&str>,
    resume: bool,
) -> Result<SftpResult, SshError> {
    validate_target(target)?;
    let remote = safe_remote_path(remote_path)?;
    if operation == SftpOperation::Write && write_bytes.unwrap_or_default().len() > MAX_FILE_BYTES {
        return Err(SshError::InputTooLarge);
    }
    if operation != SftpOperation::Write && write_bytes.is_some() {
        return Err(SshError::InputTooLarge);
    }
    let id = manager.begin_bound(target, binding)?;
    let deadline = Instant::now() + timeout;
    let total_bytes =
        (operation == SftpOperation::Write).then(|| write_bytes.unwrap_or_default().len());
    manager.set_progress(
        &id,
        OperationStatus::Running,
        0,
        total_bytes,
        "Preparing bounded SFTP transfer",
    );
    let Some(client) = executable_on_path("sftp") else {
        manager.finish(&id);
        return Ok(SftpResult {
            operation_id: id,
            status: OperationStatus::Unavailable,
            entries: vec![],
            bytes: None,
            bytes_transferred: 0,
            total_bytes,
            resumable: false,
            resumed_from: 0,
            message:
                "OpenSSH SFTP client (sftp) was not found on PATH; no connection was attempted."
                    .into(),
        });
    };
    let task_id_valid = task_id.filter(|value| {
        !value.is_empty()
            && value.len() <= 96
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    if task_id.is_some() && task_id_valid.is_none() {
        manager.finish(&id);
        return Err(SshError::PathDenied);
    }
    let task_key = task_id_valid.map(|value| {
        let scope = binding
            .map(|value| {
                format!(
                    "{}:{}:{}",
                    value.access_grant_id, value.session_grant_id, value.nonce
                )
            })
            .unwrap_or_else(|| "local".into());
        format!(
            "{:x}",
            Sha256::digest(format!("{scope}:{value}").as_bytes())
        )
    });
    let remote = match resolve_remote_path(
        &client,
        target,
        &remote,
        manager,
        &id,
        remaining_timeout(deadline),
    ) {
        Run::Done(output) => parse_resolved_remote_path(&output).map_err(|_| {
            (
                OperationStatus::Failed,
                "SFTP realpath resolved outside the allowlist or returned an invalid response"
                    .to_owned(),
            )
        }),
        Run::Cancelled => Err((
            OperationStatus::Cancelled,
            "SFTP realpath resolution was cancelled; no file operation was attempted.".into(),
        )),
        Run::TimedOut => Err((
            OperationStatus::TimedOut,
            "SFTP realpath resolution timed out; no file operation was attempted.".into(),
        )),
        Run::Failed(message) => Err((
            OperationStatus::Failed,
            format!("SFTP realpath resolution failed: {message}"),
        )),
    };
    let remote = match remote {
        Ok(remote) => remote,
        Err((status, message)) => {
            manager.set_progress(&id, status.clone(), 0, total_bytes, message.clone());
            manager.finish(&id);
            return Ok(SftpResult {
                operation_id: id,
                status,
                entries: vec![],
                bytes: None,
                bytes_transferred: 0,
                total_bytes,
                resumable: task_key.is_some(),
                resumed_from: 0,
                message,
            });
        }
    };
    let stage_directory = match stage_directory(task_key.as_deref().unwrap_or(&id)) {
        Ok(directory) => directory,
        Err(error) => {
            manager.finish(&id);
            return Err(error);
        }
    };
    let staged = stage_directory.join("payload");
    let staged_digest = stage_directory.join("payload.sha256");
    let resumed_from = if resume {
        fs::metadata(&staged)
            .map(|metadata| metadata.len() as usize)
            .unwrap_or(0)
    } else {
        0
    };
    let batch = match operation {
        SftpOperation::List => format!("ls -1 {}\n", sftp_batch_path(&remote)),
        SftpOperation::Read => format!(
            "{} {} {}\n",
            if resume { "reget" } else { "get" },
            sftp_batch_path(&remote),
            sftp_batch_path(&staged.display().to_string())
        ),
        SftpOperation::Write => {
            let payload = write_bytes.unwrap_or_default();
            if let Err(error) =
                prepare_or_validate_write_payload(&staged, &staged_digest, payload, resume)
            {
                if !matches!(error, SshError::ResumePayloadMismatch) {
                    let _ = fs::remove_dir_all(&stage_directory);
                }
                manager.finish(&id);
                return Err(error);
            }
            format!(
                "{} {} {}\n",
                if resume { "reput" } else { "put" },
                sftp_batch_path(&staged.display().to_string()),
                sftp_batch_path(&remote)
            )
        }
    };
    let args = sftp_args(target, remaining_timeout(deadline));
    let outcome = run(
        &client,
        &args,
        Some(batch.as_bytes()),
        manager,
        &id,
        remaining_timeout(deadline),
    );
    let bytes = if matches!(outcome, Run::Done(_)) && operation == SftpOperation::Read {
        match fs::metadata(&staged) {
            Ok(m) if m.len() <= MAX_FILE_BYTES as u64 => fs::read(&staged).ok(),
            _ => None,
        }
    } else {
        None
    };
    let read_staging_failed = operation == SftpOperation::Read && bytes.is_none();
    let transferred_bytes = if operation == SftpOperation::Read {
        bytes.as_ref().map_or(0, Vec::len)
    } else {
        total_bytes.unwrap_or(0)
    };
    let final_status = match &outcome {
        Run::Done(_) if !read_staging_failed => OperationStatus::Completed,
        Run::Cancelled => OperationStatus::Cancelled,
        Run::TimedOut => OperationStatus::TimedOut,
        _ => OperationStatus::Failed,
    };
    manager.set_progress(
        &id,
        final_status,
        transferred_bytes,
        total_bytes,
        "SFTP operation finished",
    );
    let result = match outcome {
        Run::Done(output) => SftpResult {
            operation_id: id.clone(),
            status: if read_staging_failed {
                OperationStatus::Failed
            } else {
                OperationStatus::Completed
            },
            entries: if operation == SftpOperation::List {
                output.lines().take(512).map(str::to_owned).collect()
            } else {
                vec![]
            },
            bytes,
            bytes_transferred: transferred_bytes,
            total_bytes,
            resumable: task_key.is_some(),
            resumed_from,
            message: if read_staging_failed {
                "SFTP download exceeded the local size limit or did not create its staged file."
                    .into()
            } else {
                "SFTP operation completed within its allowlisted path.".into()
            },
        },
        Run::Cancelled => SftpResult {
            operation_id: id.clone(),
            status: OperationStatus::Cancelled,
            entries: vec![],
            bytes: None,
            bytes_transferred: 0,
            total_bytes,
            resumable: task_key.is_some(),
            resumed_from,
            message: "SFTP operation was cancelled and its child process was stopped.".into(),
        },
        Run::TimedOut => SftpResult {
            operation_id: id.clone(),
            status: OperationStatus::TimedOut,
            entries: vec![],
            bytes: None,
            bytes_transferred: 0,
            total_bytes,
            resumable: task_key.is_some(),
            resumed_from,
            message: "SFTP operation timed out and its child process was stopped.".into(),
        },
        Run::Failed(message) => SftpResult {
            operation_id: id.clone(),
            status: OperationStatus::Failed,
            entries: vec![],
            bytes: None,
            bytes_transferred: 0,
            total_bytes,
            resumable: task_key.is_some(),
            resumed_from,
            message,
        },
    };
    if task_key.is_none()
        || matches!(
            result.status,
            OperationStatus::Completed | OperationStatus::Failed | OperationStatus::Unavailable
        )
    {
        let _ = fs::remove_dir_all(&stage_directory);
    }
    manager.finish(&id);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn output_reader_exits_while_another_process_keeps_the_pipe_open() {
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let drain = OutputDrain::start(child.stdout.take().unwrap()).unwrap();
        thread::sleep(Duration::from_millis(25));
        let started = Instant::now();
        // Drop cancels and joins the actual reader, while the known test
        // process still holds the write end open for another thirty seconds.
        drop(drain);
        let elapsed = started.elapsed();
        let still_running = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let _ = child.wait();
        assert!(still_running);
        assert!(elapsed < Duration::from_secs(1));
    }

    #[test]
    fn terminal_command_requires_the_struct_variant_wire_shape() {
        let action: TerminalAction = serde_json::from_value(serde_json::json!({
            "command": { "command": "whoami" }
        }))
        .unwrap();
        assert_eq!(
            action,
            TerminalAction::Command {
                command: "whoami".into()
            }
        );
        assert!(serde_json::from_value::<TerminalAction>(serde_json::json!({
            "command": "whoami"
        }))
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn process_output_larger_than_both_pipes_completes_with_bounded_capture() {
        let manager = SshManager::default();
        let id = manager
            .begin(&SshTarget {
                host: "test".into(),
                user: "test".into(),
                port: 22,
            })
            .unwrap();
        let result = run(Path::new("/bin/sh"), &[
            "-c".into(),
            "dd if=/dev/zero bs=65536 count=32 2>/dev/null; (dd if=/dev/zero bs=65536 count=32 2>/dev/null) >&2".into(),
        ], None, &manager, &id, Duration::from_secs(3));
        manager.finish(&id);
        assert!(matches!(result, Run::Done(output) if output.len() == MAX_OUTPUT_BYTES));
    }

    #[cfg(unix)]
    #[test]
    fn timeout_and_cancellation_do_not_wait_for_inherited_output_pipes() {
        for cancelled in [false, true] {
            let manager = SshManager::default();
            let id = manager
                .begin(&SshTarget {
                    host: "test".into(),
                    user: "test".into(),
                    port: 22,
                })
                .unwrap();
            if cancelled {
                manager.cancel(&id).unwrap();
            }
            let started = Instant::now();
            let result = run(
                Path::new("/bin/sh"),
                &["-c".into(), "sleep 2 & wait".into()],
                None,
                &manager,
                &id,
                Duration::from_millis(50),
            );
            manager.finish(&id);
            assert!(if cancelled {
                matches!(result, Run::Cancelled)
            } else {
                matches!(result, Run::TimedOut)
            });
            assert!(started.elapsed() < Duration::from_secs(1));
        }
    }

    #[test]
    fn ssh_and_sftp_use_a_shared_port_option() {
        let target = SshTarget {
            host: "127.0.0.1".into(),
            user: "dev".into(),
            port: 2222,
        };
        for args in [
            base_args(&target, Duration::from_secs(5)),
            sftp_args(&target, Duration::from_secs(5)),
        ] {
            assert!(args.windows(2).any(|pair| pair == ["-o", "Port=2222"]));
            assert!(!args.iter().any(|arg| arg == "-p"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn installed_sftp_accepts_the_generated_arguments_without_connecting() {
        let Some(client) = executable_on_path("sftp") else {
            return;
        };
        // Substitute a transport that exits immediately: exercise the real
        // SFTP option parser without contacting any SSH server.
        let Some(transport) = executable_on_path("false") else {
            return;
        };
        let args = sftp_args(
            &SshTarget {
                host: "127.0.0.1".into(),
                user: "dev".into(),
                port: 2222,
            },
            Duration::from_secs(1),
        );
        let output = Command::new(client)
            .arg("-S")
            .arg(transport)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("usage:"),
            "SFTP rejected its arguments: {stderr}"
        );
    }

    #[test]
    fn target_and_paths_are_strict() {
        assert!(validate_target(&SshTarget {
            host: "host.example".into(),
            user: "dev_1".into(),
            port: 22
        })
        .is_ok());
        assert!(validate_target(&SshTarget {
            host: "x;bad".into(),
            user: "dev".into(),
            port: 22
        })
        .is_err());
        assert!(safe_remote_path("/srv/aixnn/project").is_ok());
        assert!(safe_remote_path("/srv/aixnn/../secrets").is_err());
        assert!(safe_remote_path("/etc/passwd").is_err());
    }

    #[test]
    fn command_execution_rejects_shell_operators_and_path_traversal() {
        assert!(validate_command("git status --short").is_ok());
        assert!(validate_command("uname -a").is_ok());
        assert!(validate_command("git status; cat /etc/passwd").is_err());
        assert!(validate_command("printf $(id)").is_err());
        assert!(validate_command("cat ../secrets").is_err());
        assert!(validate_command("   ").is_err());
    }
    #[test]
    fn cancellation_is_targeted() {
        let manager = SshManager::default();
        let id = manager
            .begin(&SshTarget {
                host: "host".into(),
                user: "user".into(),
                port: 22,
            })
            .unwrap();
        assert!(!manager.cancelled(&id));
        manager.cancel(&id).unwrap();
        assert!(manager.cancelled(&id));
        manager.finish(&id);
    }

    #[test]
    fn progress_survives_operation_cleanup_without_payload_data() {
        let manager = SshManager::default();
        let id = manager
            .begin(&SshTarget {
                host: "host".into(),
                user: "user".into(),
                port: 22,
            })
            .unwrap();
        manager.set_progress(&id, OperationStatus::Completed, 12, Some(12), "done");
        manager.finish(&id);
        let progress = manager.progress(&id).unwrap();
        assert_eq!(progress.status, OperationStatus::Completed);
        assert_eq!(progress.bytes_transferred, 12);
        assert_eq!(progress.total_bytes, Some(12));
    }

    #[test]
    fn binding_revocation_cancels_only_bound_operations() {
        let manager = SshManager::default();
        let target = SshTarget {
            host: "host".into(),
            user: "user".into(),
            port: 22,
        };
        let binding = GrantBinding {
            session_grant_id: "session-1".into(),
            access_grant_id: "access-1".into(),
            nonce: "0123456789abcdef".into(),
        };
        let bound = manager.begin_bound(&target, Some(&binding)).unwrap();
        let unbound = manager
            .begin(&SshTarget {
                host: "other".into(),
                user: "user".into(),
                port: 22,
            })
            .unwrap();
        manager.cancel_binding(&binding);
        assert!(manager.cancelled(&bound));
        assert!(!manager.cancelled(&unbound));
        manager.finish(&bound);
        manager.finish(&unbound);
    }

    #[test]
    fn resumable_staging_directory_is_reopened_and_hardened() {
        let operation_id = format!("stage-test-{}", std::process::id());
        let directory = stage_directory(&operation_id).unwrap();
        let reopened = stage_directory(&operation_id).unwrap();
        assert_eq!(directory, reopened);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn resume_rejects_a_changed_write_payload() {
        let operation_id = format!("payload-test-{}", std::process::id());
        let directory = stage_directory(&operation_id).unwrap();
        let staged = directory.join("payload");
        let digest = directory.join("payload.sha256");
        prepare_or_validate_write_payload(&staged, &digest, b"first", false).unwrap();
        assert!(matches!(
            prepare_or_validate_write_payload(&staged, &digest, b"second", true),
            Err(SshError::ResumePayloadMismatch)
        ));
        prepare_or_validate_write_payload(&staged, &digest, b"first", true).unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn resolved_remote_path_must_be_inside_the_allowlist() {
        assert_eq!(
            parse_resolved_remote_path("Remote real path: /srv/aixnn/project\n").unwrap(),
            "/srv/aixnn/project"
        );
        assert!(parse_resolved_remote_path("Remote real path: /etc/passwd\n").is_err());
        assert!(parse_resolved_remote_path("realpath failed\n").is_err());
    }

    #[test]
    fn sftp_batch_paths_are_quoted_for_local_filesystem_names() {
        assert_eq!(
            sftp_batch_path("/tmp/aixnn staging/it's safe"),
            "'/tmp/aixnn staging/it'\\''s safe'"
        );
    }
}
