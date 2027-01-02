//! Full-directory file RPC server & client over CTUN (`aixnn-device-files-v1\n`).
//!
//! Security invariants:
//! - Maps virtual `/srv/aixnn/...` paths onto a configured `root_dir` using
//!   `openat` with `O_NOFOLLOW | O_CLOEXEC` on Unix so symlinks and `..` cannot
//!   escape the root directory.
//! - Uses `RENAME_NOREPLACE` (Linux) / `RENAME_EXCL` (macOS) for atomic upload
//!   commit without clobbering existing files.
//! - Wire-compatible with desktop `tauri/src-tauri/src/device_files.rs`.

use crate::{
    actions::{valid_name, PRIVATE_WORKSPACE_PREFIX},
    ctun::{CtunConnection, CtunFrame, CtunStreamKind, GrantBinding},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const PREFIX: &[u8] = b"aixnn-device-files-v1\n";
pub const CHUNK_BYTES: usize = 64 * 1024;
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_TASKS: usize = 32;
const MAX_SESSION_TASKS: usize = 8;
const MAX_RESERVED_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const TTL: Duration = Duration::from_secs(15 * 60);
const ROOT: &str = "/srv/aixnn";

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileRequest {
    pub request_id: String,
    #[serde(flatten)]
    pub action: FileAction,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileAction {
    CopyList {
        path: String,
    },
    List {
        path: String,
    },
    Mkdir {
        path: String,
    },
    Rename {
        path: String,
        destination: String,
    },
    Delete {
        path: String,
        confirmed: bool,
    },
    BeginUpload {
        path: String,
        total_bytes: u64,
    },
    BeginDownload {
        path: String,
    },
    UploadChunk {
        task_id: String,
        offset: u64,
        bytes: Vec<u8>,
    },
    DownloadChunk {
        task_id: String,
        offset: u64,
    },
    Status {
        task_id: String,
    },
    Finish {
        task_id: String,
    },
    Cancel {
        task_id: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferProgress {
    pub task_id: String,
    pub path: String,
    pub direction: String,
    pub offset: u64,
    pub total_bytes: u64,
    pub completed: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FileResponse {
    pub request_id: String,
    #[serde(default)]
    pub entries: Vec<FileEntry>,
    pub task: Option<TransferProgress>,
    pub bytes: Option<Vec<u8>>,
    pub saved_path: Option<String>,
    pub error: Option<String>,
}

pub fn is_frame(frame: &CtunFrame) -> bool {
    frame.kind == CtunStreamKind::Sftp && frame.payload.starts_with(PREFIX)
}

/// Normalizes CLI user paths (`/`, `subdir/file.txt`, or `/srv/aixnn/...`) into
/// the wire `/srv/aixnn/...` virtual root expected by `device_files`.
pub fn to_virtual_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" || trimmed == ROOT {
        return ROOT.to_owned();
    }
    if trimmed == format!("{ROOT}/") {
        return ROOT.to_owned();
    }
    if trimmed.starts_with("/srv/aixnn/") {
        return trimmed.trim_end_matches('/').to_owned();
    }
    let clean = trimmed.trim_matches('/');
    format!("{ROOT}/{clean}")
}

fn io(error: std::io::Error) -> String {
    format!("Shared file operation failed: {error}")
}

fn random_id() -> Result<String> {
    let mut b = [0_u8; 16];
    getrandom::fill(&mut b).map_err(|_| "Random source unavailable")?;
    Ok(b.iter().map(|b| format!("{b:02x}")).collect())
}

fn segments(path: &str) -> Result<Vec<&str>> {
    if path.len() > 4096 {
        return Err("Shared path is too long".into());
    }
    if path == ROOT {
        return Ok(Vec::new());
    }
    let suffix = path
        .strip_prefix("/srv/aixnn/")
        .ok_or("Path is outside the shared folder")?;
    let parts: Vec<_> = suffix.split('/').collect();
    if parts.len() > 64 || parts.iter().any(|p| !valid_name(p)) {
        return Err("Invalid shared file path".into());
    }
    Ok(parts)
}

struct SafeDir {
    file: File,
    #[allow(dead_code)]
    path: PathBuf,
}

impl SafeDir {
    fn root(root: &Path) -> Result<Self> {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let file = options.open(root).map_err(io)?;
        if !file.metadata().map_err(io)?.is_dir() {
            return Err("Shared root must be a directory".into());
        }
        Ok(Self {
            file,
            path: root.to_path_buf(),
        })
    }

    fn resolve(root: &Path, parts: &[&str]) -> Result<Self> {
        let mut dir = Self::root(root)?;
        for part in parts {
            dir = dir.child(part)?;
        }
        Ok(dir)
    }

    fn parent(root: &Path, path: &str) -> Result<(Self, String)> {
        let parts = segments(path)?;
        let (name, ancestors) = parts
            .split_last()
            .ok_or("The shared root cannot be modified")?;
        Ok((Self::resolve(root, ancestors)?, (*name).to_owned()))
    }

    fn child(&self, name: &str) -> Result<Self> {
        let file = self.open(name, false, true)?;
        Ok(Self {
            file,
            path: self.path.join(name),
        })
    }

    #[cfg(unix)]
    fn open_at(parent: &File, name: &std::ffi::OsStr, access: libc::c_int) -> Result<File> {
        use std::os::fd::{AsRawFd, FromRawFd};

        let name = std::ffi::CString::new(name.as_encoded_bytes()).map_err(|_| "Invalid name")?;
        let flags = access | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags, 0o600) };
        if fd < 0 {
            return Err(io(std::io::Error::last_os_error()));
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn open(&self, name: &str, create: bool, directory: bool) -> Result<File> {
        #[cfg(unix)]
        {
            let flags = if create {
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL
            } else {
                libc::O_RDONLY
            } | if directory { libc::O_DIRECTORY } else { 0 };
            let file = Self::open_at(&self.file, name.as_ref(), flags)?;
            let metadata = file.metadata().map_err(io)?;
            if !(metadata.is_file() || directory && metadata.is_dir()) {
                return Err("Only regular files and directories are supported".into());
            }
            Ok(file)
        }
        #[cfg(not(unix))]
        {
            let _ = (name, create, directory);
            Err("SafeDir is supported on Unix hosts".into())
        }
    }

    fn names(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let fd = unsafe {
                libc::openat(
                    self.file.as_raw_fd(),
                    c".".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(io(std::io::Error::last_os_error()));
            }
            let dir = unsafe { libc::fdopendir(fd) };
            if dir.is_null() {
                unsafe { libc::close(fd) };
                return Err(io(std::io::Error::last_os_error()));
            }
            loop {
                let entry = unsafe { libc::readdir(dir) };
                if entry.is_null() {
                    break;
                }
                let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }
                    .to_str()
                    .ok()
                    .map(str::to_owned);
                if let Some(name) = name.filter(|n| valid_name(n)) {
                    names.push(name);
                }
                if names.len() > 2000 {
                    unsafe { libc::closedir(dir) };
                    return Err("Folder exceeds 2000 entries".into());
                }
            }
            unsafe { libc::closedir(dir) };
        }
        names.sort();
        Ok(names)
    }

    fn mkdir(&self, name: &str) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let n = std::ffi::CString::new(name).map_err(|_| "Invalid name")?;
            if unsafe { libc::mkdirat(self.file.as_raw_fd(), n.as_ptr(), 0o700) } != 0 {
                return Err(io(std::io::Error::last_os_error()));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = name;
            Err("mkdir supported on Unix".into())
        }
    }

    fn remove(&self, name: &str, is_dir: bool) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let n = std::ffi::CString::new(name).map_err(|_| "Invalid name")?;
            if unsafe {
                libc::unlinkat(
                    self.file.as_raw_fd(),
                    n.as_ptr(),
                    if is_dir { libc::AT_REMOVEDIR } else { 0 },
                )
            } != 0
            {
                return Err(io(std::io::Error::last_os_error()));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (name, is_dir);
            Err("remove supported on Unix".into())
        }
    }

    fn rename(&self, source: &str, target: &Self, destination: &str) -> Result<()> {
        self.rename_no_replace(source, target, destination)
            .map_err(io)
    }

    fn rename_no_replace(
        &self,
        source: &str,
        target: &Self,
        destination: &str,
    ) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let source = std::ffi::CString::new(source)?;
            let destination = std::ffi::CString::new(destination)?;
            #[cfg(target_os = "macos")]
            let status = unsafe {
                libc::renameatx_np(
                    self.file.as_raw_fd(),
                    source.as_ptr(),
                    target.file.as_raw_fd(),
                    destination.as_ptr(),
                    libc::RENAME_EXCL,
                )
            };
            #[cfg(target_os = "linux")]
            let status = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    self.file.as_raw_fd(),
                    source.as_ptr(),
                    target.file.as_raw_fd(),
                    destination.as_ptr(),
                    libc::RENAME_NOREPLACE,
                ) as i32
            };
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            let status = unsafe {
                libc::renameat(
                    self.file.as_raw_fd(),
                    source.as_ptr(),
                    target.file.as_raw_fd(),
                    destination.as_ptr(),
                )
            };
            if status != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (source, target, destination);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unsupported",
            ))
        }
    }
}

struct Transfer {
    binding: GrantBinding,
    path: String,
    parent: SafeDir,
    name: String,
    temp: Option<String>,
    file: Option<File>,
    total: u64,
    offset: u64,
    touched: Instant,
    modified: Option<SystemTime>,
    completed: bool,
}

impl Transfer {
    fn progress(&self, id: &str) -> TransferProgress {
        TransferProgress {
            task_id: id.into(),
            path: self.path.clone(),
            direction: if self.temp.is_some() {
                "upload"
            } else {
                "download"
            }
            .into(),
            offset: self.offset,
            total_bytes: self.total,
            completed: self.completed,
        }
    }
}

impl Drop for Transfer {
    fn drop(&mut self) {
        self.file.take();
        if let Some(temp) = &self.temp {
            let _ = self.parent.remove(temp, false);
        }
    }
}

#[derive(Default)]
struct Revocations {
    bindings: HashMap<GrantBinding, Instant>,
    reject_until: Option<Instant>,
}

impl Revocations {
    fn revoke(&mut self, binding: &GrantBinding) {
        let now = Instant::now();
        self.bindings.retain(|_, expiry| *expiry > now);
        let expiry = now + Duration::from_secs(3600);
        if self.bindings.len() >= 4096 && !self.bindings.contains_key(binding) {
            self.reject_until = Some(expiry);
        } else {
            self.bindings.insert(binding.clone(), expiry);
        }
    }

    fn check(&mut self, binding: &GrantBinding) -> Result<()> {
        let now = Instant::now();
        self.bindings.retain(|_, expiry| *expiry > now);
        if self.reject_until.is_some_and(|until| until > now) || self.bindings.contains_key(binding)
        {
            Err("File authorization revoked".into())
        } else {
            Ok(())
        }
    }
}

pub struct CliDeviceFiles {
    root_dir: PathBuf,
    tasks: Mutex<HashMap<String, Transfer>>,
    revoked: Mutex<Revocations>,
}

impl CliDeviceFiles {
    pub fn new(root_dir: PathBuf) -> Result<Self> {
        let canonical = root_dir
            .canonicalize()
            .map_err(|e| format!("Invalid root directory {}: {e}", root_dir.display()))?;
        if !canonical.is_dir() {
            return Err(format!(
                "Root path {} is not a directory",
                canonical.display()
            ));
        }
        Ok(Self {
            root_dir: canonical,
            tasks: Mutex::default(),
            revoked: Mutex::default(),
        })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn cancel_binding(&self, binding: &GrantBinding) {
        if let Ok(mut tasks) = self.tasks.lock() {
            if let Ok(mut revoked) = self.revoked.lock() {
                revoked.revoke(binding);
            }
            tasks.retain(|_, task| &task.binding != binding);
        }
    }

    pub fn execute(&self, binding: &GrantBinding, request: &FileRequest) -> FileResponse {
        let mut response = FileResponse {
            request_id: request.request_id.clone(),
            ..Default::default()
        };
        if let Err(error) = self.execute_inner(binding, request, &mut response) {
            response.error = Some(error);
            response.entries.clear();
            response.bytes = None;
        }
        response
    }

    fn execute_inner(
        &self,
        binding: &GrantBinding,
        request: &FileRequest,
        response: &mut FileResponse,
    ) -> Result<()> {
        validate_request(request)?;
        let mut tasks = self
            .tasks
            .lock()
            .map_err(|_| "File task state unavailable")?;
        tasks.retain(|_, task| task.touched.elapsed() < TTL);
        self.revoked
            .lock()
            .map_err(|_| "File authorization unavailable")?
            .check(binding)?;

        match &request.action {
            FileAction::List { path } | FileAction::CopyList { path } => {
                let parts = segments(path)?;
                let directory = SafeDir::resolve(&self.root_dir, &parts)?;
                let mut metadata_bytes = 0usize;
                for name in directory.names()? {
                    let Ok(file) = directory
                        .open(&name, false, true)
                        .or_else(|_| directory.open(&name, false, false))
                    else {
                        if matches!(request.action, FileAction::CopyList { .. }) {
                            return Err("Folder contains a symbolic link or special file".into());
                        }
                        continue;
                    };
                    let metadata = file.metadata().map_err(io)?;
                    metadata_bytes += name.len() * 2 + path.len() + 256;
                    if metadata_bytes > 384 * 1024 {
                        return Err("Folder metadata exceeds listing limit".into());
                    }
                    response.entries.push(FileEntry {
                        path: format!("{path}/{name}"),
                        name,
                        is_dir: metadata.is_dir(),
                        size: metadata.len(),
                        modified_ms: metadata
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|t| t.as_millis().min(u64::MAX as u128) as u64),
                    });
                }
                response
                    .entries
                    .sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
            }
            FileAction::Mkdir { path } => {
                let (parent, name) = SafeDir::parent(&self.root_dir, path)?;
                parent.mkdir(&name)?;
            }
            FileAction::Rename { path, destination } => {
                reject_busy_path(&tasks, binding, path)?;
                reject_busy_path(&tasks, binding, destination)?;
                let (parent, name) = SafeDir::parent(&self.root_dir, path)?;
                let (target, next) = SafeDir::parent(&self.root_dir, destination)?;
                let source = parent
                    .open(&name, false, true)
                    .or_else(|_| parent.open(&name, false, false))?;
                drop(source);
                parent.rename(&name, &target, &next)?;
            }
            FileAction::Delete { path, confirmed } => {
                if !confirmed {
                    return Err("Deletion requires explicit confirmation".into());
                }
                reject_busy_path(&tasks, binding, path)?;
                let (parent, name) = SafeDir::parent(&self.root_dir, path)?;
                let file = parent
                    .open(&name, false, true)
                    .or_else(|_| parent.open(&name, false, false))?;
                let is_dir = file.metadata().map_err(io)?.is_dir();
                drop(file);
                parent.remove(&name, is_dir)?;
            }
            FileAction::BeginUpload { path, .. } | FileAction::BeginDownload { path } => {
                if tasks.len() >= MAX_TASKS {
                    tasks.retain(|_, t| !t.completed);
                }
                if tasks.len() >= MAX_TASKS
                    || tasks
                        .values()
                        .filter(|t| &t.binding == binding && !t.completed)
                        .count()
                        >= MAX_SESSION_TASKS
                {
                    return Err("Too many file transfers; finish or cancel an existing task".into());
                }
                let (parent, name) = SafeDir::parent(&self.root_dir, path)?;
                let id = random_id()?;
                let (temp, file, total) = match &request.action {
                    FileAction::BeginUpload { total_bytes, .. } => {
                        if *total_bytes > MAX_FILE_BYTES {
                            return Err("File exceeds 2 GiB transfer limit".into());
                        }
                        reject_busy_path(&tasks, binding, path)?;
                        if parent.names()?.iter().any(|n| n == &name) {
                            return Err("Destination already exists".into());
                        }
                        let temp = format!("{PRIVATE_WORKSPACE_PREFIX}{id}.part");
                        let file = parent.open(&temp, true, false)?;
                        (Some(temp), file, *total_bytes)
                    }
                    _ => {
                        let file = parent.open(&name, false, false)?;
                        let total = file.metadata().map_err(io)?.len();
                        if total > MAX_FILE_BYTES {
                            return Err("File exceeds 2 GiB transfer limit".into());
                        }
                        (None, file, total)
                    }
                };
                if tasks
                    .values()
                    .filter(|t| !t.completed)
                    .map(|t| t.total)
                    .sum::<u64>()
                    .saturating_add(total)
                    > MAX_RESERVED_BYTES
                {
                    if let Some(temp) = temp {
                        drop(file);
                        let _ = parent.remove(&temp, false);
                    }
                    return Err("File transfer quota exceeded".into());
                }
                let modified = file.metadata().map_err(io)?.modified().ok();
                let transfer = Transfer {
                    binding: binding.clone(),
                    path: path.clone(),
                    parent,
                    name,
                    temp,
                    file: Some(file),
                    total,
                    offset: 0,
                    touched: Instant::now(),
                    modified,
                    completed: false,
                };
                response.task = Some(transfer.progress(&id));
                tasks.insert(id, transfer);
            }
            action => {
                let (FileAction::UploadChunk { task_id, .. }
                | FileAction::DownloadChunk { task_id, .. }
                | FileAction::Status { task_id }
                | FileAction::Finish { task_id }
                | FileAction::Cancel { task_id }) = action
                else {
                    unreachable!()
                };
                if matches!(action, FileAction::Cancel { .. }) && !tasks.contains_key(task_id) {
                    return Ok(());
                }
                let task = tasks
                    .get_mut(task_id)
                    .filter(|t| &t.binding == binding)
                    .ok_or("Transfer expired or belongs to another session")?;
                task.touched = Instant::now();
                match action {
                    FileAction::UploadChunk { offset, bytes, .. } => {
                        if task.temp.is_none()
                            || task.completed
                            || bytes.is_empty()
                            || bytes.len() > CHUNK_BYTES
                            || offset.saturating_add(bytes.len() as u64) > task.total
                        {
                            return Err("Invalid upload chunk".into());
                        }
                        let file = task.file.as_mut().ok_or("Transfer file unavailable")?;
                        if *offset < task.offset
                            && offset.saturating_add(bytes.len() as u64) <= task.offset
                        {
                            let mut previous = vec![0; bytes.len()];
                            file.seek(SeekFrom::Start(*offset)).map_err(io)?;
                            file.read_exact(&mut previous).map_err(io)?;
                            if previous != *bytes {
                                return Err("Upload resume contents do not match".into());
                            }
                        } else {
                            if *offset != task.offset {
                                return Err("Upload offset mismatch".into());
                            }
                            file.seek(SeekFrom::Start(*offset)).map_err(io)?;
                            file.write_all(bytes).map_err(io)?;
                            task.offset += bytes.len() as u64;
                        }
                    }
                    FileAction::DownloadChunk { offset, .. } => {
                        if task.temp.is_some() || task.completed || *offset > task.total {
                            return Err("Invalid download offset".into());
                        }
                        let file = task.file.as_mut().ok_or("Transfer file unavailable")?;
                        let metadata = file.metadata().map_err(io)?;
                        if metadata.len() != task.total || metadata.modified().ok() != task.modified
                        {
                            return Err("Remote file changed; restart the download".into());
                        }
                        let mut bytes =
                            vec![0; (task.total - offset).min(CHUNK_BYTES as u64) as usize];
                        file.seek(SeekFrom::Start(*offset)).map_err(io)?;
                        file.read_exact(&mut bytes).map_err(io)?;
                        task.offset = *offset + bytes.len() as u64;
                        response.bytes = Some(bytes);
                    }
                    FileAction::Finish { .. } => {
                        if !task.completed {
                            if task.offset != task.total {
                                return Err("Transfer is incomplete".into());
                            }
                            if let Some(temp) = &task.temp {
                                if let Some(file) = task.file.as_ref() {
                                    file.sync_all().map_err(io)?;
                                }
                                task.parent.rename(temp, &task.parent, &task.name)?;
                            }
                            task.file.take();
                            task.completed = true;
                        }
                    }
                    FileAction::Status { .. } | FileAction::Cancel { .. } => {}
                    _ => unreachable!(),
                }
                response.task = Some(task.progress(task_id));
                if matches!(action, FileAction::Cancel { .. }) {
                    tasks.remove(task_id);
                }
            }
        }
        Ok(())
    }
}

pub async fn handle_frame(
    manager: Arc<CliDeviceFiles>,
    frame: CtunFrame,
    allowed: bool,
) -> Result<CtunFrame> {
    if !is_frame(&frame) {
        return Err("Malformed file protocol prefix".into());
    }
    let request: FileRequest = serde_json::from_slice(&frame.payload[PREFIX.len()..])
        .map_err(|_| "Malformed file request")?;
    tokio::task::spawn_blocking(move || {
        let response = if !allowed {
            manager.cancel_binding(&frame.binding);
            FileResponse {
                request_id: request.request_id,
                error: Some("Shared file access is not approved".into()),
                ..Default::default()
            }
        } else {
            manager.execute(&frame.binding, &request)
        };
        Ok(CtunFrame {
            kind: CtunStreamKind::Sftp,
            binding: frame.binding,
            payload: encode(&response)?,
        })
    })
    .await
    .map_err(|e| format!("File worker failed: {e}"))?
}

pub async fn send_file_request(
    connection: &CtunConnection,
    binding: &GrantBinding,
    request: FileRequest,
) -> Result<FileResponse> {
    validate_request(&request)?;
    connection
        .send(CtunFrame {
            kind: CtunStreamKind::Sftp,
            binding: binding.clone(),
            payload: encode(&request)?,
        })
        .await
        .map_err(|e| e.to_string())?;
    let frame = connection
        .recv_bound(binding)
        .await
        .map_err(|e| e.to_string())?;
    if !is_frame(&frame) {
        return Err("Malformed file response prefix".into());
    }
    let response: FileResponse = serde_json::from_slice(&frame.payload[PREFIX.len()..])
        .map_err(|_| "Malformed file response")?;
    if response.request_id != request.request_id {
        return Err("File response request mismatch".into());
    }
    if let Some(error) = &response.error {
        return Err(error.clone());
    }
    validate_response(&request, &response)?;
    Ok(response)
}

pub struct ClientFileSession<'a> {
    pub connection: &'a CtunConnection,
    pub binding: &'a GrantBinding,
}

impl<'a> ClientFileSession<'a> {
    async fn call(&self, action: FileAction) -> Result<FileResponse> {
        let req = FileRequest {
            request_id: uuid::Uuid::new_v4().to_string(),
            action,
        };
        send_file_request(self.connection, self.binding, req).await
    }

    pub async fn list(&self, virtual_path: &str) -> Result<Vec<FileEntry>> {
        let resp = self
            .call(FileAction::List {
                path: to_virtual_path(virtual_path),
            })
            .await?;
        Ok(resp.entries)
    }

    pub async fn mkdir(&self, virtual_path: &str) -> Result<()> {
        self.call(FileAction::Mkdir {
            path: to_virtual_path(virtual_path),
        })
        .await?;
        Ok(())
    }

    pub async fn rename(&self, src: &str, dst: &str) -> Result<()> {
        self.call(FileAction::Rename {
            path: to_virtual_path(src),
            destination: to_virtual_path(dst),
        })
        .await?;
        Ok(())
    }

    pub async fn delete(&self, virtual_path: &str) -> Result<()> {
        self.call(FileAction::Delete {
            path: to_virtual_path(virtual_path),
            confirmed: true,
        })
        .await?;
        Ok(())
    }

    pub async fn download_to_file(&self, remote: &str, local_path: &Path) -> Result<u64> {
        let begin = self
            .call(FileAction::BeginDownload {
                path: to_virtual_path(remote),
            })
            .await?;
        let task = begin.task.ok_or("Missing download task")?;
        let mut out = File::create(local_path)
            .map_err(|e| format!("Failed to create {}: {e}", local_path.display()))?;
        let mut offset = 0u64;
        while offset < task.total_bytes {
            let chunk = self
                .call(FileAction::DownloadChunk {
                    task_id: task.task_id.clone(),
                    offset,
                })
                .await?;
            let bytes = chunk.bytes.ok_or("Missing download chunk payload")?;
            if bytes.is_empty() {
                break;
            }
            out.write_all(&bytes)
                .map_err(|e| format!("Failed to write {}: {e}", local_path.display()))?;
            offset += bytes.len() as u64;
        }
        out.sync_all()
            .map_err(|e| format!("Failed to sync {}: {e}", local_path.display()))?;
        self.call(FileAction::Finish {
            task_id: task.task_id,
        })
        .await?;
        Ok(offset)
    }

    pub async fn upload_from_file(&self, local_path: &Path, remote: &str) -> Result<u64> {
        let mut file = File::open(local_path)
            .map_err(|e| format!("Failed to open {}: {e}", local_path.display()))?;
        let total_bytes = file
            .metadata()
            .map_err(|e| format!("Failed to stat {}: {e}", local_path.display()))?
            .len();
        let begin = self
            .call(FileAction::BeginUpload {
                path: to_virtual_path(remote),
                total_bytes,
            })
            .await?;
        let task = begin.task.ok_or("Missing upload task")?;
        let mut offset = 0u64;
        let mut buf = vec![0u8; CHUNK_BYTES];
        while offset < total_bytes {
            let n = file
                .read(&mut buf)
                .map_err(|e| format!("Failed to read {}: {e}", local_path.display()))?;
            if n == 0 {
                break;
            }
            self.call(FileAction::UploadChunk {
                task_id: task.task_id.clone(),
                offset,
                bytes: buf[..n].to_vec(),
            })
            .await?;
            offset += n as u64;
        }
        self.call(FileAction::Finish {
            task_id: task.task_id,
        })
        .await?;
        Ok(offset)
    }
}

fn reject_busy_path(
    tasks: &HashMap<String, Transfer>,
    binding: &GrantBinding,
    path: &str,
) -> Result<()> {
    if tasks.values().any(|t| {
        &t.binding == binding
            && !t.completed
            && (t.path == path || t.path.starts_with(&format!("{path}/")))
    }) {
        Err("Path is in use by an active transfer".into())
    } else {
        Ok(())
    }
}

fn validate_request(request: &FileRequest) -> Result<()> {
    if request.request_id.is_empty()
        || request.request_id.len() > 128
        || !request
            .request_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("Invalid file request ID".into());
    }
    if let FileAction::UploadChunk { bytes, .. } = &request.action {
        if bytes.len() > CHUNK_BYTES {
            return Err("Chunk exceeds 64 KiB".into());
        }
    }
    Ok(())
}

fn validate_response(request: &FileRequest, response: &FileResponse) -> Result<()> {
    if request.request_id != response.request_id {
        return Err("File response request mismatch".into());
    }
    if response
        .bytes
        .as_ref()
        .is_some_and(|b| b.len() > CHUNK_BYTES)
    {
        return Err("Remote file chunk exceeds limit".into());
    }
    let Some(task) = &response.task else {
        return if matches!(
            request.action,
            FileAction::CopyList { .. }
                | FileAction::List { .. }
                | FileAction::Mkdir { .. }
                | FileAction::Rename { .. }
                | FileAction::Delete { .. }
                | FileAction::Cancel { .. }
        ) {
            Ok(())
        } else {
            Err("File response is missing transfer progress".into())
        };
    };
    segments(&task.path)?;
    match &request.action {
        FileAction::BeginUpload { path, total_bytes }
            if path == &task.path
                && task.direction == "upload"
                && *total_bytes == task.total_bytes
                && task.offset == 0 => {}
        FileAction::BeginDownload { path }
            if path == &task.path && task.direction == "download" && task.offset == 0 => {}
        FileAction::UploadChunk { task_id, .. }
            if task_id == &task.task_id && task.direction == "upload" => {}
        FileAction::DownloadChunk { task_id, offset }
            if task_id == &task.task_id
                && task.direction == "download"
                && response
                    .bytes
                    .as_ref()
                    .is_some_and(|b| *offset + b.len() as u64 == task.offset) => {}
        FileAction::Status { task_id }
        | FileAction::Finish { task_id }
        | FileAction::Cancel { task_id }
            if task_id == &task.task_id => {}
        _ => return Err("File response operation mismatch".into()),
    }
    Ok(())
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut payload = PREFIX.to_vec();
    payload.extend(serde_json::to_vec(value).map_err(|e| e.to_string())?);
    if payload.len() > 512 * 1024 {
        return Err("File protocol payload exceeds limit".into());
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctun::{self, CtunEndpoint, GrantAuthorizer, GrantRegistry};
    use rcgen::{generate_simple_self_signed, CertifiedKey};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use std::fs;

    #[tokio::test]
    async fn ctun_loopback_supports_full_directory_operations_and_rejects_escape() {
        crate::cli::init_tls();
        let root = std::env::temp_dir().join(format!("aixnn-cli-files-{}", uuid::Uuid::new_v4()));
        let local_tmp =
            std::env::temp_dir().join(format!("aixnn-cli-local-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&local_tmp).unwrap();

        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.der().clone();
        let key_der = PrivatePkcs8KeyDer::from(signing_key.serialize_der());

        let server_ep = Arc::new(
            CtunEndpoint::bind_pinned_identity(
                cert_der.clone(),
                key_der,
                std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            )
            .unwrap(),
        );
        let addr = server_ep.local_addr().unwrap();

        let binding = GrantBinding {
            session_grant_id: format!("direct:{}", uuid::Uuid::new_v4()),
            access_grant_id: uuid::Uuid::new_v4().to_string(),
            nonce: "nonce_files_loopback_test_123".into(),
        };
        let registry = Arc::new(GrantRegistry::default());
        registry.allow_scoped(binding.clone(), &[CtunStreamKind::Sftp]);
        let authorizer: Arc<dyn GrantAuthorizer> = registry.clone();
        let files_mgr = Arc::new(CliDeviceFiles::new(root.clone()).unwrap());

        let server_ep_task = server_ep.clone();
        let auth_task = authorizer.clone();
        let mgr_task = files_mgr.clone();
        tokio::spawn(async move {
            let conn = server_ep_task.accept(auth_task).await.unwrap();
            while let Ok(frame) = conn.recv().await {
                let resp = handle_frame(mgr_task.clone(), frame, true).await.unwrap();
                conn.send(resp).await.unwrap();
            }
        });

        let client_ep = ctun::pinned_client(cert_der).unwrap();
        let client_conn = ctun::connect_pinned(&client_ep, addr, authorizer)
            .await
            .unwrap();
        let client = ClientFileSession {
            connection: &client_conn,
            binding: &binding,
        };

        client.mkdir("/sub").await.unwrap();
        let src_file = local_tmp.join("payload.bin");
        let payload = vec![0x5A_u8; CHUNK_BYTES + 1024];
        fs::write(&src_file, &payload).unwrap();
        assert_eq!(
            client
                .upload_from_file(&src_file, "/sub/upload.bin")
                .await
                .unwrap(),
            payload.len() as u64
        );

        let entries = client.list("/sub").await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "upload.bin");

        client
            .rename("/sub/upload.bin", "/sub/renamed.bin")
            .await
            .unwrap();
        let dl_file = local_tmp.join("downloaded.bin");
        assert_eq!(
            client
                .download_to_file("/sub/renamed.bin", &dl_file)
                .await
                .unwrap(),
            payload.len() as u64
        );
        assert_eq!(fs::read(&dl_file).unwrap(), payload);

        // Path traversal must be rejected.
        assert!(client.list("/../etc").await.is_err());

        // Symlinks pointing outside root_dir must be hidden from listings and refused on download.
        #[cfg(unix)]
        {
            let outside_secret = local_tmp.join("outside_secret.txt");
            fs::write(&outside_secret, b"TOP_SECRET").unwrap();
            std::os::unix::fs::symlink(&outside_secret, root.join("evil_link")).unwrap();
            let listed = client.list("/").await.unwrap();
            assert!(!listed.iter().any(|e| e.name == "evil_link"));
            assert!(client
                .download_to_file("/evil_link", &local_tmp.join("stolen.txt"))
                .await
                .is_err());
        }

        client.delete("/sub/renamed.bin").await.unwrap();
        client.delete("/sub").await.unwrap();
        assert!(client.list("/").await.unwrap().is_empty());

        server_ep.close();
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_dir_all(local_tmp);
    }
}
