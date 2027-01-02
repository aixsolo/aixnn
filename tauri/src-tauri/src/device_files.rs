//! Versioned, bounded shared-folder RPC. Every transfer owns an exact CTUN
//! binding and an open file; chunks never buffer a whole file in memory.
use crate::ctun::{CtunConnection, CtunFrame, CtunStreamKind, GrantBinding};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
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
use aixnn_node::actions::PRIVATE_WORKSPACE_PREFIX as PRIVATE_PREFIX;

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
fn io(error: std::io::Error) -> String {
    format!("Shared file operation failed: {error}")
}
fn random_id() -> Result<String> {
    let mut b = [0_u8; 16];
    getrandom::fill(&mut b).map_err(|_| "Random source unavailable")?;
    Ok(b.iter().map(|b| format!("{b:02x}")).collect())
}
pub(crate) use aixnn_node::actions::valid_name;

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

// Child and file operations resolve from directory descriptors with
// O_NOFOLLOW. Picker selections also use descriptor-relative root resolution.
struct SafeDir {
    file: File,
    path: PathBuf,
    #[cfg(windows)]
    _parents: Vec<File>,
}
/// An opened directory capability. Its path is only a display hint; traversal
/// always starts from the retained descriptor (or locked Windows handles).
pub(crate) struct DirectoryHandle {
    directory: SafeDir,
}

impl DirectoryHandle {
    pub(crate) fn open(root: &Path) -> Result<Self> {
        Ok(Self {
            directory: SafeDir::root(root)?,
        })
    }
    /// Resolve an explicitly selected local file before handing its native path
    /// to the OS. Keep the validated file/parent handles alive during dispatch.
    pub(crate) fn open_external<T>(
        &self,
        path: &str,
        open: impl FnOnce(&Path) -> Result<T>,
    ) -> Result<T> {
        let (parent, name) = RootLocation::Handle(self).parent(path)?;
        let file = parent.open(&name, false, false)?;
        let native = parent.path.join(&name);
        // Paths are only display hints during transfers. External applications
        // require a pathname, so also reject a root/ancestor replaced since the
        // workspace was opened before passing that pathname to the OS.
        let mut current = SafeDir::root(&self.directory.path)?;
        let parts = segments(path)?;
        for part in &parts[..parts.len() - 1] {
            current = current.child(part)?;
        }
        let current_file = current.open(&name, false, false)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let expected = file.metadata().map_err(io)?;
            let actual = current_file.metadata().map_err(io)?;
            if expected.dev() != actual.dev() || expected.ino() != actual.ino() {
                return Err("Local file changed before opening; refresh and try again".into());
            }
        }
        // Windows handles deny delete/rename while retained. On Unix the OS
        // launch service ultimately resolves this path itself after dispatch.
        let result = open(&native);
        drop(current_file);
        drop(file);
        result
    }
    pub(crate) fn destination(
        &self,
        workspace_id: &str,
        alive: Arc<AtomicBool>,
        path: &str,
    ) -> Result<DownloadDestination> {
        let directory = RootLocation::Handle(self).resolve(&segments(path)?)?;
        Ok(DownloadDestination {
            directory,
            owner: Some((workspace_id.to_owned(), alive)),
            preserve_name: true,
        })
    }
}

/// A native-only, already-resolved directory capability. It cannot be
/// deserialized from a WebView or a peer-provided filesystem path.
pub(crate) struct DownloadDestination {
    directory: SafeDir,
    owner: Option<(String, Arc<AtomicBool>)>,
    preserve_name: bool,
}
impl DownloadDestination {
    pub(crate) fn with_unique_name(mut self) -> Self {
        self.preserve_name = false;
        self
    }
}
enum RootLocation<'a> {
    Path(&'a Path),
    Handle(&'a DirectoryHandle),
}
impl RootLocation<'_> {
    fn resolve(&self, parts: &[&str]) -> Result<SafeDir> {
        let mut directory = match self {
            Self::Path(path) => SafeDir::root(path)?,
            Self::Handle(handle) => handle.directory.duplicate()?,
        };
        for part in parts {
            directory = directory.child(part)?;
        }
        Ok(directory)
    }
    fn parent(&self, path: &str) -> Result<(SafeDir, String)> {
        let parts = segments(path)?;
        let (name, ancestors) = parts
            .split_last()
            .ok_or("The shared root cannot be modified")?;
        Ok((self.resolve(ancestors)?, (*name).to_owned()))
    }
}
impl SafeDir {
    fn duplicate(&self) -> Result<Self> {
        Ok(Self {
            file: self.file.try_clone().map_err(io)?,
            path: self.path.clone(),
            #[cfg(windows)]
            _parents: self
                ._parents
                .iter()
                .map(File::try_clone)
                .collect::<std::io::Result<Vec<_>>>()
                .map_err(io)?,
        })
    }

    fn root(root: &Path) -> Result<Self> {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x02000000 | 0x00200000).share_mode(3);
        }
        #[cfg(unix)]
        let file = options.open(root).map_err(io)?;
        #[cfg(windows)]
        let (file, parents) = {
            // Win32 child APIs use paths rather than openat. Lock every parent
            // against deletion/rename before resolving its child, so replacing
            // an ancestor cannot redirect a selected native workspace.
            if !root.is_absolute() {
                return Err("A local directory must be absolute".into());
            }
            let mut partial = PathBuf::new();
            let mut handles = Vec::new();
            for component in root.components() {
                match component {
                    std::path::Component::CurDir | std::path::Component::ParentDir => {
                        return Err("Invalid local directory".into())
                    }
                    std::path::Component::Prefix(_) => {
                        partial.push(component.as_os_str());
                        continue;
                    }
                    _ => partial.push(component.as_os_str()),
                }
                let handle = options.open(&partial).map_err(io)?;
                reject_reparse(&handle)?;
                if !handle.metadata().map_err(io)?.is_dir() {
                    return Err("Shared root must be a directory".into());
                }
                handles.push(handle);
            }
            let file = handles.pop().ok_or("Local directory unavailable")?;
            (file, handles)
        };
        if !file.metadata().map_err(io)?.is_dir() {
            return Err("Shared root must be a directory".into());
        }
        Ok(Self {
            file,
            path: root.to_path_buf(),
            #[cfg(windows)]
            _parents: parents,
        })
    }
    fn child(&self, name: &str) -> Result<Self> {
        let file = self.open(name, false, true)?;
        #[cfg(windows)]
        let mut parents = self
            ._parents
            .iter()
            .map(File::try_clone)
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(io)?;
        #[cfg(windows)]
        parents.push(self.file.try_clone().map_err(io)?);
        Ok(Self {
            file,
            path: self.path.join(name),
            #[cfg(windows)]
            _parents: parents,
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
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let mut options = OpenOptions::new();
            options
                .read(true)
                .write(create)
                .create_new(create)
                .share_mode(3)
                .custom_flags(0x00200000 | if directory { 0x02000000 } else { 0 });
            let file = options.open(self.path.join(name)).map_err(io)?;
            reject_reparse(&file)?;
            let metadata = file.metadata().map_err(io)?;
            if !(metadata.is_file() || directory && metadata.is_dir()) {
                return Err("Only regular files and directories are supported".into());
            }
            Ok(file)
        }
    }
    fn names(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // Reopen "." to get an independent directory offset (dup shares it).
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
                unsafe {
                    libc::close(fd);
                }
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
                    unsafe {
                        libc::closedir(dir);
                    }
                    return Err(
                        "Folder exceeds 2000 entries; organize files into subfolders".into(),
                    );
                }
            }
            unsafe {
                libc::closedir(dir);
            }
        }
        #[cfg(windows)]
        {
            for entry in fs::read_dir(&self.path).map_err(io)? {
                let entry = entry.map_err(io)?;
                if let Some(name) = entry.file_name().to_str().filter(|n| valid_name(n)) {
                    names.push(name.to_owned());
                }
                if names.len() > 2000 {
                    return Err(
                        "Folder exceeds 2000 entries; organize files into subfolders".into(),
                    );
                }
            }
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
        #[cfg(windows)]
        {
            fs::create_dir(self.path.join(name)).map_err(io)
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
        #[cfg(windows)]
        {
            if is_dir {
                fs::remove_dir(self.path.join(name))
            } else {
                fs::remove_file(self.path.join(name))
            }
            .map_err(io)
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
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            let status = unsafe {
                libc::renameatx_np(
                    self.file.as_raw_fd(),
                    source.as_ptr(),
                    target.file.as_raw_fd(),
                    destination.as_ptr(),
                    libc::RENAME_EXCL,
                )
            };
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let status = unsafe {
                // Android Bionic may omit libc::RENAME_NOREPLACE, though Linux kernel SYS_renameat2 accepts 1.
                const RENAME_NOREPLACE_FLAG: libc::c_uint = 1;
                libc::syscall(
                    libc::SYS_renameat2,
                    self.file.as_raw_fd(),
                    source.as_ptr(),
                    target.file.as_raw_fd(),
                    destination.as_ptr(),
                    RENAME_NOREPLACE_FLAG,
                ) as i32
            };
            if status != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            let from: Vec<u16> = self
                .path
                .join(source)
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect();
            let to: Vec<u16> = target
                .path
                .join(destination)
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect();
            if unsafe {
                windows_sys::Win32::Storage::FileSystem::MoveFileExW(from.as_ptr(), to.as_ptr(), 0)
            } == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
    }
}
#[cfg(windows)]
fn reject_reparse(file: &File) -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    if file.metadata().map_err(io)?.file_attributes() & 0x400 != 0 {
        Err("Shared file links are unavailable".into())
    } else {
        Ok(())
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
pub struct DeviceFiles {
    tasks: Mutex<HashMap<String, Transfer>>,
    revoked: Mutex<Revocations>,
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
impl DeviceFiles {
    pub fn cancel_binding(&self, binding: &GrantBinding) {
        crate::connection_activity::stop_scope(&binding.session_grant_id, true);
        if let Ok(mut tasks) = self.tasks.lock() {
            if let Ok(mut revoked) = self.revoked.lock() {
                revoked.revoke(binding);
            }
            tasks.retain(|_, task| &task.binding != binding);
        }
    }
    /// Permission toggles terminate tasks but allow a later explicitly enabled session.
    pub fn stop_binding(&self, binding: &GrantBinding) {
        crate::connection_activity::stop_scope(&binding.session_grant_id, true);
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.retain(|_, task| &task.binding != binding);
        }
    }
    pub fn cancel_all(&self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            if let Ok(mut revoked) = self.revoked.lock() {
                for task in tasks.values() {
                    revoked.revoke(&task.binding);
                }
            }
            tasks.clear();
        }
    }
    pub fn cleanup_expired(&self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.retain(|_, task| task.touched.elapsed() < TTL);
        }
    }
    pub fn execute(
        &self,
        root: &Path,
        binding: &GrantBinding,
        request: &FileRequest,
    ) -> FileResponse {
        self.execute_root(RootLocation::Path(root), binding, request)
    }
    pub(crate) fn execute_in_directory(
        &self,
        root: &DirectoryHandle,
        binding: &GrantBinding,
        request: &FileRequest,
    ) -> FileResponse {
        self.execute_root(RootLocation::Handle(root), binding, request)
    }
    fn execute_root(
        &self,
        root: RootLocation<'_>,
        binding: &GrantBinding,
        request: &FileRequest,
    ) -> FileResponse {
        let mut response = FileResponse {
            request_id: request.request_id.clone(),
            ..Default::default()
        };
        if let Err(error) = self.execute_inner(&root, binding, request, &mut response) {
            response.error = Some(error);
            response.entries.clear();
            response.bytes = None;
        }
        response
    }
    fn execute_inner(
        &self,
        root: &RootLocation<'_>,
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
                let directory = root.resolve(&parts)?;
                let mut metadata_bytes = 0usize;
                for name in directory.names()? {
                    // Symlinks, sockets, devices and unreadable entries are not exposed.
                    let Ok(file) = directory
                        .open(&name, false, true)
                        .or_else(|_| directory.open(&name, false, false))
                    else {
                        if matches!(request.action, FileAction::CopyList { .. }) {
                            return Err("Folder contains a symbolic link, special file or unreadable entry; copying was rejected".into());
                        }
                        continue;
                    };
                    let metadata = file.metadata().map_err(io)?;
                    metadata_bytes += name.len() + path.len() + name.len() + 256;
                    if metadata_bytes > 384 * 1024 {
                        return Err(
                            "Folder metadata exceeds listing limit; organize files into subfolders"
                                .into(),
                        );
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
                let (parent, name) = root.parent(path)?;
                parent.mkdir(&name)?;
            }
            FileAction::Rename { path, destination } => {
                reject_busy_path(&tasks, binding, path)?;
                reject_busy_path(&tasks, binding, destination)?;
                let (parent, name) = root.parent(path)?;
                let (target, next) = root.parent(destination)?;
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
                let (parent, name) = root.parent(path)?;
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
                let (parent, name) = root.parent(path)?;
                let id = random_id()?;
                let (temp, file, total) = match &request.action {
                    FileAction::BeginUpload { total_bytes, .. } => {
                        if *total_bytes > MAX_FILE_BYTES {
                            return Err("File exceeds 2 GiB transfer limit".into());
                        }
                        reject_busy_path(&tasks, binding, path)?;
                        // Check all existing entry kinds, including symlinks, with an exclusive probe only at commit.
                        if parent.names()?.iter().any(|n| n == &name) {
                            return Err("Destination already exists".into());
                        }
                        let temp = format!("{PRIVATE_PREFIX}{id}.part");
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
                            // Safe replay after a reply is lost; never append a chunk twice.
                            let mut previous = vec![0; bytes.len()];
                            file.seek(SeekFrom::Start(*offset)).map_err(io)?;
                            file.read_exact(&mut previous).map_err(io)?;
                            if previous != *bytes {
                                return Err("Upload resume contents do not match".into());
                            }
                        } else {
                            if *offset != task.offset {
                                return Err("Upload offset mismatch; refresh task status".into());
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
                        if file.metadata().map_err(io)?.modified().ok() != task.modified {
                            return Err("Remote file changed; restart the download".into());
                        }
                        task.offset = *offset + bytes.len() as u64;
                        response.bytes = Some(bytes);
                    }
                    FileAction::Finish { .. } => {
                        if !task.completed {
                            if task.offset != task.total {
                                return Err("Transfer is incomplete".into());
                            }
                            if task.temp.is_none() {
                                let metadata = task
                                    .file
                                    .as_ref()
                                    .ok_or("Transfer file unavailable")?
                                    .metadata()
                                    .map_err(io)?;
                                if metadata.len() != task.total
                                    || metadata.modified().ok() != task.modified
                                {
                                    return Err("Remote file changed; restart the download".into());
                                }
                            }
                            if let Some(temp) = &task.temp {
                                if let Some(file) = task.file.as_ref() {
                                    file.sync_all().map_err(io)?;
                                }
                                // Windows disallows renaming an open no-delete-share file.
                                #[cfg(windows)]
                                {
                                    task.file.take();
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
    if task.task_id.is_empty()
        || task.task_id.len() > 128
        || !task
            .task_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || task.total_bytes > MAX_FILE_BYTES
        || task.offset > task.total_bytes
        || !matches!(task.direction.as_str(), "upload" | "download")
    {
        return Err("Invalid remote transfer progress".into());
    }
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
pub fn is_frame(frame: &CtunFrame) -> bool {
    frame.kind == CtunStreamKind::Sftp && frame.payload.starts_with(PREFIX)
}
fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut payload = PREFIX.to_vec();
    payload.extend(serde_json::to_vec(value).map_err(|e| e.to_string())?);
    if payload.len() > 512 * 1024 {
        return Err("File protocol payload exceeds limit".into());
    }
    Ok(payload)
}
pub async fn request(
    connection: &CtunConnection,
    binding: GrantBinding,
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
    let frame = connection.recv().await.map_err(|e| e.to_string())?;
    if frame.kind != CtunStreamKind::Sftp || frame.binding != binding {
        return Err("File response session mismatch".into());
    }
    crate::tool_response::check(&frame.payload)?;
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
pub async fn handle_frame(
    manager: Arc<DeviceFiles>,
    frame: CtunFrame,
    capability: &str,
) -> Result<CtunFrame> {
    if !is_frame(&frame) {
        return Err("Malformed file protocol prefix".into());
    }
    let request: FileRequest = serde_json::from_slice(&frame.payload[PREFIX.len()..])
        .map_err(|_| "Malformed file request")?;
    let allowed = capability == "device.connect";
    tokio::task::spawn_blocking(move || {
        let response = if !allowed {
            manager.stop_binding(&frame.binding);
            FileResponse {
                request_id: request.request_id,
                error: Some("Shared file access is not approved".into()),
                ..Default::default()
            }
        } else {
            let root = match request.action {
                FileAction::CopyList { .. }
                | FileAction::List { .. }
                | FileAction::Mkdir { .. }
                | FileAction::Rename { .. }
                | FileAction::Delete { .. }
                | FileAction::BeginUpload { .. }
                | FileAction::BeginDownload { .. } => crate::shared_files::user_directory(),
                _ => Ok(PathBuf::new()),
            };
            match root {
                Ok(root) => {
                    let response = manager.execute(&root, &frame.binding, &request);
                    crate::connection_activity::observe(
                        &frame.binding.session_grant_id,
                        &request,
                        &response,
                        true,
                    );
                    response
                }
                Err(error) => FileResponse {
                    request_id: request.request_id,
                    error: Some(error),
                    ..Default::default()
                },
            }
        };
        Ok(CtunFrame {
            kind: CtunStreamKind::Sftp,
            binding: frame.binding,
            payload: encode(&response)?,
        })
    })
    .await
    .map_err(|_| "File worker interrupted".to_owned())?
}

pub(crate) fn default_download_directory() -> Result<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .ok_or("User directory unavailable")?;
    let directory = PathBuf::from(home).join("Downloads").join("aixnn-received");
    fs::create_dir_all(&directory).map_err(io)?;
    Ok(directory)
}

/// Native download sink: the WebView sees only progress, never complete file
/// buffers or caller-selected destination paths. Owned by the CTUN client ID.
#[derive(Default)]
pub struct DownloadSinks {
    tasks: Mutex<HashMap<(String, String), DownloadSink>>,
}
struct DownloadSink {
    ctun_id: String,
    owner: Option<(String, Arc<AtomicBool>)>,
    parent: SafeDir,
    name: String,
    temp: String,
    file: Option<File>,
    offset: u64,
    total: u64,
    touched: Instant,
    saved: Option<String>,
}
impl Drop for DownloadSink {
    fn drop(&mut self) {
        self.file.take();
        let _ = self.parent.remove(&self.temp, false);
    }
}
impl DownloadSinks {
    pub fn clear_workspace(&self, workspace_id: &str) {
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.retain(|_, t| t.owner.as_ref().is_none_or(|(id, _)| id != workspace_id));
        }
    }
    pub fn cancel_task(&self, ctun_id: &str, task_id: &str) {
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.remove(&(ctun_id.to_owned(), task_id.to_owned()));
        }
    }
    pub fn clear_session(&self, ctun_id: &str) {
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.retain(|_, t| t.ctun_id != ctun_id);
        }
    }
    pub fn cancel_all(&self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.clear();
        }
    }
    pub fn cleanup_expired(&self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.retain(|_, t| {
                t.touched.elapsed() < TTL
                    && t.owner
                        .as_ref()
                        .is_none_or(|(_, alive)| alive.load(Ordering::Acquire))
            });
        }
    }
    pub fn process(
        &self,
        ctun_id: &str,
        request: &FileRequest,
        response: &mut FileResponse,
    ) -> Result<()> {
        self.process_into(ctun_id, request, response, None)
    }
    pub(crate) fn process_into(
        &self,
        ctun_id: &str,
        request: &FileRequest,
        response: &mut FileResponse,
        destination: Option<DownloadDestination>,
    ) -> Result<()> {
        if destination.is_some() && !matches!(request.action, FileAction::BeginDownload { .. }) {
            return Err("A local destination is only accepted when starting a download".into());
        }
        if let FileAction::Cancel { task_id } = &request.action {
            self.cancel_task(ctun_id, task_id);
            return Ok(());
        }
        if response
            .task
            .as_ref()
            .is_none_or(|t| t.direction != "download")
        {
            return Ok(());
        }
        let destination = if matches!(request.action, FileAction::BeginDownload { .. }) {
            Some(match destination {
                Some(value) => value,
                None => {
                    let directory = default_download_directory()?;
                    DownloadDestination {
                        directory: SafeDir::root(&directory)?,
                        owner: None,
                        preserve_name: false,
                    }
                }
            })
        } else {
            None
        };
        self.process_resolved(ctun_id, request, response, destination)
    }
    #[cfg(test)]
    fn process_at(
        &self,
        directory: &Path,
        ctun_id: &str,
        request: &FileRequest,
        response: &mut FileResponse,
    ) -> Result<()> {
        let destination = if matches!(request.action, FileAction::BeginDownload { .. }) {
            Some(DownloadDestination {
                directory: SafeDir::root(directory)?,
                owner: None,
                preserve_name: false,
            })
        } else {
            None
        };
        self.process_resolved(ctun_id, request, response, destination)
    }
    fn process_resolved(
        &self,
        ctun_id: &str,
        request: &FileRequest,
        response: &mut FileResponse,
        destination: Option<DownloadDestination>,
    ) -> Result<()> {
        if response.error.is_some() {
            return Ok(());
        }
        validate_response(request, response)?;
        let Some(progress) = response.task.as_mut().filter(|t| t.direction == "download") else {
            return Ok(());
        };
        let mut tasks = self
            .tasks
            .lock()
            .map_err(|_| "Download task state unavailable")?;
        tasks.retain(|_, t| {
            t.touched.elapsed() < TTL
                && t.owner
                    .as_ref()
                    .is_none_or(|(_, alive)| alive.load(Ordering::Acquire))
        });
        if let FileAction::BeginDownload { path } = &request.action {
            let destination = destination.ok_or("Local download destination unavailable")?;
            if destination
                .owner
                .as_ref()
                .is_some_and(|(_, alive)| !alive.load(Ordering::Acquire))
            {
                return Err("Local file workspace is closed".into());
            }
            if tasks.len() >= MAX_TASKS {
                tasks.retain(|_, t| t.saved.is_none());
            }
            if tasks.len() >= MAX_TASKS
                || tasks
                    .values()
                    .filter(|t| t.ctun_id == ctun_id && t.saved.is_none())
                    .count()
                    >= MAX_SESSION_TASKS
                || progress.total_bytes > MAX_FILE_BYTES
                || tasks
                    .values()
                    .filter(|t| t.saved.is_none())
                    .map(|t| t.total)
                    .sum::<u64>()
                    .saturating_add(progress.total_bytes)
                    > MAX_RESERVED_BYTES
            {
                return Err("Download task quota exceeded".into());
            }
            let parts = segments(path)?;
            let filename = parts.last().ok_or("Download filename unavailable")?;
            let suffix = random_id()?;
            // Keep names <=255 bytes even for a maximally long source filename.
            let short_name: String = filename
                .chars()
                .scan(0usize, |len, ch| {
                    *len += ch.len_utf8();
                    (*len <= 210).then_some(ch)
                })
                .collect();
            let name = if destination.preserve_name {
                (*filename).to_owned()
            } else {
                format!("{}-{short_name}", &suffix[..12])
            };
            let temp = format!("{PRIVATE_PREFIX}{suffix}.part");
            let key = (ctun_id.to_owned(), progress.task_id.clone());
            if tasks.contains_key(&key) {
                return Err("Download task ID already exists".into());
            }
            let parent = destination.directory;
            if destination.preserve_name && parent.names()?.iter().any(|existing| existing == &name)
            {
                return Err("Destination already exists; rename or choose another folder".into());
            }
            let file = parent.open(&temp, true, false)?;
            tasks.insert(
                key,
                DownloadSink {
                    ctun_id: ctun_id.into(),
                    owner: destination.owner,
                    parent,
                    name,
                    temp,
                    file: Some(file),
                    offset: 0,
                    total: progress.total_bytes,
                    touched: Instant::now(),
                    saved: None,
                },
            );
            progress.offset = 0;
            return Ok(());
        }
        let sink = tasks
            .get_mut(&(ctun_id.to_owned(), progress.task_id.clone()))
            .ok_or("Local download expired; restart the download")?;
        if sink
            .owner
            .as_ref()
            .is_some_and(|(_, alive)| !alive.load(Ordering::Acquire))
        {
            return Err("Local file workspace is closed".into());
        }
        if progress.total_bytes != sink.total {
            return Err("Download size changed".into());
        }
        sink.touched = Instant::now();
        match &request.action {
            FileAction::DownloadChunk { offset, .. } => {
                let bytes = response.bytes.take().ok_or("Download chunk missing")?;
                if *offset != sink.offset
                    || bytes.len() > CHUNK_BYTES
                    || sink.offset + bytes.len() as u64 > sink.total
                    || progress.offset != sink.offset + bytes.len() as u64
                {
                    return Err("Local download offset mismatch".into());
                }
                let file = sink.file.as_mut().ok_or("Download already completed")?;
                file.seek(SeekFrom::Start(sink.offset)).map_err(io)?;
                file.write_all(&bytes).map_err(io)?;
                sink.offset += bytes.len() as u64;
            }
            FileAction::Finish { .. } => {
                if sink.saved.is_none() {
                    if sink.offset != sink.total {
                        return Err("Local download is incomplete".into());
                    }
                    if let Some(file) = sink.file.as_ref() {
                        file.sync_all().map_err(io)?;
                    }
                    #[cfg(windows)]
                    {
                        sink.file.take();
                    }
                    sink.parent.rename(&sink.temp, &sink.parent, &sink.name)?;
                    sink.file.take();
                    sink.saved = Some(
                        sink.parent
                            .path
                            .join(&sink.name)
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
                response.saved_path = sink.saved.clone();
            }
            FileAction::Status { .. } | FileAction::Cancel { .. } => {}
            _ => return Err("Invalid local download operation".into()),
        }
        progress.offset = sink.offset;
        if matches!(request.action, FileAction::Cancel { .. }) {
            tasks.remove(&(ctun_id.to_owned(), progress.task_id.clone()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture {
        root: PathBuf,
        manager: DeviceFiles,
        binding: GrantBinding,
    }
    impl Fixture {
        fn new() -> Self {
            let root =
                std::env::temp_dir().join(format!("aixnn-files-test-{}", random_id().unwrap()));
            fs::create_dir_all(&root).unwrap();
            Self {
                root,
                manager: DeviceFiles::default(),
                binding: GrantBinding {
                    session_grant_id: "session".into(),
                    access_grant_id: "access".into(),
                    nonce: "0123456789012345".into(),
                },
            }
        }
        fn run(&self, action: FileAction) -> FileResponse {
            self.manager.execute(
                &self.root,
                &self.binding,
                &FileRequest {
                    request_id: "test".into(),
                    action,
                },
            )
        }
        fn ok(&self, action: FileAction) -> FileResponse {
            let r = self.run(action);
            assert!(r.error.is_none(), "{:?}", r.error);
            r
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.manager.cancel_all();
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn chunked_large_transfer_resume_and_no_overwrite() {
        let f = Fixture::new();
        let total = 7 * CHUNK_BYTES + 7;
        let begin = f.ok(FileAction::BeginUpload {
            path: format!("{ROOT}/large.bin"),
            total_bytes: total as u64,
        });
        let id = begin.task.unwrap().task_id;
        for offset in (0..total).step_by(CHUNK_BYTES) {
            let bytes = vec![231; (total - offset).min(CHUNK_BYTES)];
            f.ok(FileAction::UploadChunk {
                task_id: id.clone(),
                offset: offset as u64,
                bytes: bytes.clone(),
            });
            // Replay is idempotent and status carries the authoritative resume point.
            let replay = f.ok(FileAction::UploadChunk {
                task_id: id.clone(),
                offset: offset as u64,
                bytes,
            });
            assert_eq!(
                replay.task.unwrap().offset,
                (offset + (total - offset).min(CHUNK_BYTES)) as u64
            );
        }
        f.ok(FileAction::Finish {
            task_id: id.clone(),
        });
        f.ok(FileAction::Finish { task_id: id });
        assert_eq!(
            fs::metadata(f.root.join("large.bin")).unwrap().len(),
            total as u64
        );
        assert!(f
            .run(FileAction::BeginUpload {
                path: format!("{ROOT}/large.bin"),
                total_bytes: 2
            })
            .error
            .is_some());
        let id = f
            .ok(FileAction::BeginDownload {
                path: format!("{ROOT}/large.bin"),
            })
            .task
            .unwrap()
            .task_id;
        let mut offset = 0;
        while offset < total as u64 {
            let r = f.ok(FileAction::DownloadChunk {
                task_id: id.clone(),
                offset,
            });
            let b = r.bytes.unwrap();
            assert!(b.len() <= CHUNK_BYTES && b.iter().all(|b| *b == 231));
            offset = r.task.unwrap().offset;
        }
        f.ok(FileAction::Finish { task_id: id });
    }
    #[cfg(unix)]
    #[test]
    fn recursive_copy_listing_rejects_symbolic_links() {
        let f = Fixture::new();
        fs::write(f.root.join("ordinary"), b"safe").unwrap();
        std::os::unix::fs::symlink("ordinary", f.root.join("link")).unwrap();
        assert!(f
            .run(FileAction::CopyList { path: ROOT.into() })
            .error
            .is_some());
        assert_eq!(
            f.ok(FileAction::List { path: ROOT.into() }).entries.len(),
            1
        );
    }
    #[test]
    fn path_and_session_boundaries_and_cleanup() {
        let f = Fixture::new();
        for path in [
            "/etc/passwd",
            "/srv/aixnn-other",
            "/srv/aixnn/../private",
            "/srv/aixnn/x\\y",
            "/srv/aixnn/.aixnn-transfer-steal",
            "/srv/aixnn/CON",
            "/srv/aixnn/a//b",
        ] {
            assert!(
                f.run(FileAction::List { path: path.into() })
                    .error
                    .is_some(),
                "{path}"
            );
        }
        let id = f
            .ok(FileAction::BeginUpload {
                path: format!("{ROOT}/partial"),
                total_bytes: 12,
            })
            .task
            .unwrap()
            .task_id;
        let other = GrantBinding {
            nonce: "changed-nonce-123456789".into(),
            ..f.binding.clone()
        };
        assert!(f
            .manager
            .execute(
                &f.root,
                &other,
                &FileRequest {
                    request_id: "cross-session".into(),
                    action: FileAction::Status {
                        task_id: id.clone()
                    }
                }
            )
            .error
            .is_some());
        assert!(f
            .run(FileAction::UploadChunk {
                task_id: id.clone(),
                offset: 1,
                bytes: vec![1]
            })
            .error
            .is_some());
        assert!(f
            .run(FileAction::Finish {
                task_id: id.clone()
            })
            .error
            .is_some());
        assert!(f
            .run(FileAction::Delete {
                path: format!("{ROOT}/partial"),
                confirmed: true
            })
            .error
            .is_some());
        f.manager.cancel_binding(&f.binding);
        assert!(f.run(FileAction::Status { task_id: id }).error.is_some());
        assert_eq!(fs::read_dir(&f.root).unwrap().count(), 0);
    }
    #[test]
    fn metadata_mutation_confirmation_and_atomic_collision() {
        let f = Fixture::new();
        f.ok(FileAction::Mkdir {
            path: format!("{ROOT}/folder"),
        });
        fs::write(f.root.join("folder/a"), b"hello").unwrap();
        fs::write(f.root.join("folder/b"), b"keep").unwrap();
        let entries = f
            .ok(FileAction::List {
                path: format!("{ROOT}/folder"),
            })
            .entries;
        assert_eq!(entries[0].size, 5);
        assert!(!entries[0].is_dir);
        assert!(f
            .run(FileAction::Delete {
                path: format!("{ROOT}/folder/a"),
                confirmed: false
            })
            .error
            .is_some());
        assert!(f
            .run(FileAction::Delete {
                path: format!("{ROOT}/folder"),
                confirmed: true
            })
            .error
            .is_some());
        assert!(f
            .run(FileAction::Rename {
                path: format!("{ROOT}/folder/a"),
                destination: format!("{ROOT}/folder/b")
            })
            .error
            .is_some());
        f.ok(FileAction::Rename {
            path: format!("{ROOT}/folder/a"),
            destination: format!("{ROOT}/folder/c"),
        });
        f.ok(FileAction::Delete {
            path: format!("{ROOT}/folder/c"),
            confirmed: true,
        });
        assert_eq!(fs::read(f.root.join("folder/b")).unwrap(), b"keep");
    }
    #[test]
    fn quotas_zero_length_and_expiry() {
        let f = Fixture::new();
        assert!(f
            .run(FileAction::BeginUpload {
                path: format!("{ROOT}/huge"),
                total_bytes: MAX_FILE_BYTES + 1
            })
            .error
            .is_some());
        let empty = f
            .ok(FileAction::BeginUpload {
                path: format!("{ROOT}/empty"),
                total_bytes: 0,
            })
            .task
            .unwrap()
            .task_id;
        f.ok(FileAction::Finish { task_id: empty });
        assert_eq!(fs::metadata(f.root.join("empty")).unwrap().len(), 0);
        for i in 0..MAX_SESSION_TASKS {
            f.ok(FileAction::BeginUpload {
                path: format!("{ROOT}/p{i}"),
                total_bytes: 1,
            });
        }
        assert!(f
            .run(FileAction::BeginUpload {
                path: format!("{ROOT}/extra"),
                total_bytes: 1
            })
            .error
            .is_some());
        for task in f.manager.tasks.lock().unwrap().values_mut() {
            task.touched = Instant::now() - TTL - Duration::from_secs(1);
        }
        f.manager.cleanup_expired();
        assert!(f.manager.tasks.lock().unwrap().is_empty());
        assert_eq!(fs::read_dir(&f.root).unwrap().count(), 1);
    }
    #[cfg(unix)]
    #[test]
    fn symlink_and_parent_replacement_cannot_escape() {
        use std::os::unix::fs::symlink;
        let f = Fixture::new();
        let outside = Fixture::new();
        fs::write(outside.root.join("secret"), b"private").unwrap();
        symlink(&outside.root, f.root.join("link")).unwrap();
        assert!(f
            .run(FileAction::BeginDownload {
                path: format!("{ROOT}/link/secret")
            })
            .error
            .is_some());
        f.ok(FileAction::Mkdir {
            path: format!("{ROOT}/safe"),
        });
        let id = f
            .ok(FileAction::BeginUpload {
                path: format!("{ROOT}/safe/new"),
                total_bytes: 3,
            })
            .task
            .unwrap()
            .task_id;
        fs::rename(f.root.join("safe"), f.root.join("original")).unwrap();
        symlink(&outside.root, f.root.join("safe")).unwrap();
        f.ok(FileAction::UploadChunk {
            task_id: id.clone(),
            offset: 0,
            bytes: vec![1, 2, 3],
        });
        f.ok(FileAction::Finish { task_id: id });
        assert!(!outside.root.join("new").exists());
        assert!(f.root.join("original/new").exists());
    }
    #[test]
    fn native_download_is_incremental_and_session_bound() {
        let f = Fixture::new();
        let sink_dir = f.root.join("received");
        fs::create_dir(&sink_dir).unwrap();
        fs::write(f.root.join("source"), vec![55; CHUNK_BYTES + 3]).unwrap();
        let sinks = DownloadSinks::default();
        let begin = FileRequest {
            request_id: "begin".into(),
            action: FileAction::BeginDownload {
                path: format!("{ROOT}/source"),
            },
        };
        let mut response = f.manager.execute(&f.root, &f.binding, &begin);
        let id = response.task.as_ref().unwrap().task_id.clone();
        sinks
            .process_at(&sink_dir, "ctun", &begin, &mut response)
            .unwrap();
        let mut offset = 0;
        while offset < CHUNK_BYTES as u64 + 3 {
            let req = FileRequest {
                request_id: "chunk".into(),
                action: FileAction::DownloadChunk {
                    task_id: id.clone(),
                    offset,
                },
            };
            let mut response = f.manager.execute(&f.root, &f.binding, &req);
            assert!(sinks
                .process_at(&sink_dir, "other", &req, &mut response)
                .is_err());
            sinks
                .process_at(&sink_dir, "ctun", &req, &mut response)
                .unwrap();
            assert!(response.bytes.is_none());
            offset = response.task.unwrap().offset;
        }
        let finish = FileRequest {
            request_id: "finish".into(),
            action: FileAction::Finish { task_id: id },
        };
        let mut response = f.manager.execute(&f.root, &f.binding, &finish);
        sinks
            .process_at(&sink_dir, "ctun", &finish, &mut response)
            .unwrap();
        assert_eq!(
            fs::read(response.saved_path.unwrap()).unwrap(),
            vec![55; CHUNK_BYTES + 3]
        );
        sinks.clear_session("ctun");
        assert_eq!(fs::read_dir(sink_dir).unwrap().count(), 1);
    }
    #[test]
    fn revoke_racing_with_queued_begin_never_retains_tasks() {
        for _ in 0..12 {
            let f = Fixture::new();
            let manager = Arc::new(DeviceFiles::default());
            let barrier = Arc::new(std::sync::Barrier::new(3));
            let worker_manager = manager.clone();
            let worker_binding = f.binding.clone();
            let root = f.root.clone();
            let worker_barrier = barrier.clone();
            let worker = std::thread::spawn(move || {
                worker_barrier.wait();
                worker_manager.execute(
                    &root,
                    &worker_binding,
                    &FileRequest {
                        request_id: "racing".into(),
                        action: FileAction::BeginUpload {
                            path: format!("{ROOT}/racing"),
                            total_bytes: 30,
                        },
                    },
                )
            });
            let cancel_manager = manager.clone();
            let binding = f.binding.clone();
            let cancel_barrier = barrier.clone();
            let cancel = std::thread::spawn(move || {
                cancel_barrier.wait();
                cancel_manager.cancel_binding(&binding);
            });
            barrier.wait();
            worker.join().unwrap();
            cancel.join().unwrap();
            assert!(manager.tasks.lock().unwrap().is_empty());
            assert_eq!(fs::read_dir(&f.root).unwrap().count(), 0);
            let denied = manager.execute(
                &f.root,
                &f.binding,
                &FileRequest {
                    request_id: "late".into(),
                    action: FileAction::BeginUpload {
                        path: format!("{ROOT}/late"),
                        total_bytes: 0,
                    },
                },
            );
            assert!(denied.error.is_some());
        }
    }
    #[test]
    fn permission_stop_can_restart_and_expired_cancel_is_idempotent() {
        let f = Fixture::new();
        let id = f
            .ok(FileAction::BeginUpload {
                path: format!("{ROOT}/first"),
                total_bytes: 1,
            })
            .task
            .unwrap()
            .task_id;
        f.manager.stop_binding(&f.binding);
        f.ok(FileAction::Cancel {
            task_id: id.clone(),
        });
        f.ok(FileAction::Cancel { task_id: id });
        let id = f
            .ok(FileAction::BeginUpload {
                path: format!("{ROOT}/second"),
                total_bytes: 1,
            })
            .task
            .unwrap()
            .task_id;
        f.ok(FileAction::Cancel { task_id: id });
        assert_eq!(fs::read_dir(&f.root).unwrap().count(), 0);
    }
    #[test]
    fn download_rejects_same_length_mutation_before_chunk_and_finish() {
        let f = Fixture::new();
        let path = f.root.join("source");
        fs::write(&path, b"abcd").unwrap();
        let id = f
            .ok(FileAction::BeginDownload {
                path: format!("{ROOT}/source"),
            })
            .task
            .unwrap()
            .task_id;
        f.ok(FileAction::DownloadChunk {
            task_id: id.clone(),
            offset: 0,
        });
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        let before = file.metadata().unwrap().modified().unwrap();
        file.set_modified(before + Duration::from_secs(10)).unwrap();
        assert!(f
            .run(FileAction::DownloadChunk {
                task_id: id.clone(),
                offset: 0
            })
            .error
            .is_some());
        assert!(f.run(FileAction::Finish { task_id: id }).error.is_some());
    }
    #[test]
    fn native_sinks_separate_peer_ids_validate_progress_and_bound_reservations() {
        let f = Fixture::new();
        let sinks = DownloadSinks::default();
        let begin = FileRequest {
            request_id: "begin".into(),
            action: FileAction::BeginDownload {
                path: format!("{ROOT}/source"),
            },
        };
        let response = FileResponse {
            request_id: "begin".into(),
            task: Some(TransferProgress {
                task_id: "same-peer-chosen-id".into(),
                path: format!("{ROOT}/source"),
                direction: "download".into(),
                offset: 0,
                total_bytes: MAX_FILE_BYTES,
                completed: false,
            }),
            ..Default::default()
        };
        for peer in ["a", "b", "c", "d"] {
            sinks
                .process_at(&f.root, peer, &begin, &mut response.clone())
                .unwrap();
        }
        assert_eq!(sinks.tasks.lock().unwrap().len(), 4);
        assert!(sinks
            .process_at(&f.root, "e", &begin, &mut response.clone())
            .is_err());
        sinks.cancel_task("a", "same-peer-chosen-id");
        let cancelled = FileRequest {
            request_id: "begin".into(),
            action: FileAction::Cancel {
                task_id: "same-peer-chosen-id".into(),
            },
        };
        sinks
            .process("a", &cancelled, &mut response.clone())
            .unwrap();
        assert_eq!(sinks.tasks.lock().unwrap().len(), 3);
        let status = FileRequest {
            request_id: "begin".into(),
            action: FileAction::Status {
                task_id: "different-id".into(),
            },
        };
        assert!(sinks
            .process_at(&f.root, "b", &status, &mut response.clone())
            .is_err());
        let status = FileRequest {
            request_id: "begin".into(),
            action: FileAction::Status {
                task_id: "same-peer-chosen-id".into(),
            },
        };
        let mut changed = response.clone();
        changed.task.as_mut().unwrap().total_bytes -= 1;
        assert!(sinks
            .process_at(&f.root, "b", &status, &mut changed)
            .is_err());
        sinks.cancel_all();
        assert_eq!(fs::read_dir(&f.root).unwrap().count(), 0);
    }
}
