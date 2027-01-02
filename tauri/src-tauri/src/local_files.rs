//! Native-selected local file workspaces. The WebView receives an opaque ID
//! and virtual paths, never an API accepting arbitrary host filesystem paths.
use crate::{
    ctun::GrantBinding,
    device_files::{DeviceFiles, DirectoryHandle, DownloadDestination, FileRequest, FileResponse},
};
use serde::Serialize;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

type Result<T> = std::result::Result<T, String>;
const MAX_WORKSPACES: usize = 8;
#[derive(Clone, Debug, Serialize)]
pub(crate) struct LocalWorkspace {
    pub id: String,
    pub label: String,
    /// The same virtual root as the remote pane; this is not a native path.
    pub path: String,
}
struct Workspace {
    directory: DirectoryHandle,
    binding: GrantBinding,
    alive: Arc<AtomicBool>,
}
#[derive(Default)]
pub(crate) struct LocalWorkspaces {
    workspaces: Mutex<HashMap<String, Workspace>>,
    files: DeviceFiles,
}
fn id() -> Result<String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "Random source unavailable")?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}
impl LocalWorkspaces {
    /// Call only with a path returned by the native folder picker or the
    /// endpoint-owned user home directory.
    pub fn open(&self, root: PathBuf) -> Result<LocalWorkspace> {
        let mut workspaces = self
            .workspaces
            .lock()
            .map_err(|_| "Local workspace state unavailable")?;
        if workspaces.len() >= MAX_WORKSPACES {
            return Err("Too many local file workspaces; close an existing pane".into());
        }
        if !root.is_absolute() {
            return Err("Native folder selection must be absolute".into());
        }
        let directory = DirectoryHandle::open(&root)?;
        let workspace_id = id()?;
        let binding = GrantBinding {
            session_grant_id: format!("local-workspace-{workspace_id}"),
            access_grant_id: workspace_id.clone(),
            nonce: id()?,
        };
        let descriptor = LocalWorkspace {
            id: workspace_id.clone(),
            label: root
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| root.to_string_lossy().into_owned()),
            path: "/srv/aixnn".into(),
        };
        workspaces.insert(
            workspace_id,
            Workspace {
                directory,
                binding,
                alive: Arc::new(AtomicBool::new(true)),
            },
        );
        Ok(descriptor)
    }
    /// All filesystem work runs on the native blocking worker used by commands.
    /// Retain the registry lock until execution ends, ordering close after any
    /// in-flight operation and preventing a late task from surviving teardown.
    pub fn execute(&self, workspace_id: &str, request: &FileRequest) -> Result<FileResponse> {
        let workspaces = self
            .workspaces
            .lock()
            .map_err(|_| "Local workspace state unavailable")?;
        let workspace = workspaces
            .get(workspace_id)
            .ok_or("Local file workspace is closed; select a folder again")?;
        Ok(self
            .files
            .execute_in_directory(&workspace.directory, &workspace.binding, request))
    }
    pub fn open_file<T>(
        &self,
        workspace_id: &str,
        path: &str,
        open: impl FnOnce(&std::path::Path) -> Result<T>,
    ) -> Result<T> {
        let workspaces = self
            .workspaces
            .lock()
            .map_err(|_| "Local workspace state unavailable")?;
        let workspace = workspaces
            .get(workspace_id)
            .ok_or("Local file workspace is closed")?;
        workspace.directory.open_external(path, open)
    }
    pub fn download_destination(
        &self,
        workspace_id: &str,
        path: &str,
    ) -> Result<DownloadDestination> {
        let workspaces = self
            .workspaces
            .lock()
            .map_err(|_| "Local workspace state unavailable")?;
        let workspace = workspaces
            .get(workspace_id)
            .ok_or("Local file workspace is closed; select a folder again")?;
        workspace
            .directory
            .destination(workspace_id, workspace.alive.clone(), path)
    }
    /// Idempotent. The caller also clears DownloadSinks::clear_workspace(id)
    /// to remove received .part files immediately, not just on their next RPC.
    pub fn close(&self, workspace_id: &str) -> Result<()> {
        let mut workspaces = self
            .workspaces
            .lock()
            .map_err(|_| "Local workspace state unavailable")?;
        if let Some(workspace) = workspaces.remove(workspace_id) {
            workspace.alive.store(false, Ordering::Release);
            self.files.cancel_binding(&workspace.binding);
        }
        Ok(())
    }
    pub fn clear_all(&self) {
        if let Ok(mut workspaces) = self.workspaces.lock() {
            for (_, workspace) in workspaces.drain() {
                workspace.alive.store(false, Ordering::Release);
            }
            self.files.cancel_all();
        }
    }
    /// Open pane roots remain selected until closed. Only unfinished transfer
    /// tasks expire after 15 minutes; silently expiring a chosen root would
    /// make a still-open local pane unexpectedly lose its directory selection.
    pub fn cleanup_expired(&self) {
        self.files.cleanup_expired();
    }
}
impl Drop for LocalWorkspaces {
    fn drop(&mut self) {
        self.clear_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_files::{DownloadSinks, FileAction, CHUNK_BYTES};
    use std::fs;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("aixnn-local-files-{}", id().unwrap()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn external_open_is_scoped_to_regular_workspace_files() {
        let root = Fixture::new();
        fs::write(root.0.join("document.txt"), b"example").unwrap();
        fs::create_dir(root.0.join("folder")).unwrap();
        let manager = LocalWorkspaces::default();
        let workspace = manager.open(root.0.clone()).unwrap();
        let resolved = manager
            .open_file(&workspace.id, "/srv/aixnn/document.txt", |path| {
                Ok(path.to_path_buf())
            })
            .unwrap();
        assert_eq!(resolved, root.0.join("document.txt"));
        for path in [
            "/srv/aixnn",
            "/srv/aixnn/folder",
            "/srv/aixnn/../document.txt",
            "/etc/passwd",
            "/srv/aixnn/missing",
        ] {
            assert!(
                manager.open_file(&workspace.id, path, |_| Ok(())).is_err(),
                "{path}"
            );
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.0.join("document.txt"), root.0.join("link.txt"))
                .unwrap();
            assert!(manager
                .open_file(&workspace.id, "/srv/aixnn/link.txt", |_| Ok(()))
                .is_err());
            std::os::unix::fs::symlink(&root.0, root.0.join("link-dir")).unwrap();
            assert!(manager
                .open_file(
                    &workspace.id,
                    "/srv/aixnn/link-dir/document.txt",
                    |_| Ok(())
                )
                .is_err());
        }
        manager.close(&workspace.id).unwrap();
        assert!(manager
            .open_file(&workspace.id, "/srv/aixnn/document.txt", |_| Ok(()))
            .is_err());
    }
    #[test]
    fn unique_download_names_preserve_existing_files_and_workspace_scope() {
        let local = Fixture::new();
        let remote = Fixture::new();
        fs::write(local.0.join("document.txt"), b"existing").unwrap();
        fs::write(remote.0.join("document.txt"), b"").unwrap();
        let manager = LocalWorkspaces::default();
        let workspace = manager.open(local.0.clone()).unwrap();
        let remote_files = DeviceFiles::default();
        let sink = DownloadSinks::default();
        let mut saved = Vec::new();
        for _ in 0..2 {
            let begin = req(FileAction::BeginDownload {
                path: "/srv/aixnn/document.txt".into(),
            });
            let mut response = remote_files.execute(&remote.0, &remote_binding(), &begin);
            let task_id = response.task.as_ref().unwrap().task_id.clone();
            let destination = manager
                .download_destination(&workspace.id, "/srv/aixnn")
                .unwrap()
                .with_unique_name();
            sink.process_into("remote", &begin, &mut response, Some(destination))
                .unwrap();
            let finish = req(FileAction::Finish { task_id });
            let mut response = remote_files.execute(&remote.0, &remote_binding(), &finish);
            sink.process("remote", &finish, &mut response).unwrap();
            let path = PathBuf::from(response.saved_path.unwrap());
            assert_eq!(path.parent(), Some(local.0.as_path()));
            let virtual_path =
                format!("/srv/aixnn/{}", path.file_name().unwrap().to_str().unwrap());
            assert_eq!(
                manager
                    .open_file(&workspace.id, &virtual_path, |resolved| Ok(
                        resolved.to_path_buf()
                    ))
                    .unwrap(),
                path
            );
            saved.push(path);
        }
        assert_ne!(saved[0], saved[1]);
        assert_eq!(fs::read(local.0.join("document.txt")).unwrap(), b"existing");
    }
    fn req(action: FileAction) -> FileRequest {
        FileRequest {
            request_id: "local-test".into(),
            action,
        }
    }
    fn execute(
        manager: &LocalWorkspaces,
        workspace: &LocalWorkspace,
        action: FileAction,
    ) -> FileResponse {
        let response = manager.execute(&workspace.id, &req(action)).unwrap();
        assert!(response.error.is_none(), "{:?}", response.error);
        response
    }
    fn remote_binding() -> GrantBinding {
        GrantBinding {
            session_grant_id: "remote-session".into(),
            access_grant_id: "remote-access".into(),
            nonce: "0123456789abcdef".into(),
        }
    }
    #[test]
    fn roots_are_explicit_scoped_and_close_cancels_native_reads() {
        let root = Fixture::new();
        let outside = Fixture::new();
        fs::write(root.0.join("one.txt"), b"local").unwrap();
        fs::write(outside.0.join("secret.txt"), b"outside").unwrap();
        let manager = LocalWorkspaces::default();
        let workspace = manager.open(root.0.clone()).unwrap();
        assert_eq!(workspace.path, "/srv/aixnn");
        let entries = execute(
            &manager,
            &workspace,
            FileAction::List {
                path: workspace.path.clone(),
            },
        )
        .entries;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "one.txt");
        for path in [
            "/etc/passwd",
            "/srv/aixnn/../secret.txt",
            "/srv/aixnn/sub/../../secret.txt",
        ] {
            assert!(manager
                .execute(
                    &workspace.id,
                    &req(FileAction::BeginDownload { path: path.into() })
                )
                .unwrap()
                .error
                .is_some());
            assert!(manager.download_destination(&workspace.id, path).is_err());
        }
        let task = execute(
            &manager,
            &workspace,
            FileAction::BeginDownload {
                path: "/srv/aixnn/one.txt".into(),
            },
        )
        .task
        .unwrap();
        let other = manager.open(outside.0.clone()).unwrap();
        assert!(manager
            .execute(
                &other.id,
                &req(FileAction::Status {
                    task_id: task.task_id.clone()
                })
            )
            .unwrap()
            .error
            .is_some());
        manager.close(&workspace.id).unwrap();
        manager.close(&workspace.id).unwrap();
        assert!(manager
            .execute(
                &workspace.id,
                &req(FileAction::DownloadChunk {
                    task_id: task.task_id,
                    offset: 0
                })
            )
            .is_err());
        manager.clear_all();
        assert!(manager
            .execute(
                &other.id,
                &req(FileAction::List {
                    path: "/srv/aixnn".into()
                })
            )
            .is_err());
    }
    #[test]
    fn bidirectional_bytes_and_selected_subdirectory_download() {
        let local = Fixture::new();
        let remote = Fixture::new();
        fs::create_dir(local.0.join("target")).unwrap();
        let bytes: Vec<u8> = (0..CHUNK_BYTES * 3 + 13).map(|i| (i % 251) as u8).collect();
        fs::write(local.0.join("source.bin"), &bytes).unwrap();
        let workspaces = LocalWorkspaces::default();
        let workspace = workspaces.open(local.0.clone()).unwrap();
        let remote_files = DeviceFiles::default();
        let binding = remote_binding();
        let source = execute(
            &workspaces,
            &workspace,
            FileAction::BeginDownload {
                path: "/srv/aixnn/source.bin".into(),
            },
        )
        .task
        .unwrap();
        let remote_request = req(FileAction::BeginUpload {
            path: "/srv/aixnn/uploaded.bin".into(),
            total_bytes: bytes.len() as u64,
        });
        let upload = remote_files
            .execute(&remote.0, &binding, &remote_request)
            .task
            .unwrap();
        let mut offset = 0;
        while offset < bytes.len() as u64 {
            let chunk = execute(
                &workspaces,
                &workspace,
                FileAction::DownloadChunk {
                    task_id: source.task_id.clone(),
                    offset,
                },
            );
            let response = remote_files.execute(
                &remote.0,
                &binding,
                &req(FileAction::UploadChunk {
                    task_id: upload.task_id.clone(),
                    offset,
                    bytes: chunk.bytes.unwrap(),
                }),
            );
            assert!(response.error.is_none());
            offset = response.task.unwrap().offset;
        }
        execute(
            &workspaces,
            &workspace,
            FileAction::Finish {
                task_id: source.task_id,
            },
        );
        assert!(remote_files
            .execute(
                &remote.0,
                &binding,
                &req(FileAction::Finish {
                    task_id: upload.task_id
                })
            )
            .error
            .is_none());
        assert_eq!(fs::read(remote.0.join("uploaded.bin")).unwrap(), bytes);
        let sink = DownloadSinks::default();
        let begin = req(FileAction::BeginDownload {
            path: "/srv/aixnn/uploaded.bin".into(),
        });
        let mut response = remote_files.execute(&remote.0, &binding, &begin);
        let id = response.task.as_ref().unwrap().task_id.clone();
        let destination = workspaces
            .download_destination(&workspace.id, "/srv/aixnn/target")
            .unwrap();
        sink.process_into("remote", &begin, &mut response, Some(destination))
            .unwrap();
        let mut offset = 0;
        while offset < bytes.len() as u64 {
            let request = req(FileAction::DownloadChunk {
                task_id: id.clone(),
                offset,
            });
            let mut response = remote_files.execute(&remote.0, &binding, &request);
            sink.process("remote", &request, &mut response).unwrap();
            assert!(response.bytes.is_none());
            offset = response.task.unwrap().offset;
        }
        let finish = req(FileAction::Finish { task_id: id });
        let mut response = remote_files.execute(&remote.0, &binding, &finish);
        sink.process("remote", &finish, &mut response).unwrap();
        assert_eq!(
            fs::read(local.0.join("target/uploaded.bin")).unwrap(),
            bytes
        );
        assert_eq!(
            response.saved_path.unwrap(),
            local.0.join("target/uploaded.bin").to_string_lossy()
        );
        // A second transfer to the same selected name must fail without overwrite.
        let mut response = remote_files.execute(&remote.0, &binding, &begin);
        let destination = workspaces
            .download_destination(&workspace.id, "/srv/aixnn/target")
            .unwrap();
        assert!(sink
            .process_into("remote", &begin, &mut response, Some(destination))
            .is_err());
        assert_eq!(
            fs::read(local.0.join("target/uploaded.bin")).unwrap(),
            bytes
        );
    }
    #[test]
    fn closing_workspace_invalidates_prepared_download_destination() {
        let local = Fixture::new();
        let remote = Fixture::new();
        fs::write(remote.0.join("source"), b"data").unwrap();
        let workspaces = LocalWorkspaces::default();
        let workspace = workspaces.open(local.0.clone()).unwrap();
        let destination = workspaces
            .download_destination(&workspace.id, "/srv/aixnn")
            .unwrap();
        workspaces.close(&workspace.id).unwrap();
        let request = req(FileAction::BeginDownload {
            path: "/srv/aixnn/source".into(),
        });
        let mut response = DeviceFiles::default().execute(&remote.0, &remote_binding(), &request);
        let sinks = DownloadSinks::default();
        assert!(sinks
            .process_into("remote", &request, &mut response, Some(destination))
            .is_err());
        assert_eq!(fs::read_dir(&local.0).unwrap().count(), 0);
    }
    #[cfg(unix)]
    #[test]
    fn selected_root_and_download_subdirectory_keep_descriptor_identity() {
        use std::os::unix::fs::symlink;
        let base = Fixture::new();
        let outside = Fixture::new();
        let selected = base.0.join("selected");
        fs::create_dir(&selected).unwrap();
        fs::write(selected.join("own"), b"selected").unwrap();
        fs::write(outside.0.join("secret"), b"outside").unwrap();
        let workspaces = LocalWorkspaces::default();
        let workspace = workspaces.open(selected.clone()).unwrap();
        fs::rename(&selected, base.0.join("original")).unwrap();
        symlink(&outside.0, &selected).unwrap();
        let entries = execute(
            &workspaces,
            &workspace,
            FileAction::List {
                path: "/srv/aixnn".into(),
            },
        )
        .entries;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "own");
        execute(
            &workspaces,
            &workspace,
            FileAction::Mkdir {
                path: "/srv/aixnn/sub".into(),
            },
        );
        assert!(base.0.join("original/sub").exists());
        assert!(!outside.0.join("sub").exists());
        symlink(&outside.0, base.0.join("original/link")).unwrap();
        assert!(workspaces
            .download_destination(&workspace.id, "/srv/aixnn/link")
            .is_err());
        assert!(workspaces.open(selected).is_err());
    }
    #[test]
    fn workspace_quota_and_independent_virtual_paths() {
        let first = Fixture::new();
        let second = Fixture::new();
        let manager = LocalWorkspaces::default();
        let a = manager.open(first.0.clone()).unwrap();
        let b = manager.open(second.0.clone()).unwrap();
        let task = execute(
            &manager,
            &a,
            FileAction::BeginUpload {
                path: "/srv/aixnn/same.bin".into(),
                total_bytes: 1,
            },
        )
        .task
        .unwrap();
        execute(
            &manager,
            &b,
            FileAction::Mkdir {
                path: "/srv/aixnn/same.bin".into(),
            },
        );
        execute(
            &manager,
            &a,
            FileAction::Cancel {
                task_id: task.task_id,
            },
        );
        for _ in 2..MAX_WORKSPACES {
            manager.open(first.0.clone()).unwrap();
        }
        assert!(manager.open(second.0.clone()).is_err());
        manager.close(&a.id).unwrap();
        assert!(manager.open(second.0.clone()).is_ok());
    }
    #[test]
    fn workspace_close_removes_partial_native_destination() {
        let local = Fixture::new();
        let remote = Fixture::new();
        fs::write(remote.0.join("source"), b"data").unwrap();
        let manager = LocalWorkspaces::default();
        let workspace = manager.open(local.0.clone()).unwrap();
        let destination = manager
            .download_destination(&workspace.id, "/srv/aixnn")
            .unwrap();
        let request = req(FileAction::BeginDownload {
            path: "/srv/aixnn/source".into(),
        });
        let mut response = DeviceFiles::default().execute(&remote.0, &remote_binding(), &request);
        let sinks = DownloadSinks::default();
        sinks
            .process_into("remote", &request, &mut response, Some(destination))
            .unwrap();
        assert_eq!(fs::read_dir(&local.0).unwrap().count(), 1);
        manager.close(&workspace.id).unwrap();
        sinks.clear_workspace(&workspace.id);
        assert_eq!(fs::read_dir(&local.0).unwrap().count(), 0);
    }
    #[cfg(unix)]
    #[test]
    fn prepared_download_directory_cannot_be_redirected_by_replacement() {
        use std::os::unix::fs::symlink;
        let local = Fixture::new();
        let remote = Fixture::new();
        let outside = Fixture::new();
        fs::create_dir(local.0.join("target")).unwrap();
        fs::write(remote.0.join("source"), b"data").unwrap();
        let manager = LocalWorkspaces::default();
        let workspace = manager.open(local.0.clone()).unwrap();
        let destination = manager
            .download_destination(&workspace.id, "/srv/aixnn/target")
            .unwrap();
        fs::rename(local.0.join("target"), local.0.join("original")).unwrap();
        symlink(&outside.0, local.0.join("target")).unwrap();
        let files = DeviceFiles::default();
        let binding = remote_binding();
        let sinks = DownloadSinks::default();
        let begin = req(FileAction::BeginDownload {
            path: "/srv/aixnn/source".into(),
        });
        let mut response = files.execute(&remote.0, &binding, &begin);
        let id = response.task.as_ref().unwrap().task_id.clone();
        sinks
            .process_into("remote", &begin, &mut response, Some(destination))
            .unwrap();
        for action in [
            FileAction::DownloadChunk {
                task_id: id.clone(),
                offset: 0,
            },
            FileAction::Finish { task_id: id },
        ] {
            let request = req(action);
            let mut response = files.execute(&remote.0, &binding, &request);
            sinks.process("remote", &request, &mut response).unwrap();
        }
        assert_eq!(fs::read(local.0.join("original/source")).unwrap(), b"data");
        assert!(!outside.0.join("source").exists());
    }
}
