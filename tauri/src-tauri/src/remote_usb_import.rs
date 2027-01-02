//! Local Linux/Windows import lifecycle using the installed platform adapter.
//! This manager never runs a USB export command or opens a public listener.
use crate::{
    ctun::{CtunConnection, GrantBinding},
    remote_usb_helper::UsbImportReadiness,
};
use serde::Serialize;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};
use tokio::sync::watch;
#[derive(Clone, Debug, Serialize)]
pub struct UsbImportHandle {
    pub id: String,
    pub busid: String,
    pub port: u32,
    pub ctun_id: String,
}
struct Import {
    ctun_id: String,
    cancel: watch::Sender<bool>,
    done: Arc<AtomicBool>,
}
impl Drop for Import {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        let _ = self.cancel.send(true);
    }
}
#[derive(Clone, Default)]
pub struct UsbImportManager(Arc<Mutex<HashMap<String, Import>>>);
/// Startup has not handed an import ID to the caller yet. If that future is
/// cancelled (or an awaited worker fails), nobody can stop it by ID, so cancel
/// its bridge and worker before dropping the pending operation.
#[cfg(any(target_os = "windows", target_os = "linux", test))]
struct StartupGuard {
    manager: UsbImportManager,
    id: String,
    committed: bool,
}
#[cfg(any(target_os = "windows", target_os = "linux", test))]
impl StartupGuard {
    fn new(manager: &UsbImportManager, id: &str) -> Self {
        Self {
            manager: manager.clone(),
            id: id.into(),
            committed: false,
        }
    }
    fn commit(mut self) {
        self.committed = true;
    }
}
#[cfg(any(target_os = "windows", target_os = "linux", test))]
impl Drop for StartupGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.manager.stop(&self.id);
        }
    }
}
#[cfg(target_os = "linux")]
struct PrivateDirectory(std::path::PathBuf);
#[cfg(target_os = "linux")]
impl Drop for PrivateDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0.join("control.sock"));
        let _ = std::fs::remove_dir(&self.0);
    }
}
impl UsbImportManager {
    pub fn readiness(&self) -> UsbImportReadiness {
        crate::remote_usb_helper::readiness()
    }
    pub fn active(&self, id: &str) -> bool {
        self.0.lock().is_ok_and(|entries| {
            entries
                .get(id)
                .is_some_and(|entry| !entry.done.load(Ordering::Acquire))
        })
    }
    pub fn stop(&self, id: &str) -> Result<(), String> {
        self.0
            .lock()
            .map_err(|_| "USB import state unavailable")?
            .remove(id);
        Ok(())
    }
    pub fn stop_ctun(&self, ctun_id: &str) {
        if let Ok(mut entries) = self.0.lock() {
            entries.retain(|_, entry| entry.ctun_id != ctun_id);
        }
    }
    pub fn stop_all(&self) {
        if let Ok(mut entries) = self.0.lock() {
            entries.clear();
        }
    }
    #[cfg(target_os = "windows")]
    async fn start_windows(
        &self,
        connection: CtunConnection,
        binding: GrantBinding,
        ctun_id: String,
        busid: String,
        expires_at: u64,
        request_lock: Arc<tokio::sync::Mutex<()>>,
    ) -> Result<UsbImportHandle, String> {
        use std::time::{Duration, SystemTime, UNIX_EPOCH};
        let lease = request_lock
            .try_lock_owned()
            .map_err(|_| "USB CTUN connection already has an active operation")?;
        if !crate::remote_usb::valid_busid(&busid) {
            return Err("Invalid physical USB bus ID".into());
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        if expires_at <= now || (expires_at != 253402300799 && expires_at > now + 12 * 60 * 60) {
            return Err("USB grant lifetime must be positive and at most 12 hours".into());
        }
        let mut random = [0u8; 12];
        getrandom::fill(&mut random).map_err(|e| e.to_string())?;
        let id: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let alias = format!("aixnn-{id}");
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| e.to_string())?;
        let local_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let (cancel, signal) = watch::channel(false);
        let done = Arc::new(AtomicBool::new(false));
        let driver_cancel = Arc::new(AtomicBool::new(false));
        let bridge_closed = Arc::new(AtomicBool::new(false));
        {
            let mut entries = self.0.lock().map_err(|_| "USB import state unavailable")?;
            entries.retain(|_, entry| !entry.done.load(Ordering::Acquire));
            if entries.len() >= 4 {
                return Err("At most four USB import sessions may run at once".into());
            }
            entries.insert(
                id.clone(),
                Import {
                    ctun_id: ctun_id.clone(),
                    cancel: cancel.clone(),
                    done: done.clone(),
                },
            );
        }
        let startup = StartupGuard::new(self, &id);
        let bridge_done = done.clone();
        let closed = bridge_closed.clone();
        let cancelled = driver_cancel.clone();
        let selected = busid.clone();
        let local_alias = alias.clone();
        tokio::spawn(async move {
            let _lease = lease;
            let _ = crate::remote_usb::bridge_windows(
                connection,
                binding,
                listener,
                selected,
                local_alias,
                expires_at,
                signal,
            )
            .await;
            // The bridge future has dropped its listener and accepted socket
            // before the CLI lease attempts upstream retry cancellation.
            closed.store(true, Ordering::Release);
            cancelled.store(true, Ordering::Release);
            bridge_done.store(true, Ordering::Release);
        });
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let weak = Arc::downgrade(&self.0);
        let import_id = id.clone();
        let launch = std::thread::Builder::new()
            .name("aixnn-usb-windows".into())
            .spawn(move || {
                let result =
                    crate::remote_usb_windows::attach(&alias, local_port, driver_cancel.clone());
                match result {
                    Ok(mut imported) => {
                        if !done.load(Ordering::Acquire) && ready_tx.send(Ok(imported.port)).is_ok()
                        {
                            while !done.load(Ordering::Acquire) {
                                std::thread::sleep(Duration::from_millis(25));
                            }
                        }
                        driver_cancel.store(true, Ordering::Release);
                        let _ = cancel.send(true);
                        while !bridge_closed.load(Ordering::Acquire) {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        let _ = imported.stop();
                    }
                    Err(error) => {
                        let _ = ready_tx.send(Err(error));
                        let _ = cancel.send(true);
                    }
                }
                done.store(true, Ordering::Release);
                if let Some(entries) = weak.upgrade() {
                    if let Ok(mut entries) = entries.lock() {
                        entries.remove(&import_id);
                    }
                }
            });
        if let Err(error) = launch {
            self.stop(&id)?;
            return Err(error.to_string());
        }
        let result = tokio::task::spawn_blocking(move || {
            ready_rx
                .recv_timeout(Duration::from_secs(50))
                .map_err(|_| "USB attachment did not complete before timeout")?
        })
        .await
        .map_err(|e| e.to_string())?;
        match result {
            Ok(port) if self.active(&id) => {
                startup.commit();
                Ok(UsbImportHandle {
                    id,
                    busid,
                    port,
                    ctun_id,
                })
            }
            Ok(_) => {
                self.stop(&id)?;
                Err("USB import ended before it became active".into())
            }
            Err(error) => {
                self.stop(&id)?;
                Err(error)
            }
        }
    }
    pub async fn start(
        &self,
        connection: CtunConnection,
        binding: GrantBinding,
        ctun_id: String,
        busid: String,
        expires_at: u64,
        request_lock: Arc<tokio::sync::Mutex<()>>,
    ) -> Result<UsbImportHandle, String> {
        #[cfg(target_os = "windows")]
        {
            return self
                .start_windows(
                    connection,
                    binding,
                    ctun_id,
                    busid,
                    expires_at,
                    request_lock,
                )
                .await;
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = (
                connection,
                binding,
                ctun_id,
                busid,
                expires_at,
                request_lock,
            );
            Err(self.readiness().detail)
        }
        #[cfg(target_os = "linux")]
        {
            use std::{
                fs,
                io::Read,
                os::unix::{fs::PermissionsExt, net::UnixListener},
                process::{Command, Stdio},
                time::{Duration, Instant, SystemTime, UNIX_EPOCH},
            };
            let lease = request_lock
                .try_lock_owned()
                .map_err(|_| "USB CTUN connection already has an active operation")?;
            let readiness = self.readiness();
            if !readiness.ready {
                return Err(readiness.detail);
            }
            if !crate::remote_usb::valid_busid(&busid) {
                return Err("Invalid physical USB bus ID".into());
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_secs();
            if expires_at <= now || (expires_at != 253402300799 && expires_at > now + 12 * 60 * 60)
            {
                return Err("USB grant lifetime must be positive and at most 12 hours".into());
            }
            let mut random = [0u8; 12];
            getrandom::fill(&mut random).map_err(|e| e.to_string())?;
            let id: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let mut token = [0u8; 32];
            getrandom::fill(&mut token).map_err(|e| e.to_string())?;
            let directory = std::path::PathBuf::from(format!("/tmp/aixnn-usb-{id}"));
            fs::create_dir(&directory).map_err(|e| e.to_string())?;
            let directory_guard = PrivateDirectory(directory.clone());
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())?;
            let socket_path = directory.join("control.sock");
            let control = UnixListener::bind(&socket_path).map_err(|e| e.to_string())?;
            fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
            control.set_nonblocking(true).map_err(|e| e.to_string())?;
            let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .map_err(|e| e.to_string())?;
            let local_port = listener.local_addr().map_err(|e| e.to_string())?.port();
            let (cancel, signal) = watch::channel(false);
            let done = Arc::new(AtomicBool::new(false));
            {
                let mut entries = self.0.lock().map_err(|_| "USB import state unavailable")?;
                entries.retain(|_, entry| !entry.done.load(Ordering::Acquire));
                if entries.len() >= 4 {
                    let _ = fs::remove_file(&socket_path);
                    let _ = fs::remove_dir(&directory);
                    return Err("At most four USB import sessions may run at once".into());
                }
                entries.insert(
                    id.clone(),
                    Import {
                        ctun_id: ctun_id.clone(),
                        cancel: cancel.clone(),
                        done: done.clone(),
                    },
                );
            }
            let startup = StartupGuard::new(self, &id);
            let bridge_done = done.clone();
            let bridge_busid = busid.clone();
            tokio::spawn(async move {
                let _lease = lease;
                let _ = crate::remote_usb::bridge(
                    connection,
                    binding,
                    listener,
                    bridge_busid,
                    token,
                    expires_at,
                    signal,
                )
                .await;
                bridge_done.store(true, Ordering::Release);
            });
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
            let weak = Arc::downgrade(&self.0);
            let import_id = id.clone();
            let request = crate::remote_usb_helper::HelperRequest {
                port: local_port,
                busid: busid.clone(),
                token,
                expires_at,
            };
            let launch = std::thread::Builder::new()
                .name("aixnn-usb-helper".into())
                .spawn(move || {
                    let _directory_guard = directory_guard;
                    let mut child = None;
                    let result = (|| {
                        let process = Command::new("/usr/bin/pkexec")
                            .arg(crate::remote_usb_helper::HELPER_PATH)
                            .arg("--usb-helper")
                            .arg(&socket_path)
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .spawn()
                            .map_err(|e| e.to_string())?;
                        child = Some(process);
                        let deadline = Instant::now() + Duration::from_secs(30);
                        let mut stream = loop {
                            if done.load(Ordering::Acquire) {
                                return Err("USB import was cancelled".into());
                            }
                            match control.accept() {
                                Ok((stream, _)) => {
                                    crate::remote_usb_helper::authenticate_helper(
                                        &stream,
                                        child.as_ref().ok_or("USB helper process missing")?.id(),
                                    )?;
                                    break stream;
                                }
                                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => (),
                                Err(error) => return Err(error.to_string()),
                            }
                            if Instant::now() >= deadline {
                                return Err("USB helper authorization timed out".into());
                            }
                            if child
                                .as_mut()
                                .ok_or("USB helper process missing")?
                                .try_wait()
                                .map_err(|e| e.to_string())?
                                .is_some()
                            {
                                return Err(
                                    "USB administrator authorization was declined or helper failed"
                                        .into(),
                                );
                            }
                            std::thread::sleep(Duration::from_millis(25));
                        };
                        stream
                            .set_write_timeout(Some(Duration::from_secs(5)))
                            .map_err(|e| e.to_string())?;
                        stream
                            .set_read_timeout(Some(Duration::from_secs(15)))
                            .map_err(|e| e.to_string())?;
                        crate::remote_usb_helper::write_message(&mut stream, &request)?;
                        let reply: crate::remote_usb_helper::HelperReply =
                            crate::remote_usb_helper::read_message(&mut stream)?;
                        if let Some(error) = reply.error {
                            return Err(error);
                        }
                        let port = reply.port.ok_or("USB helper returned no imported port")?;
                        ready_tx
                            .send(Ok(port))
                            .map_err(|_| "USB import view closed before attachment completed")?;
                        stream
                            .set_read_timeout(Some(Duration::from_millis(200)))
                            .map_err(|e| e.to_string())?;
                        loop {
                            if done.load(Ordering::Acquire)
                                || SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map_err(|e| e.to_string())?
                                    .as_secs()
                                    >= expires_at
                            {
                                break;
                            }
                            let mut byte = [0u8; 1];
                            match stream.read(&mut byte) {
                                Ok(_) => break,
                                Err(error)
                                    if matches!(
                                        error.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) => {}
                                Err(_) => break,
                            }
                        }
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                        Ok::<(), String>(())
                    })();
                    if let Err(error) = result {
                        let _ = ready_tx.send(Err(error));
                    }
                    done.store(true, Ordering::Release);
                    let _ = cancel.send(true);
                    if let Some(mut child) = child {
                        let deadline = Instant::now() + Duration::from_secs(3);
                        loop {
                            if child.try_wait().ok().flatten().is_some() {
                                break;
                            }
                            if Instant::now() >= deadline {
                                let _ = child.kill();
                                let _ = child.wait();
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(25));
                        }
                    }
                    let _ = fs::remove_file(socket_path);
                    let _ = fs::remove_dir(directory);
                    if let Some(entries) = weak.upgrade() {
                        if let Ok(mut entries) = entries.lock() {
                            entries.remove(&import_id);
                        }
                    }
                });
            if let Err(error) = launch {
                self.stop(&id)?;
                return Err(error.to_string());
            }
            let result = tokio::task::spawn_blocking(move || {
                ready_rx
                    .recv_timeout(Duration::from_secs(50))
                    .map_err(|_| "USB attachment did not complete before timeout")?
            })
            .await
            .map_err(|e| e.to_string())?;
            match result {
                Ok(port) if self.active(&id) => {
                    startup.commit();
                    Ok(UsbImportHandle {
                        id,
                        busid,
                        port,
                        ctun_id,
                    })
                }
                Ok(_) => {
                    self.stop(&id)?;
                    Err("USB import ended before it became active".into())
                }
                Err(error) => {
                    self.stop(&id)?;
                    Err(error)
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn pending(manager: &UsbImportManager) -> (Arc<AtomicBool>, watch::Receiver<bool>) {
        let (cancel, signal) = watch::channel(false);
        let done = Arc::new(AtomicBool::new(false));
        manager.0.lock().unwrap().insert(
            "pending".into(),
            Import {
                ctun_id: "ctun".into(),
                cancel,
                done: done.clone(),
            },
        );
        (done, signal)
    }
    #[tokio::test]
    async fn cancelled_startup_future_releases_unreturned_import() {
        let manager = UsbImportManager::default();
        let (done, signal) = pending(&manager);
        let other = manager.clone();
        let (started, ready) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _startup = StartupGuard::new(&other, "pending");
            started.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        ready.await.unwrap();
        assert!(manager.active("pending"));
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(!manager.active("pending"));
        assert!(done.load(Ordering::Acquire));
        assert!(*signal.borrow());
    }
    #[test]
    fn returned_import_remains_owned_by_manager() {
        let manager = UsbImportManager::default();
        let (done, signal) = pending(&manager);
        StartupGuard::new(&manager, "pending").commit();
        assert!(manager.active("pending"));
        assert!(!done.load(Ordering::Acquire));
        assert!(!*signal.borrow());
        manager.stop("pending").unwrap();
        assert!(*signal.borrow());
    }
    #[test]
    fn stopping_unknown_usb_import_does_not_touch_other_hardware() {
        let manager = UsbImportManager::default();
        assert!(!manager.active("unknown"));
        assert!(manager.stop("unknown").is_ok());
        manager.stop_ctun("other");
        manager.stop_all();
    }
}
