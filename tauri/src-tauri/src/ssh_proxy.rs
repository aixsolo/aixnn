//! MagicDNS SSH proxy (`aixnn ssh-proxy %h %p`), managed `~/.ssh/config`,
//! and local loopback IPC server inside the running desktop application.
//!
//! Because `<device>.aixnn.com` resolves publicly to Cloudflare HTTP proxies
//! (which do not forward TCP 12222), OpenSSH invokes `aixnn ssh-proxy %h %p`
//! via the managed `Host *.<control_plane_host>` block in `~/.ssh/config`.
//! That short-lived CLI process authenticates to the running desktop app over a
//! private loopback descriptor (`proxy.json`), which establishes a grant-bound
//! CTUN SSH tunnel to the target's built-in SSH server on port 12222.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    future::Future,
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpStream as StdTcpStream},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader, DuplexStream},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
    time::timeout,
};

const BEGIN_MARKER: &str = "# >>> aixnn managed ssh begin >>>";
const END_MARKER: &str = "# <<< aixnn managed ssh end <<<";
const DEFAULT_CONTROL_PLANE_HOST: &str = "aixnn.com";
const DESCRIPTOR_VERSION: u8 = 1;
const MAX_HANDSHAKE_BYTES: usize = 4096;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const RELAY_CHUNK_BYTES: usize = 16 * 1024;
const TARGET_SSH_PORT: u16 = crate::ssh_tunnel::TARGET_SSH_PORT;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Active CTUN SSH duplex stream plus its cleanup callback.
pub struct SshCtunTunnel {
    pub duplex: DuplexStream,
    teardown: Option<Box<dyn FnOnce() -> BoxFuture<'static, ()> + Send>>,
}

impl SshCtunTunnel {
    pub fn new(
        duplex: DuplexStream,
        teardown: impl FnOnce() -> BoxFuture<'static, ()> + Send + 'static,
    ) -> Self {
        Self {
            duplex,
            teardown: Some(Box::new(teardown)),
        }
    }

    async fn close(mut self) {
        if let Some(teardown) = self.teardown.take() {
            teardown().await;
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MagicDnsTarget {
    DeviceId(String),
    SshToken(String),
}

pub type StatusCallback = Arc<dyn Fn(&str) + Send + Sync>;
pub type TunnelConnector = Arc<
    dyn Fn(MagicDnsTarget, StatusCallback) -> BoxFuture<'static, Result<SshCtunTunnel, String>>
        + Send
        + Sync,
>;
pub type SuffixProvider = Arc<dyn Fn() -> String + Send + Sync>;

#[derive(Debug, Serialize, Deserialize)]
struct ProxyDescriptor {
    version: u8,
    port: u16,
    token: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ProxyHandshakeRequest {
    version: u8,
    token: String,
    host: String,
    port: u16,
}

#[derive(Debug, Serialize, Deserialize)]
struct ProxyHandshakeResponse {
    ok: bool,
    #[serde(default)]
    pending: bool,
    #[serde(default)]
    error: Option<String>,
}

/// Extracts a safe hostname suffix matching `tauri/src/features/sshEndpoint.ts`.
pub fn control_plane_host_suffix(base_url: Option<&str>) -> String {
    let Some(raw) = base_url.map(str::trim).filter(|value| !value.is_empty()) else {
        return DEFAULT_CONTROL_PLANE_HOST.to_owned();
    };
    let parsed = if raw.contains("://") {
        reqwest::Url::parse(raw).ok()
    } else {
        reqwest::Url::parse(&format!("https://{raw}")).ok()
    };
    let Some(host) = parsed
        .and_then(|url| url.host_str().map(str::to_owned))
        .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
    else {
        return DEFAULT_CONTROL_PLANE_HOST.to_owned();
    };
    if is_valid_domain(&host) {
        host
    } else {
        DEFAULT_CONTROL_PLANE_HOST.to_owned()
    }
}

fn is_valid_domain(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    labels.len() >= 2 && labels.iter().all(|label| is_valid_dns_label(label))
}

fn is_valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

/// Extracts either a device ID (`<device>.<suffix>`) or a MagicDNS SSH access
/// token (`mdns-<token>.<suffix>`, also tolerating `mdns_<token>.<suffix>`).
pub fn parse_magic_dns_target(host: &str, expected_suffix: &str) -> Result<MagicDnsTarget, String> {
    let clean_host = host.trim().trim_end_matches('.');
    let clean_suffix = expected_suffix
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean_host.is_empty() || !is_valid_domain(&clean_suffix) {
        return Err("Invalid MagicDNS host or control-plane suffix".into());
    }
    let lower_host = clean_host.to_ascii_lowercase();
    let expected_tail = format!(".{clean_suffix}");
    if !lower_host.ends_with(&expected_tail) {
        return Err(format!(
            "Host {clean_host} does not belong to .{clean_suffix}"
        ));
    }
    let label_len = clean_host.len() - expected_tail.len();
    let first_label = &clean_host[..label_len];
    if first_label.contains('.') {
        return Err(format!("Invalid MagicDNS device label in {clean_host}"));
    }
    let lower_label = first_label.to_ascii_lowercase();
    if let Some(raw_token) = lower_label
        .strip_prefix("mdns-")
        .or_else(|| lower_label.strip_prefix("mdns_"))
    {
        if (16..=64).contains(&raw_token.len())
            && raw_token.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Ok(MagicDnsTarget::SshToken(raw_token.to_owned()));
        }
        return Err(format!("Invalid MagicDNS SSH token in {clean_host}"));
    }
    // Enforce canonical 12-digit numeric device IDs (allowing leading zeros for
    // legacy 6-11 digit numeric IDs zero-padded on the left).
    if first_label.len() != 12 || !first_label.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("Invalid MagicDNS device label in {clean_host}"));
    }
    Ok(MagicDnsTarget::DeviceId(first_label.to_owned()))
}

/// Validates `<device_id>.<expected_suffix>` and returns the extracted device ID.
pub fn parse_magic_dns_device_id(host: &str, expected_suffix: &str) -> Result<String, String> {
    match parse_magic_dns_target(host, expected_suffix)? {
        MagicDnsTarget::DeviceId(id) => Ok(id),
        MagicDnsTarget::SshToken(_) => {
            Err(format!("Host {host} targets a token rather than a raw device ID"))
        }
    }
}

fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    #[cfg(not(windows))]
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

fn format_ssh_config_block(exe_path: &Path, suffix: &str) -> Result<String, String> {
    if !is_valid_domain(suffix) {
        return Err("Invalid control-plane hostname for SSH config".into());
    }
    let clean_path = strip_windows_verbatim_prefix(exe_path);
    let path_str = clean_path.to_string_lossy();
    if path_str.is_empty()
        || path_str.contains('\n')
        || path_str.contains('\r')
        || path_str.contains('"')
    {
        return Err("Executable path contains unsupported characters for ~/.ssh/config".into());
    }
    Ok(format!(
        "{BEGIN_MARKER}\nHost *.{suffix}\n    ProxyCommand \"{path_str}\" ssh-proxy %h %p\n    StrictHostKeyChecking accept-new\n{END_MARKER}"
    ))
}

fn merge_managed_ssh_config(existing: &str, block: &str) -> Result<String, String> {
    let mut kept_lines = Vec::new();
    let mut inside_managed = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == BEGIN_MARKER {
            inside_managed = true;
            continue;
        }
        if trimmed == END_MARKER {
            inside_managed = false;
            continue;
        }
        if !inside_managed {
            kept_lines.push(line);
        }
    }
    if inside_managed {
        return Err("Existing ~/.ssh/config has an unterminated aixnn managed block".into());
    }

    while kept_lines.last().is_some_and(|line| line.trim().is_empty()) {
        kept_lines.pop();
    }

    let mut out = String::new();
    if !kept_lines.is_empty() {
        out.push_str(&kept_lines.join("\n"));
        out.push_str("\n\n");
    }
    out.push_str(block);
    out.push('\n');
    Ok(out)
}

fn sync_managed_ssh_config_at(
    ssh_dir: &Path,
    exe_path: &Path,
    server_base_url: Option<&str>,
) -> Result<PathBuf, String> {
    let suffix = control_plane_host_suffix(server_base_url);
    let block = format_ssh_config_block(exe_path, &suffix)?;

    fs::create_dir_all(ssh_dir)
        .map_err(|error| format!("Failed to create {}: {error}", ssh_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(ssh_dir, fs::Permissions::from_mode(0o700));
    }

    let config_path = ssh_dir.join("config");
    let existing = match fs::read_to_string(&config_path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => {
            return Err(format!(
                "Failed to read {}: {error}",
                config_path.display()
            ))
        }
    };
    let updated = merge_managed_ssh_config(&existing, &block)?;
    if updated == existing {
        return Ok(config_path);
    }

    let tmp_path = ssh_dir.join("config.aixnn.tmp");
    write_private_file(&tmp_path, updated.as_bytes())?;
    fs::rename(&tmp_path, &config_path)
        .map_err(|error| format!("Failed to update {}: {error}", config_path.display()))?;
    Ok(config_path)
}

/// Synchronizes the `Host *.<control_plane_host>` block in `~/.ssh/config` so
/// OpenSSH routes `ssh <device>.aixnn.com -p 12222` through `aixnn ssh-proxy`.
pub fn sync_managed_ssh_config(server_base_url: Option<&str>) -> Result<PathBuf, String> {
    let home = user_home_dir().ok_or("Home directory unavailable for ~/.ssh/config")?;
    let exe = std::env::current_exe()
        .map_err(|error| format!("Current executable path unavailable: {error}"))?;
    sync_managed_ssh_config_at(&home.join(".ssh"), &exe, server_base_url)
}

fn user_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

/// Shared descriptor directory known to both the desktop GUI process and the
/// short-lived `aixnn ssh-proxy` CLI child without requiring a Tauri AppHandle.
fn descriptor_dir() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        let root = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or("LOCALAPPDATA is unavailable for SSH proxy IPC")?;
        Ok(root.join("AixnnSshProxy"))
    }
    #[cfg(target_os = "macos")]
    {
        let home = user_home_dir().ok_or("HOME is unavailable for SSH proxy IPC")?;
        Ok(home
            .join("Library")
            .join("Application Support")
            .join(crate::build_identity::IDENTIFIER)
            .join("ssh-proxy"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|value| !value.is_empty()) {
            return Ok(PathBuf::from(xdg).join("aixnn-ssh-proxy"));
        }
        let home = user_home_dir().ok_or("HOME is unavailable for SSH proxy IPC")?;
        Ok(home.join(".local").join("share").join("aixnn-ssh-proxy"))
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|error| format!("Failed to create {}: {error}", path.display()))?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|error| format!("Failed to write {}: {error}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)
            .map_err(|error| format!("Failed to create {}: {error}", path.display()))?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|error| format!("Failed to write {}: {error}", path.display()))?;
    }
    Ok(())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Running loopback IPC server inside the desktop application that accepts
/// authenticated `aixnn ssh-proxy` requests and bridges them into CTUN.
pub struct SshProxyIpcServer {
    stop_tx: watch::Sender<bool>,
    join: Option<JoinHandle<()>>,
    descriptor_path: PathBuf,
    _lock: File,
}

impl SshProxyIpcServer {
    /// Starts the SSH proxy IPC server in the default OS-private directory.
    pub async fn start(
        suffix_provider: SuffixProvider,
        connector: TunnelConnector,
    ) -> Result<Self, String> {
        let dir = descriptor_dir()?;
        Self::start_in(&dir, suffix_provider, connector).await
    }

    async fn start_in(
        dir: &Path,
        suffix_provider: SuffixProvider,
        connector: TunnelConnector,
    ) -> Result<Self, String> {
        fs::create_dir_all(dir)
            .map_err(|error| format!("Failed to create {}: {error}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }

        let lock_path = dir.join("proxy.lock");
        let lock = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|error| format!("Failed to open {}: {error}", lock_path.display()))?;
        lock.try_lock_exclusive().map_err(|error| {
            format!("SSH proxy IPC lock already held or unavailable: {error}")
        })?;

        let mut token_bytes = [0u8; 32];
        getrandom::fill(&mut token_bytes)
            .map_err(|_| "OS entropy unavailable for SSH proxy IPC token".to_owned())?;
        let token = Arc::new(URL_SAFE_NO_PAD.encode(token_bytes));

        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|error| format!("Failed to bind SSH proxy IPC port: {error}"))?;
        let port = listener
            .local_addr()
            .map_err(|error| format!("Failed to inspect SSH proxy IPC port: {error}"))?
            .port();

        let descriptor_path = dir.join("proxy.json");
        let descriptor = ProxyDescriptor {
            version: DESCRIPTOR_VERSION,
            port,
            token: (*token).clone(),
        };
        let encoded = serde_json::to_vec(&descriptor)
            .map_err(|error| format!("Failed to serialize SSH proxy descriptor: {error}"))?;
        let tmp_descriptor = dir.join("proxy.json.tmp");
        write_private_file(&tmp_descriptor, &encoded)?;
        fs::rename(&tmp_descriptor, &descriptor_path).map_err(|error| {
            format!("Failed to install {}: {error}", descriptor_path.display())
        })?;

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let cleanup_path = descriptor_path.clone();
        let join = tokio::spawn(async move {
            loop {
                let accept = tokio::select! {
                    biased;
                    _ = wait_for_true(&mut stop_rx) => break,
                    res = listener.accept() => res,
                };
                let (stream, _) = match accept {
                    Ok(accepted) => accepted,
                    Err(_) => continue,
                };
                let token = token.clone();
                let suffix_provider = suffix_provider.clone();
                let connector = connector.clone();
                let mut conn_stop = stop_rx.clone();
                tokio::spawn(async move {
                    handle_ipc_client(
                        stream,
                        &token,
                        suffix_provider,
                        connector,
                        &mut conn_stop,
                    )
                    .await;
                });
            }
            let _ = fs::remove_file(cleanup_path);
        });

        Ok(Self {
            stop_tx,
            join: Some(join),
            descriptor_path,
            _lock: lock,
        })
    }

    pub async fn stop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(join) = self.join.take() {
            let _ = timeout(Duration::from_secs(2), join).await;
        }
        let _ = fs::remove_file(&self.descriptor_path);
    }
}

impl Drop for SshProxyIpcServer {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        let _ = fs::remove_file(&self.descriptor_path);
    }
}

async fn wait_for_true(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn write_ipc_response(
    stream: &mut TcpStream,
    ok: bool,
    error: Option<String>,
) -> std::io::Result<()> {
    let mut payload = serde_json::to_vec(&ProxyHandshakeResponse {
        ok,
        pending: false,
        error,
    })
    .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    payload.push(b'\n');
    stream.write_all(&payload).await?;
    stream.flush().await
}

/// 在主设备审批等长等待阶段向 `aixnn ssh-proxy` 推送非终止状态帧，避免终端长时间无响应。
async fn write_ipc_pending(stream: &mut TcpStream, message: String) -> std::io::Result<()> {
    let mut payload = serde_json::to_vec(&ProxyHandshakeResponse {
        ok: false,
        pending: true,
        error: Some(message),
    })
    .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    payload.push(b'\n');
    stream.write_all(&payload).await?;
    stream.flush().await
}

/// 在不消费后续 SSH 字节流的前提下探测本地 `ssh-proxy` 客户端是否已退出或断开连接。
async fn wait_for_tcp_eof(stream: &TcpStream) {
    let mut probe = [0u8; 1];
    loop {
        match stream.peek(&mut probe).await {
            Ok(0) | Err(_) => return,
            Ok(_) => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    }
}

async fn handle_ipc_client(
    stream: TcpStream,
    expected_token: &str,
    suffix_provider: SuffixProvider,
    connector: TunnelConnector,
    stop: &mut watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let mut reader = TokioBufReader::new(stream);
    let mut line = String::new();
    let read_result = timeout(HANDSHAKE_TIMEOUT, async {
        let mut limited = (&mut reader).take((MAX_HANDSHAKE_BYTES + 1) as u64);
        limited.read_line(&mut line).await
    })
    .await;

    let mut stream = reader.into_inner();
    match read_result {
        Ok(Ok(n)) if n > 0 && line.len() <= MAX_HANDSHAKE_BYTES && line.ends_with('\n') => {}
        _ => {
            let _ = write_ipc_response(
                &mut stream,
                false,
                Some("Invalid SSH proxy handshake".into()),
            )
            .await;
            return;
        }
    }

    let request: ProxyHandshakeRequest = match serde_json::from_str(line.trim_end()) {
        Ok(req) => req,
        Err(_) => {
            let _ = write_ipc_response(
                &mut stream,
                false,
                Some("Malformed SSH proxy handshake".into()),
            )
            .await;
            return;
        }
    };

    if request.version != DESCRIPTOR_VERSION
        || !constant_time_eq(request.token.as_bytes(), expected_token.as_bytes())
    {
        let _ = write_ipc_response(
            &mut stream,
            false,
            Some("SSH proxy IPC authentication failed".into()),
        )
        .await;
        return;
    }

    if request.port != TARGET_SSH_PORT {
        let _ = write_ipc_response(
            &mut stream,
            false,
            Some(format!(
                "AIXNN MagicDNS SSH only supports port {TARGET_SSH_PORT} (got {})",
                request.port
            )),
        )
        .await;
        return;
    }

    let suffix = (suffix_provider)();
    let target = match parse_magic_dns_target(&request.host, &suffix) {
        Ok(target) => target,
        Err(error) => {
            let _ = write_ipc_response(&mut stream, false, Some(error)).await;
            return;
        }
    };

    let (status_tx, mut status_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let status_cb: StatusCallback = Arc::new(move |message: &str| {
        let _ = status_tx.send(message.to_owned());
    });
    let connect_fut = (connector)(target, status_cb);
    tokio::pin!(connect_fut);
    let mut tunnel = loop {
        tokio::select! {
            biased;
            _ = wait_for_true(stop) => return,
            _ = wait_for_tcp_eof(&stream) => return,
            Some(message) = status_rx.recv() => {
                if write_ipc_pending(&mut stream, message).await.is_err() {
                    return;
                }
            }
            outcome = &mut connect_fut => {
                // 在写出最终结果前排空已入队的状态帧，确保快速完成时也不会丢失已发出的等待提示。
                while let Ok(message) = status_rx.try_recv() {
                    if write_ipc_pending(&mut stream, message).await.is_err() {
                        return;
                    }
                }
                match outcome {
                    Ok(tunnel) => break tunnel,
                    Err(error) => {
                        let _ = write_ipc_response(&mut stream, false, Some(error)).await;
                        return;
                    }
                }
            }
        }
    };

    if write_ipc_response(&mut stream, true, None).await.is_err() {
        tunnel.close().await;
        return;
    }

    tokio::select! {
        biased;
        _ = wait_for_true(stop) => {}
        _ = tokio::io::copy_bidirectional(&mut stream, &mut tunnel.duplex) => {}
    }
    tunnel.close().await;
}

/// Entrypoint invoked by OpenSSH `ProxyCommand "<exe>" ssh-proxy %h %p`.
pub fn run_ssh_proxy(args: &[String]) -> Result<(), String> {
    let dir = descriptor_dir()?;
    run_ssh_proxy_with_dir(&dir, args)
}

fn run_ssh_proxy_with_dir(dir: &Path, args: &[String]) -> Result<(), String> {
    if args.len() != 2 {
        return Err("Usage: aixnn ssh-proxy <host> <port>".into());
    }
    let host = args[0].trim();
    let port: u16 = args[1]
        .trim()
        .parse()
        .map_err(|_| format!("Invalid target port '{}'", args[1]))?;

    let descriptor_path = dir.join("proxy.json");
    let raw = fs::read_to_string(&descriptor_path).map_err(|_| {
        "aixnn is not running; start aixnn and sign in before running ssh".to_owned()
    })?;
    let descriptor: ProxyDescriptor = serde_json::from_str(&raw)
        .map_err(|_| "aixnn SSH proxy descriptor is invalid; restart aixnn".to_owned())?;
    if descriptor.version != DESCRIPTOR_VERSION {
        return Err("Unsupported aixnn SSH proxy descriptor version".into());
    }

    let mut stream = StdTcpStream::connect(("127.0.0.1", descriptor.port)).map_err(|_| {
        "aixnn SSH proxy is unreachable; ensure aixnn is running".to_owned()
    })?;
    let _ = stream.set_nodelay(true);
    // 覆盖主设备最长 10 分钟（600s）审批等待与后续隧道建立时间，防止 30 秒硬超时误杀审批流程。
    let _ = stream.set_read_timeout(Some(Duration::from_secs(630)));

    let handshake = ProxyHandshakeRequest {
        version: DESCRIPTOR_VERSION,
        token: descriptor.token,
        host: host.to_owned(),
        port,
    };
    let mut request_line = serde_json::to_vec(&handshake)
        .map_err(|error| format!("Failed to encode SSH proxy handshake: {error}"))?;
    request_line.push(b'\n');
    stream
        .write_all(&request_line)
        .and_then(|_| stream.flush())
        .map_err(|error| format!("Failed to send SSH proxy handshake: {error}"))?;

    let response = {
        let mut reader = BufReader::new(&mut stream);
        loop {
            let mut response_line = String::new();
            let read = reader
                .read_line(&mut response_line)
                .map_err(|error| format!("Failed waiting for aixnn SSH tunnel: {error}"))?;
            if read == 0 {
                return Err("aixnn SSH proxy closed the connection before opening tunnel".into());
            }
            let parsed: ProxyHandshakeResponse =
                serde_json::from_str(response_line.trim_end())
                    .map_err(|_| "Invalid SSH proxy handshake response from aixnn".to_owned())?;
            if parsed.pending {
                eprintln!(
                    "aixnn: {}",
                    parsed
                        .error
                        .as_deref()
                        .unwrap_or("Waiting for device approval...")
                );
                continue;
            }
            break parsed;
        }
    };
    let _ = stream.set_read_timeout(None);

    if !response.ok {
        return Err(response
            .error
            .unwrap_or_else(|| "aixnn denied or failed to open SSH tunnel".into()));
    }

    relay_stdio_over_tcp(stream)
}

fn relay_stdio_over_tcp(stream: StdTcpStream) -> Result<(), String> {
    let mut tcp_read = stream
        .try_clone()
        .map_err(|error| format!("Failed to clone SSH proxy socket: {error}"))?;
    let mut tcp_write = stream;

    let stdin_thread = thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = [0u8; RELAY_CHUNK_BYTES];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => {
                    let _ = tcp_write.shutdown(Shutdown::Write);
                    break;
                }
                Ok(n) => {
                    if tcp_write.write_all(&buf[..n]).is_err() || tcp_write.flush().is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut stdout = std::io::stdout().lock();
    let mut buf = [0u8; RELAY_CHUNK_BYTES];
    loop {
        match tcp_read.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if stdout.write_all(&buf[..n]).is_err() || stdout.flush().is_err() {
                    break;
                }
            }
        }
    }
    let _ = tcp_read.shutdown(Shutdown::Both);
    let _ = stdin_thread.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aixnn-ssh-proxy-{name}-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn managed_ssh_config_is_idempotent_and_preserves_user_entries() {
        let dir = temp_dir("config");
        let ssh_dir = dir.join(".ssh");
        fs::create_dir_all(&ssh_dir).unwrap();
        let config_path = ssh_dir.join("config");
        fs::write(
            &config_path,
            "Host test-pc\n    HostName 192.168.1.20\n    User example\n",
        )
        .unwrap();

        let exe = Path::new(r"\\?\C:\Users\Example\AppData\Local\aixnn\aixnn.exe");
        let path1 = sync_managed_ssh_config_at(&ssh_dir, exe, Some("https://aixnn.com/")).unwrap();
        let first = fs::read_to_string(&path1).unwrap();
        assert!(first.contains("Host test-pc\n    HostName 192.168.1.20"));
        assert!(first.contains("Host *.aixnn.com"));
        assert!(!first.contains(r"\\?\"));
        assert!(first.contains("ProxyCommand \"C:\\Users\\Example\\AppData\\Local\\aixnn\\aixnn.exe\" ssh-proxy %h %p"));

        // Second sync with same inputs must not duplicate or alter content.
        sync_managed_ssh_config_at(&ssh_dir, exe, Some("https://aixnn.com/")).unwrap();
        assert_eq!(fs::read_to_string(&config_path).unwrap(), first);

        // Changing control plane updates only the managed block.
        sync_managed_ssh_config_at(&ssh_dir, exe, Some("https://lab.example.test:8443/"))
            .unwrap();
        let updated = fs::read_to_string(&config_path).unwrap();
        assert!(updated.contains("Host test-pc\n    HostName 192.168.1.20"));
        assert!(updated.contains("Host *.lab.example.test"));
        assert!(!updated.contains("Host *.aixnn.com"));
        assert_eq!(updated.matches(BEGIN_MARKER).count(), 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn magic_dns_device_id_parsing_rejects_invalid_hosts() {
        assert_eq!(
            parse_magic_dns_device_id("000954162703.aixnn.com", "aixnn.com").unwrap(),
            "000954162703"
        );
        assert_eq!(
            parse_magic_dns_device_id("123456789012.AIXNN.COM.", "aixnn.com").unwrap(),
            "123456789012"
        );
        assert!(parse_magic_dns_device_id("954162703.aixnn.com", "aixnn.com").is_err());
        assert!(parse_magic_dns_device_id("AX-abc123.AIXNN.COM.", "aixnn.com").is_err());
        assert!(parse_magic_dns_device_id("ax-535aa756b658c213c54f5ea3.aixnn.com", "aixnn.com").is_err());
        assert!(parse_magic_dns_device_id("aixnn.com", "aixnn.com").is_err());
        assert!(parse_magic_dns_device_id("a.b.aixnn.com", "aixnn.com").is_err());
        assert!(parse_magic_dns_device_id("000954162703.other.com", "aixnn.com").is_err());
        assert!(parse_magic_dns_device_id("-bad.aixnn.com", "aixnn.com").is_err());

        let token = "AbCdEf1234567890abcdef1234567890";
        assert_eq!(
            parse_magic_dns_target(&format!("mdns-{token}.aixnn.com"), "aixnn.com").unwrap(),
            MagicDnsTarget::SshToken(token.to_ascii_lowercase())
        );
        assert_eq!(
            parse_magic_dns_target(&format!("mdns_{token}.aixnn.com"), "aixnn.com").unwrap(),
            MagicDnsTarget::SshToken(token.to_ascii_lowercase())
        );
        assert!(parse_magic_dns_target("mdns-short.aixnn.com", "aixnn.com").is_err());
        assert!(parse_magic_dns_target("mdns-bad$token0123456789.aixnn.com", "aixnn.com").is_err());
    }

    #[tokio::test]
    async fn ipc_server_rejects_bad_token_and_relays_valid_connection() {
        let dir = temp_dir("ipc");
        let suffix: SuffixProvider = Arc::new(|| "aixnn.com".into());
        let torn_down = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let torn_down_flag = torn_down.clone();

        let connector: TunnelConnector = Arc::new(move |target, on_status| {
            let flag = torn_down_flag.clone();
            Box::pin(async move {
                assert_eq!(target, MagicDnsTarget::DeviceId("000954162703".into()));
                on_status("Waiting for primary device approval...");
                let (client_duplex, mut server_duplex) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut buf = [0u8; 5];
                    server_duplex.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"hello");
                    server_duplex.write_all(b"world").await.unwrap();
                    server_duplex.shutdown().await.unwrap();
                });
                Ok(SshCtunTunnel::new(client_duplex, move || {
                    Box::pin(async move {
                        flag.store(true, std::sync::atomic::Ordering::Release);
                    })
                }))
            })
        });

        let mut server = SshProxyIpcServer::start_in(&dir, suffix, connector)
            .await
            .expect("start ipc");
        let desc: ProxyDescriptor =
            serde_json::from_slice(&fs::read(dir.join("proxy.json")).unwrap()).unwrap();

        // 1. Bad token must be rejected.
        let mut bad_sock = TcpStream::connect(("127.0.0.1", desc.port)).await.unwrap();
        let bad_req = serde_json::to_string(&ProxyHandshakeRequest {
            version: 1,
            token: "wrong-token".into(),
            host: "000954162703.aixnn.com".into(),
            port: 12222,
        })
        .unwrap();
        bad_sock
            .write_all(format!("{bad_req}\n").as_bytes())
            .await
            .unwrap();
        let mut bad_resp = String::new();
        TokioBufReader::new(bad_sock)
            .read_line(&mut bad_resp)
            .await
            .unwrap();
        let parsed_bad: ProxyHandshakeResponse = serde_json::from_str(bad_resp.trim()).unwrap();
        assert!(!parsed_bad.ok);

        // 2. Valid token must relay bytes and run teardown on close.
        let mut good_sock = TcpStream::connect(("127.0.0.1", desc.port)).await.unwrap();
        let good_req = serde_json::to_string(&ProxyHandshakeRequest {
            version: 1,
            token: desc.token,
            host: "000954162703.aixnn.com".into(),
            port: 12222,
        })
        .unwrap();
        good_sock
            .write_all(format!("{good_req}\n").as_bytes())
            .await
            .unwrap();
        let mut reader = TokioBufReader::new(good_sock);
        let mut first_resp = String::new();
        reader.read_line(&mut first_resp).await.unwrap();
        let parsed_pending: ProxyHandshakeResponse =
            serde_json::from_str(first_resp.trim()).unwrap();
        assert!(!parsed_pending.ok && parsed_pending.pending);
        assert_eq!(
            parsed_pending.error.as_deref(),
            Some("Waiting for primary device approval...")
        );
        let mut ok_resp = String::new();
        reader.read_line(&mut ok_resp).await.unwrap();
        let parsed_ok: ProxyHandshakeResponse = serde_json::from_str(ok_resp.trim()).unwrap();
        assert!(parsed_ok.ok && !parsed_ok.pending);

        let mut sock = reader.into_inner();
        sock.write_all(b"hello").await.unwrap();
        sock.shutdown().await.unwrap();
        let mut reply = Vec::new();
        sock.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"world");

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(torn_down.load(std::sync::atomic::Ordering::Acquire));

        server.stop().await;
        assert!(!dir.join("proxy.json").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn ipc_server_cancels_pending_connector_when_client_disconnects() {
        let dir = temp_dir("ipc-cancel");
        let suffix: SuffixProvider = Arc::new(|| "aixnn.com".into());
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel::<()>();
        let dropped_slot = Arc::new(std::sync::Mutex::new(Some(dropped_tx)));

        struct DropSignal(Arc<std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(tx) = self.0.lock().unwrap().take() {
                    let _ = tx.send(());
                }
            }
        }

        let connector: TunnelConnector = Arc::new(move |_target, _on_status| {
            let signal = DropSignal(dropped_slot.clone());
            Box::pin(async move {
                let _guard = signal;
                std::future::pending::<Result<SshCtunTunnel, String>>().await
            })
        });

        let mut server = SshProxyIpcServer::start_in(&dir, suffix, connector)
            .await
            .expect("start ipc");
        let desc: ProxyDescriptor =
            serde_json::from_slice(&fs::read(dir.join("proxy.json")).unwrap()).unwrap();

        let mut sock = TcpStream::connect(("127.0.0.1", desc.port)).await.unwrap();
        let req = serde_json::to_string(&ProxyHandshakeRequest {
            version: 1,
            token: desc.token,
            host: "000954162703.aixnn.com".into(),
            port: 12222,
        })
        .unwrap();
        sock.write_all(format!("{req}\n").as_bytes()).await.unwrap();
        sock.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        drop(sock);

        timeout(Duration::from_secs(2), dropped_rx)
            .await
            .expect("pending connector must be cancelled when client disconnects")
            .unwrap();

        server.stop().await;
        let _ = fs::remove_dir_all(dir);
    }
}
