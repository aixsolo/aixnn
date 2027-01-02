//! Built-in Rust SSH server (`russh`) serving both CTUN-authorized sessions
//! and direct LAN public-key connections on port 12222.
//!
//! Security boundaries:
//! - `AuthContext::CtunAuthorized` is used ONLY after CTUN mutually-pinned QUIC,
//!   control-plane grant verification, and `permissions.ssh` consent checks.
//!   It accepts `none` and `publickey` authentication (never password) so
//!   `ssh <device>.aixnn.com -p 12222` succeeds regardless of local OS user.
//! - `AuthContext::DirectLan` binds `0.0.0.0:12222`, unconditionally rejects
//!   `none` and `password`, and verifies `publickey` against authorized keys
//!   from `~/.ssh/authorized_keys`, Windows `administrators_authorized_keys`,
//!   and active (non-revoked, non-expired) AIXNN managed SSH keys.

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use russh::{
    keys::{
        ssh_key::{private::Ed25519Keypair, LineEnding},
        PrivateKey, PublicKey,
    },
    server::{self, Auth, ChannelOpenHandle, Config, Handle, Msg, Session, VerifiedPublicKey},
    Channel, ChannelId, Disconnect, MethodKind, MethodSet, Pty,
};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc as std_mpsc, Arc, Mutex,
    },
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::TcpListener,
    sync::{mpsc, watch, Semaphore},
};

/// Fixed port reserved for AIXNN's built-in SSH server.
pub const EMBEDDED_SSH_PORT: u16 = 12222;

const HOST_KEY_FILE: &str = "embedded-sshd-host-ed25519.key";
const MAX_LAN_SESSIONS: usize = 16;
const PTY_INPUT_CAPACITY: usize = 256;
const EXEC_STDIN_CAPACITY: usize = 128;
const IO_CHUNK_BYTES: usize = 16 * 1024;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Authentication regime for an incoming SSH session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthContext {
    /// Stream arrived inside a grant-bound CTUN session with `ssh` permission.
    CtunAuthorized,
    /// Direct TCP connection to `:12222`; requires matching authorized public key.
    DirectLan,
}

pub type AuthorizedKeysProvider = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

/// Built-in SSH daemon shared between `DirectOfferAgent` (CTUN) and LAN port 12222.
pub struct EmbeddedSshServer {
    host_key: PrivateKey,
    authorized_keys: AuthorizedKeysProvider,
}

impl Default for EmbeddedSshServer {
    fn default() -> Self {
        Self::new_ephemeral(Arc::new(Vec::new))
    }
}

impl EmbeddedSshServer {
    /// Loads or generates the persistent Ed25519 host key inside `app_data_dir`.
    pub fn new(
        app_data_dir: &Path,
        authorized_keys: AuthorizedKeysProvider,
    ) -> Result<Self, String> {
        let key_path = app_data_dir.join(HOST_KEY_FILE);
        let host_key = load_or_create_host_key(&key_path)?;
        Ok(Self {
            host_key,
            authorized_keys,
        })
    }

    /// Creates an in-memory host key for tests or fallback agent construction.
    pub fn new_ephemeral(authorized_keys: AuthorizedKeysProvider) -> Self {
        Self {
            host_key: generate_ed25519_host_key().expect("OS entropy for ephemeral host key"),
            authorized_keys,
        }
    }

    /// Serves one CTUN-tunneled SSH session until EOF, error, or live revocation.
    /// When `allowed_username` is `Some(user)`, only that `@username` is admitted.
    pub async fn serve_ctun_stream(
        &self,
        stream: DuplexStream,
        allowed_username: Option<String>,
        mut cancel: watch::Receiver<bool>,
    ) {
        if *cancel.borrow() {
            return;
        }
        let config = self.build_config(AuthContext::CtunAuthorized);
        let handler = SshSessionHandler::new(
            AuthContext::CtunAuthorized,
            self.authorized_keys.clone(),
            allowed_username,
        );
        let mut running = match server::run_stream(config, stream, handler).await {
            Ok(running) => running,
            Err(_) => return,
        };
        let handle = running.handle();
        tokio::select! {
            biased;
            _ = &mut running => {}
            _ = wait_for_true(&mut cancel) => {
                let _ = handle
                    .disconnect(
                        Disconnect::ByApplication,
                        "SSH authorization revoked".into(),
                        "en".into(),
                    )
                    .await;
                let _ = tokio::time::timeout(Duration::from_secs(2), running).await;
            }
        }
    }

    /// Binds `0.0.0.0:12222` and accepts public-key-authenticated LAN SSH connections.
    /// Failure to bind (e.g. port already occupied) logs and exits without crashing the app.
    pub async fn run_lan_listener(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let listener = match TcpListener::bind(("0.0.0.0", EMBEDDED_SSH_PORT)).await {
            Ok(listener) => listener,
            Err(error) => {
                eprintln!(
                    "aixnn embedded sshd could not bind 0.0.0.0:{EMBEDDED_SSH_PORT}: {error}"
                );
                return;
            }
        };
        let permits = Arc::new(Semaphore::new(MAX_LAN_SESSIONS));
        loop {
            let accept = tokio::select! {
                biased;
                _ = wait_for_true(&mut stop) => break,
                res = listener.accept() => res,
            };
            let (stream, _) = match accept {
                Ok(accepted) => accepted,
                Err(_) => continue,
            };
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let server = self.clone();
            let mut conn_stop = stop.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let config = server.build_config(AuthContext::DirectLan);
                let handler = SshSessionHandler::new(
                    AuthContext::DirectLan,
                    server.authorized_keys.clone(),
                    None,
                );
                let Ok(mut running) = server::run_stream(config, stream, handler).await else {
                    return;
                };
                let handle = running.handle();
                tokio::select! {
                    biased;
                    _ = &mut running => {}
                    _ = wait_for_true(&mut conn_stop) => {
                        let _ = handle
                            .disconnect(
                                Disconnect::ByApplication,
                                "Server shutting down".into(),
                                "en".into(),
                            )
                            .await;
                        let _ = tokio::time::timeout(Duration::from_secs(2), running).await;
                    }
                }
            });
        }
    }

    fn build_config(&self, context: AuthContext) -> Arc<Config> {
        let methods = match context {
            AuthContext::CtunAuthorized => {
                MethodSet::from(&[MethodKind::None, MethodKind::PublicKey][..])
            }
            AuthContext::DirectLan => MethodSet::from(&[MethodKind::PublicKey][..]),
        };
        let mut config = Config::default();
        config.server_id = russh::SshId::Standard("SSH-2.0-aixnn_sshd".into());
        config.methods = methods;
        config.auth_rejection_time = Duration::from_millis(200);
        config.auth_rejection_time_initial = Some(Duration::from_millis(50));
        config.keys.push(self.host_key.clone());
        config.inactivity_timeout = Some(Duration::from_secs(3600));
        config.keepalive_interval = Some(Duration::from_secs(15));
        config.keepalive_max = 3;
        config.nodelay = true;
        Arc::new(config)
    }
}

async fn wait_for_true(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn generate_ed25519_host_key() -> Result<PrivateKey, String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| "OS entropy unavailable for SSH host key".to_owned())?;
    let keypair = Ed25519Keypair::from_seed(&seed);
    Ok(PrivateKey::from(keypair))
}

fn load_or_create_host_key(path: &Path) -> Result<PrivateKey, String> {
    if let Ok(contents) = fs::read_to_string(path) {
        if let Ok(parsed) = PrivateKey::from_openssh(&contents) {
            return Ok(parsed);
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("Failed to create SSH host key directory: {error}"))?;
    }
    let key = generate_ed25519_host_key()?;
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|error| format!("Failed to encode SSH host key: {error}"))?;
    write_private_key_file(path, pem.as_bytes())?;
    Ok(key)
}

fn write_private_key_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("key.tmp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|error| format!("Failed to create SSH host key file: {error}"))?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|error| format!("Failed to write SSH host key file: {error}"))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp, bytes)
            .map_err(|error| format!("Failed to write SSH host key file: {error}"))?;
    }
    fs::rename(&tmp, path)
        .map_err(|error| format!("Failed to install SSH host key file: {error}"))?;
    Ok(())
}

/// Loads all currently authorized public keys from user/system OpenSSH files and
/// active AIXNN managed SSH keys. Loaded dynamically per auth so revocations apply immediately.
fn load_authorized_public_keys(provider: &AuthorizedKeysProvider) -> Vec<PublicKey> {
    let mut keys = Vec::new();
    let mut parse_lines = |content: &str| {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Ok(parsed) = PublicKey::from_openssh(trimmed) {
                keys.push(parsed);
            }
        }
    };

    for entry in (provider)() {
        parse_lines(&entry);
    }

    for path in authorized_keys_paths() {
        if let Ok(content) = fs::read_to_string(path) {
            parse_lines(&content);
        }
    }
    keys
}

fn authorized_keys_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(home) = user_home_dir() {
        paths.push(home.join(".ssh").join("authorized_keys"));
    }
    #[cfg(windows)]
    {
        let program_data = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        paths.push(program_data.join("ssh").join("administrators_authorized_keys"));
    }
    paths
}

fn user_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|dir| dir.is_dir())
            .or_else(crate::shared_files::mobile_default_home)
    }
    #[cfg(not(any(windows, target_os = "android", target_os = "ios")))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

/// Resolves the shell executable for Unix/Android PTY and `exec` channels.
/// Android does not always expose `/bin/sh` or `$SHELL` inside app sandboxes, so
/// `/system/bin/sh` is preferred when present.
#[cfg(not(any(windows, target_os = "ios")))]
fn unix_shell_program() -> String {
    if let Ok(shell) = std::env::var("SHELL") {
        let p = Path::new(&shell);
        if p.is_absolute() && p.exists() {
            return shell;
        }
    }
    #[cfg(target_os = "android")]
    if Path::new("/system/bin/sh").exists() {
        return "/system/bin/sh".into();
    }
    "/bin/sh".into()
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
type PlatformMasterPty = Box<dyn MasterPty + Send>;
#[cfg(target_os = "android")]
type PlatformMasterPty = crate::android_pty::AndroidPtyMaster;
#[cfg(target_os = "ios")]
type PlatformMasterPty = ();

#[cfg(not(any(target_os = "android", target_os = "ios")))]
type PlatformChild = Box<dyn portable_pty::Child + Send + Sync>;
#[cfg(target_os = "android")]
type PlatformChild = std::process::Child;
#[cfg(target_os = "ios")]
type PlatformChild = ();

fn resize_platform_pty(pty: &PlatformMasterPty, cols: u16, rows: u16) {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let _ = pty.resize(PtySize {
        rows: rows.clamp(2, 500),
        cols: cols.clamp(2, 500),
        pixel_width: 0,
        pixel_height: 0,
    });
    #[cfg(target_os = "android")]
    let _ = pty.resize(cols, rows);
    #[cfg(target_os = "ios")]
    let _ = (pty, cols, rows);
}

fn is_key_authorized(offered: &PublicKey, provider: &AuthorizedKeysProvider) -> bool {
    let authorized = load_authorized_public_keys(provider);
    authorized
        .iter()
        .any(|candidate| candidate.key_data() == offered.key_data())
}

fn is_safe_env_var(name: &str) -> bool {
    name == "TERM"
        || name == "LANG"
        || name == "COLORTERM"
        || name.starts_with("LC_")
}

struct PtyRequestSpec {
    term: String,
    cols: u16,
    rows: u16,
}

impl Default for PtyRequestSpec {
    fn default() -> Self {
        Self {
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
        }
    }
}

enum ChannelRuntime {
    Pty {
        master: Arc<Mutex<Option<PlatformMasterPty>>>,
        input_tx: std_mpsc::SyncSender<Vec<u8>>,
        stopped: Arc<AtomicBool>,
    },
    Exec {
        stdin_tx: Option<mpsc::Sender<Vec<u8>>>,
        cancel_tx: watch::Sender<bool>,
    },
}

struct ChannelState {
    pty: Option<PtyRequestSpec>,
    env: HashMap<String, String>,
    runtime: Option<ChannelRuntime>,
}

impl ChannelState {
    fn new() -> Self {
        Self {
            pty: None,
            env: HashMap::new(),
            runtime: None,
        }
    }

    fn terminate(&mut self) {
        match self.runtime.take() {
            Some(ChannelRuntime::Pty {
                master, stopped, ..
            }) => {
                stopped.store(true, Ordering::Release);
                if let Ok(mut guard) = master.lock() {
                    guard.take();
                }
            }
            Some(ChannelRuntime::Exec {
                mut stdin_tx,
                cancel_tx,
            }) => {
                stdin_tx.take();
                let _ = cancel_tx.send(true);
            }
            None => {}
        }
    }
}

struct SshSessionHandler {
    context: AuthContext,
    authorized_keys: AuthorizedKeysProvider,
    allowed_username: Option<String>,
    channels: HashMap<ChannelId, ChannelState>,
}

impl SshSessionHandler {
    fn new(
        context: AuthContext,
        authorized_keys: AuthorizedKeysProvider,
        allowed_username: Option<String>,
    ) -> Self {
        Self {
            context,
            authorized_keys,
            allowed_username,
            channels: HashMap::new(),
        }
    }

    /// Checks whether the client-supplied `@username` matches the token policy (if restricted).
    fn username_permitted(&self, user: &str) -> bool {
        self.allowed_username
            .as_deref()
            .is_none_or(|expected| user == expected)
    }

    fn publickey_only_rejection() -> Auth {
        Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(&[MethodKind::PublicKey][..])),
            partial_success: false,
        }
    }
}

impl Drop for SshSessionHandler {
    fn drop(&mut self) {
        for (_, mut channel) in self.channels.drain() {
            channel.terminate();
        }
    }
}

impl server::Handler for SshSessionHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        match self.context {
            AuthContext::CtunAuthorized => {
                if self.username_permitted(user) {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
            AuthContext::DirectLan => Ok(Self::publickey_only_rejection()),
        }
    }

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        match self.context {
            AuthContext::CtunAuthorized => Ok(Auth::reject()),
            AuthContext::DirectLan => Ok(Self::publickey_only_rejection()),
        }
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        match self.context {
            AuthContext::CtunAuthorized => {
                if self.username_permitted(user) {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
            AuthContext::DirectLan => {
                if is_key_authorized(offer.public_key, &self.authorized_keys) {
                    Ok(Auth::Accept)
                } else {
                    Ok(Self::publickey_only_rejection())
                }
            }
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        match self.context {
            AuthContext::CtunAuthorized => {
                if self.username_permitted(user) {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
            AuthContext::DirectLan => {
                if is_key_authorized(key.public_key, &self.authorized_keys) {
                    Ok(Auth::Accept)
                } else {
                    Ok(Self::publickey_only_rejection())
                }
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let id = channel.id();
        reply.accept().await;
        self.channels.insert(id, ChannelState::new());
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(state) = self.channels.get_mut(&channel) {
            state.pty = Some(PtyRequestSpec {
                term: if term.is_empty() {
                    "xterm-256color".into()
                } else {
                    term.to_owned()
                },
                cols: col_width.clamp(2, 500) as u16,
                rows: row_height.clamp(2, 500) as u16,
            });
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(state) = self.channels.get_mut(&channel) {
            if is_safe_env_var(variable_name) && variable_value.len() <= 256 {
                state
                    .env
                    .insert(variable_name.to_owned(), variable_value.to_owned());
                session.channel_success(channel)?;
            } else {
                session.channel_failure(channel)?;
            }
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(state) = self.channels.get_mut(&channel) {
            let cols = col_width.clamp(2, 500) as u16;
            let rows = row_height.clamp(2, 500) as u16;
            if let Some(ChannelRuntime::Pty { master, .. }) = &state.runtime {
                if let Ok(guard) = master.lock() {
                    if let Some(pty) = guard.as_ref() {
                        resize_platform_pty(pty, cols, rows);
                    }
                }
            } else if let Some(spec) = state.pty.as_mut() {
                spec.cols = cols;
                spec.rows = rows;
            }
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(state) = self.channels.get_mut(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if state.runtime.is_some() {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let spec = state.pty.take().unwrap_or_default();
        let env = state.env.clone();
        let handle = session.handle();
        match spawn_pty_process(channel, handle, spec, env, None) {
            Ok(runtime) => {
                state.runtime = Some(runtime);
                session.channel_success(channel)?;
            }
            Err(_) => {
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(state) = self.channels.get_mut(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if state.runtime.is_some() {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let Ok(command) = std::str::from_utf8(data) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let env = state.env.clone();
        let handle = session.handle();
        if let Some(spec) = state.pty.take() {
            match spawn_pty_process(channel, handle, spec, env, Some(command.to_owned())) {
                Ok(runtime) => {
                    state.runtime = Some(runtime);
                    session.channel_success(channel)?;
                }
                Err(_) => {
                    session.channel_failure(channel)?;
                }
            }
        } else {
            match spawn_exec_process(channel, handle, env, command.to_owned()) {
                Ok(runtime) => {
                    state.runtime = Some(runtime);
                    session.channel_success(channel)?;
                }
                Err(_) => {
                    session.channel_failure(channel)?;
                }
            }
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(state) = self.channels.get_mut(&channel) {
            match &state.runtime {
                Some(ChannelRuntime::Pty { input_tx, .. }) => {
                    let _ = input_tx.try_send(data.to_vec());
                }
                Some(ChannelRuntime::Exec {
                    stdin_tx: Some(tx), ..
                }) => {
                    let _ = tx.try_send(data.to_vec());
                }
                _ => {}
            }
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(state) = self.channels.get_mut(&channel) {
            if let Some(ChannelRuntime::Exec { stdin_tx, .. }) = &mut state.runtime {
                // Dropping stdin sender closes the child process stdin pipe cleanly.
                stdin_tx.take();
            }
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(mut state) = self.channels.remove(&channel) {
            state.terminate();
        }
        Ok(())
    }
}

/// Shared handle to a spawned local interactive shell PTY, reused by both
/// `EmbeddedSshServer` and `webssh_agent`.
pub(crate) struct LocalPtyHandle {
    pub master: Arc<Mutex<Option<PlatformMasterPty>>>,
    pub input_tx: std_mpsc::SyncSender<Vec<u8>>,
    pub output_rx: mpsc::Receiver<Vec<u8>>,
    pub stopped: Arc<AtomicBool>,
    child: PlatformChild,
}

impl LocalPtyHandle {
    /// Resizes the active PTY window while guarding against out-of-range dimensions.
    pub(crate) fn resize(&self, cols: u16, rows: u16) {
        if let Ok(guard) = self.master.lock() {
            if let Some(pty) = guard.as_ref() {
                resize_platform_pty(pty, cols, rows);
            }
        }
    }

    /// Terminates the PTY child if stopped early, waits for exit status, and releases master fd.
    pub(crate) async fn wait_and_cleanup(mut self) -> u32 {
        let stopped = self.stopped.clone();
        let master = self.master.clone();
        tokio::task::spawn_blocking(move || {
            #[cfg(not(target_os = "ios"))]
            let code = {
                if stopped.load(Ordering::Acquire) {
                    let _ = self.child.kill();
                }
                #[cfg(not(target_os = "android"))]
                {
                    self.child
                        .wait()
                        .map(|status| status.exit_code())
                        .unwrap_or(1)
                }
                #[cfg(target_os = "android")]
                {
                    self.child
                        .wait()
                        .ok()
                        .and_then(|status| status.code())
                        .map(|c| c as u32)
                        .unwrap_or(1)
                }
            };
            #[cfg(target_os = "ios")]
            let code = {
                let _ = (&stopped, &mut self.child);
                126
            };
            if let Ok(mut guard) = master.lock() {
                guard.take();
            }
            code
        })
        .await
        .unwrap_or(1)
    }

    pub(crate) fn terminate(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Ok(mut guard) = self.master.lock() {
            guard.take();
        }
    }
}

/// Spawns the default OS shell inside a local PTY with `xterm-256color`.
pub(crate) fn spawn_local_pty_shell(cols: u16, rows: u16) -> Result<LocalPtyHandle, String> {
    spawn_local_pty(cols, rows, "xterm-256color", &HashMap::new(), None)
}

/// Allocates a PTY and spawns either an interactive login shell or a command.
pub(crate) fn spawn_local_pty(
    cols: u16,
    rows: u16,
    term: &str,
    env: &HashMap<String, String>,
    exec_command: Option<&str>,
) -> Result<LocalPtyHandle, String> {
    #[cfg(target_os = "ios")]
    {
        let _ = (cols, rows, term, env, exec_command);
        // iOS 应用沙箱禁止 fork/exec 本地 shell，诚实返回受限提示
        return Err("Local PTY shell is restricted by the iOS sandbox".into());
    }
    #[cfg(not(target_os = "ios"))]
    {
    #[cfg(target_os = "android")]
    let (raw_master, mut reader, mut writer, child) = {
        let shell = unix_shell_program();
        let mut child_env = env.clone();
        child_env.insert("TERM".into(), term.to_owned());
        let home = user_home_dir();
        if std::env::var_os("HOME").is_none() {
            if let Some(ref home_dir) = home {
                child_env.insert("HOME".into(), home_dir.to_string_lossy().into_owned());
            }
        }
        let args: Vec<&str> = match exec_command {
            Some(cmd) => vec!["-c", cmd],
            None => Vec::new(),
        };
        let (master, child) =
            crate::android_pty::open_pty_and_spawn(&shell, &args, home.as_deref(), &child_env, cols, rows)?;
        let reader = master.try_clone_file()?;
        let writer = master.try_clone_file()?;
        (master, reader, writer, child)
    };

    #[cfg(not(target_os = "android"))]
    let (raw_master, mut reader, mut writer, child) = {
        let pair = native_pty_system()
            .openpty(PtySize {
                rows: rows.clamp(2, 500),
                cols: cols.clamp(2, 500),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|error| format!("Failed to allocate PTY: {error}"))?;

        let spawn_with_program = |program: &str, args: &[&str]| {
            let mut cmd = CommandBuilder::new(program);
            for arg in args {
                cmd.arg(arg);
            }
            if let Some(home) = user_home_dir().filter(|dir| dir.is_dir()) {
                cmd.cwd(home);
            }
            cmd.env("TERM", term);
            for (key, value) in env {
                cmd.env(key, value);
            }
            pair.slave.spawn_command(cmd)
        };

        #[cfg(windows)]
        let child = {
            let primary = match exec_command {
                Some(cmd) => spawn_with_program("powershell.exe", &["-NoLogo", "-NoProfile", "-Command", cmd]),
                None => spawn_with_program("powershell.exe", &["-NoLogo"]),
            };
            match primary {
                Ok(child) => child,
                Err(_) => match exec_command {
                    Some(cmd) => spawn_with_program("cmd.exe", &["/C", cmd]),
                    None => spawn_with_program("cmd.exe", &[]),
                }
                .map_err(|error| format!("Failed to spawn Windows PTY shell: {error}"))?,
            }
        };

        #[cfg(not(windows))]
        let child = {
            let shell = unix_shell_program();
            match exec_command {
                Some(cmd) => spawn_with_program(&shell, &["-c", cmd]),
                None => spawn_with_program(&shell, &[]),
            }
            .map_err(|error| format!("Failed to spawn Unix PTY shell: {error}"))?
        };

        drop(pair.slave);
        let reader = pair
            .master
            .try_clone_reader()
            .map_err(|error| format!("Failed to clone PTY reader: {error}"))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|error| format!("Failed to acquire PTY writer: {error}"))?;
        (pair.master, reader, writer, child)
    };

    let master = Arc::new(Mutex::new(Some(raw_master)));
    let stopped = Arc::new(AtomicBool::new(false));
    let (input_tx, input_rx) = std_mpsc::sync_channel::<Vec<u8>>(PTY_INPUT_CAPACITY);
    let (output_tx, output_rx) = mpsc::channel::<Vec<u8>>(128);

    // Bridge PTY writer on a dedicated OS thread so blocking writes never stall Tokio.
    let writer_stopped = stopped.clone();
    thread::spawn(move || {
        while let Ok(bytes) = input_rx.recv() {
            if writer_stopped.load(Ordering::Acquire) || writer.write_all(&bytes).is_err() {
                break;
            }
            let _ = writer.flush();
        }
    });

    // Bridge PTY reader on a dedicated OS thread -> async channel.
    let reader_stopped = stopped.clone();
    thread::spawn(move || {
        let mut buf = [0u8; IO_CHUNK_BYTES];
        loop {
            if reader_stopped.load(Ordering::Acquire) {
                break;
            }
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if output_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    Ok(LocalPtyHandle {
        master,
        input_tx,
        output_rx,
        stopped,
        child,
    })
    }
}

#[cfg(target_os = "ios")]
fn spawn_ios_sandbox_notice(
    channel: ChannelId,
    handle: Handle,
    is_pty: bool,
) -> ChannelRuntime {
    let (cancel_tx, _) = watch::channel(false);
    tokio::spawn(async move {
        let msg = if is_pty {
            "Interactive OS shell is restricted by the iOS sandbox; file transfer and outgoing remote control remain available.\r\n"
        } else {
            "Interactive OS shell is restricted by the iOS sandbox; file transfer and outgoing remote control remain available.\n"
        };
        let _ = handle.data(channel, msg.as_bytes().to_vec()).await;
        let _ = handle.exit_status_request(channel, 126).await;
        let _ = handle.eof(channel).await;
        let _ = handle.close(channel).await;
    });
    ChannelRuntime::Exec {
        stdin_tx: None,
        cancel_tx,
    }
}

fn spawn_pty_process(
    channel: ChannelId,
    handle: Handle,
    spec: PtyRequestSpec,
    env: HashMap<String, String>,
    exec_command: Option<String>,
) -> Result<ChannelRuntime, String> {
    #[cfg(target_os = "ios")]
    {
        let _ = (spec, env, exec_command);
        return Ok(spawn_ios_sandbox_notice(channel, handle, true));
    }
    #[cfg(not(target_os = "ios"))]
    {
    let mut pty = spawn_local_pty(
        spec.cols,
        spec.rows,
        &spec.term,
        &env,
        exec_command.as_deref(),
    )?;
    let master = pty.master.clone();
    let input_tx = pty.input_tx.clone();
    let stopped = pty.stopped.clone();
    let mut output_rx = {
        let (_dummy_tx, dummy_rx) = mpsc::channel(1);
        std::mem::replace(&mut pty.output_rx, dummy_rx)
    };

    let stopped_wait = stopped.clone();
    tokio::spawn(async move {
        while let Some(chunk) = output_rx.recv().await {
            if handle.data(channel, chunk).await.is_err() {
                stopped_wait.store(true, Ordering::Release);
                break;
            }
        }
        let exit_code = pty.wait_and_cleanup().await;
        let _ = handle.exit_status_request(channel, exit_code).await;
        let _ = handle.eof(channel).await;
        let _ = handle.close(channel).await;
    });

    Ok(ChannelRuntime::Pty {
        master,
        input_tx,
        stopped,
    })
    }
}

fn spawn_exec_process(
    channel: ChannelId,
    handle: Handle,
    env: HashMap<String, String>,
    command: String,
) -> Result<ChannelRuntime, String> {
    #[cfg(target_os = "ios")]
    {
        let _ = (env, command);
        return Ok(spawn_ios_sandbox_notice(channel, handle, false));
    }
    #[cfg(not(target_os = "ios"))]
    {
    #[cfg(windows)]
    let mut cmd = {
        let mut cmd = tokio::process::Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-Command", &command]);
        // Suppress flashing console windows when launched by GUI-subsystem aixnn.exe.
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let shell = unix_shell_program();
        let mut cmd = tokio::process::Command::new(&shell);
        cmd.args(["-c", &command]);
        cmd
    };

    if let Some(home) = user_home_dir().filter(|dir| dir.is_dir()) {
        cmd.current_dir(&home);
        if std::env::var_os("HOME").is_none() {
            cmd.env("HOME", &home);
        }
    }
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|error| format!("Failed to spawn exec command: {error}"))?;
    let mut child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(EXEC_STDIN_CAPACITY);
    let (cancel_tx, mut cancel_rx) = watch::channel(false);

    tokio::spawn(async move {
        if let Some(mut stdin) = child_stdin.take() {
            let mut cancel = cancel_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_for_true(&mut cancel) => break,
                        chunk = stdin_rx.recv() => match chunk {
                            Some(bytes) => {
                                if stdin.write_all(&bytes).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                }
                let _ = stdin.shutdown().await;
            });
        }

        let stdout_handle = handle.clone();
        let stdout_task = tokio::spawn(async move {
            let Some(mut stdout) = child_stdout else {
                return;
            };
            let mut buf = vec![0u8; IO_CHUNK_BYTES];
            while let Ok(n) = stdout.read(&mut buf).await {
                if n == 0 || stdout_handle.data(channel, buf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
        });

        let stderr_handle = handle.clone();
        let stderr_task = tokio::spawn(async move {
            let Some(mut stderr) = child_stderr else {
                return;
            };
            let mut buf = vec![0u8; IO_CHUNK_BYTES];
            while let Ok(n) = stderr.read(&mut buf).await {
                if n == 0
                    || stderr_handle
                        .extended_data(channel, 1, buf[..n].to_vec())
                        .await
                        .is_err()
                {
                    break;
                }
            }
        });

        let exit_code = tokio::select! {
            biased;
            _ = wait_for_true(&mut cancel_rx) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return;
            }
            status = child.wait() => {
                status.ok().and_then(|s| s.code()).unwrap_or(1) as u32
            }
        };
        let _ = stdout_task.await;
        let _ = stderr_task.await;
        let _ = handle.exit_status_request(channel, exit_code).await;
        let _ = handle.eof(channel).await;
        let _ = handle.close(channel).await;
    });

    Ok(ChannelRuntime::Exec {
        stdin_tx: Some(stdin_tx),
        cancel_tx,
    })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::{
        client,
        keys::{key::PrivateKeyWithHashAlg, PublicKeyOrCertificate},
        ChannelMsg,
    };
    use std::sync::Arc;

    struct TrustAnyServerKey;

    impl client::Handler for TrustAnyServerKey {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _server_public_key: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aixnn-embedded-sshd-{name}-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn persistent_host_key_reloads_with_identical_fingerprint() {
        let dir = temp_dir("host-key");
        let first = EmbeddedSshServer::new(&dir, Arc::new(Vec::new)).expect("create host key");
        let second = EmbeddedSshServer::new(&dir, Arc::new(Vec::new)).expect("reload host key");
        assert_eq!(
            first.host_key.fingerprint(Default::default()),
            second.host_key.fingerprint(Default::default())
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn direct_lan_rejects_none_and_unknown_key_but_accepts_authorized_key() {
        let authorized_key = generate_ed25519_host_key().unwrap();
        let unknown_key = generate_ed25519_host_key().unwrap();
        let authorized_openssh = authorized_key.public_key().to_openssh().unwrap();
        let server = EmbeddedSshServer::new_ephemeral(Arc::new(move || {
            vec![authorized_openssh.clone()]
        }));

        // 1. DirectLan must reject `none` authentication.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let config = server.build_config(AuthContext::DirectLan);
        let handler = SshSessionHandler::new(
            AuthContext::DirectLan,
            server.authorized_keys.clone(),
            None,
        );
        let server_task = tokio::spawn(async move {
            let running = server::run_stream(config, server_io, handler).await.unwrap();
            let _ = running.await;
        });
        let mut client_cfg = client::Config::default();
        client_cfg.inactivity_timeout = Some(Duration::from_secs(5));
        let mut session =
            client::connect_stream(Arc::new(client_cfg), client_io, TrustAnyServerKey)
                .await
                .unwrap();
        assert!(!session.authenticate_none("tester").await.unwrap().success());
        assert!(!session
            .authenticate_publickey(
                "tester",
                PrivateKeyWithHashAlg::new(Arc::new(unknown_key), None)
            )
            .await
            .unwrap()
            .success());
        assert!(session
            .authenticate_publickey(
                "tester",
                PrivateKeyWithHashAlg::new(Arc::new(authorized_key), None)
            )
            .await
            .unwrap()
            .success());
        drop(session);
        server_task.abort();
    }

    #[tokio::test]
    async fn ctun_authorized_accepts_none_and_executes_command() {
        let server = Arc::new(EmbeddedSshServer::new_ephemeral(Arc::new(Vec::new)));
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let server_clone = server.clone();
        let server_task = tokio::spawn(async move {
            server_clone.serve_ctun_stream(server_io, None, cancel_rx).await;
        });

        let client_cfg = Arc::new(client::Config::default());
        let mut session = client::connect_stream(client_cfg, client_io, TrustAnyServerKey)
            .await
            .unwrap();
        assert!(session.authenticate_none("aixnn").await.unwrap().success());

        let mut channel = session.channel_open_session().await.unwrap();
        channel.exec(true, "echo aixnn_ok").await.unwrap();

        let mut stdout = Vec::new();
        let mut exit_status = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status: code } => exit_status = Some(code),
                _ => {}
            }
        }
        assert_eq!(exit_status, Some(0));
        assert!(String::from_utf8_lossy(&stdout).contains("aixnn_ok"));
        drop(session);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    #[tokio::test]
    async fn ctun_authorized_enforces_allowed_username_when_configured() {
        let server = Arc::new(EmbeddedSshServer::new_ephemeral(Arc::new(Vec::new)));
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        // 1. Mismatched username must be rejected.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let s1 = server.clone();
        let c1 = cancel_rx.clone();
        tokio::spawn(async move {
            s1.serve_ctun_stream(server_io, Some("alice".into()), c1)
                .await;
        });
        let mut s_bad = client::connect_stream(
            Arc::new(client::Config::default()),
            client_io,
            TrustAnyServerKey,
        )
        .await
        .unwrap();
        assert!(!s_bad.authenticate_none("bob").await.unwrap().success());
        drop(s_bad);

        // 2. Exact allowed username succeeds.
        let (client_io2, server_io2) = tokio::io::duplex(64 * 1024);
        let s2 = server.clone();
        tokio::spawn(async move {
            s2.serve_ctun_stream(server_io2, Some("alice".into()), cancel_rx)
                .await;
        });
        let mut s_ok = client::connect_stream(
            Arc::new(client::Config::default()),
            client_io2,
            TrustAnyServerKey,
        )
        .await
        .unwrap();
        assert!(s_ok.authenticate_none("alice").await.unwrap().success());
    }
}
