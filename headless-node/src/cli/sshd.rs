//! Built-in Rust SSH server (`russh`) for the headless CLI server.
//!
//! Serves both grant-bound CTUN SSH tunnels (`AuthContext::CtunAuthorized`)
//! and optional LAN public-key SSH connections (`AuthContext::DirectLan`).

use crate::cli::state::HOST_KEY_FILE;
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

pub const DEFAULT_LAN_SSH_PORT: u16 = 12222;
const MAX_LAN_SESSIONS: usize = 16;
const PTY_INPUT_CAPACITY: usize = 256;
const EXEC_STDIN_CAPACITY: usize = 128;
const IO_CHUNK_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthContext {
    CtunAuthorized,
    DirectLan,
}

pub type AuthorizedKeysProvider = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

pub struct EmbeddedSshServer {
    host_key: PrivateKey,
    authorized_keys: AuthorizedKeysProvider,
    extra_keys_path: Option<PathBuf>,
}

impl EmbeddedSshServer {
    pub fn new(
        state_dir: &Path,
        authorized_keys: AuthorizedKeysProvider,
        extra_keys_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let key_path = state_dir.join(HOST_KEY_FILE);
        let host_key = load_or_create_host_key(&key_path)?;
        Ok(Self {
            host_key,
            authorized_keys,
            extra_keys_path,
        })
    }

    pub fn new_ephemeral(authorized_keys: AuthorizedKeysProvider) -> Self {
        Self {
            host_key: generate_ed25519_host_key().expect("OS entropy for ephemeral host key"),
            authorized_keys,
            extra_keys_path: None,
        }
    }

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
            self.extra_keys_path.clone(),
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

    pub async fn run_lan_listener(self: Arc<Self>, port: u16, mut stop: watch::Receiver<bool>) {
        let listener = match TcpListener::bind(("0.0.0.0", port)).await {
            Ok(listener) => listener,
            Err(error) => {
                eprintln!("aixnn-cli sshd failed to bind 0.0.0.0:{port}: {error}");
                return;
            }
        };
        eprintln!("LAN SSH public-key listener active on 0.0.0.0:{port}");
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
                    server.extra_keys_path.clone(),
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
        config.server_id = russh::SshId::Standard("SSH-2.0-aixnn_cli_sshd".into());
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
    Ok(PrivateKey::from(Ed25519Keypair::from_seed(&seed)))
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
        file.write_all(pem.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|error| format!("Failed to write SSH host key file: {error}"))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp, pem.as_bytes())
            .map_err(|error| format!("Failed to write SSH host key file: {error}"))?;
    }
    fs::rename(&tmp, path)
        .map_err(|error| format!("Failed to install SSH host key file: {error}"))?;
    Ok(key)
}

fn load_authorized_public_keys(
    provider: &AuthorizedKeysProvider,
    extra_path: Option<&Path>,
) -> Vec<PublicKey> {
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
    if let Some(extra) = extra_path {
        if let Ok(content) = fs::read_to_string(extra) {
            parse_lines(&content);
        }
    }
    if let Some(home) = user_home_dir() {
        if let Ok(content) = fs::read_to_string(home.join(".ssh").join("authorized_keys")) {
            parse_lines(&content);
        }
    }
    keys
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn is_key_authorized(
    offered: &PublicKey,
    provider: &AuthorizedKeysProvider,
    extra_path: Option<&Path>,
) -> bool {
    load_authorized_public_keys(provider, extra_path)
        .iter()
        .any(|candidate| candidate.key_data() == offered.key_data())
}

fn is_safe_env_var(name: &str) -> bool {
    name == "TERM" || name == "LANG" || name == "COLORTERM" || name.starts_with("LC_")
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
        master: Arc<Mutex<Option<Box<dyn MasterPty + Send>>>>,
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
    extra_keys_path: Option<PathBuf>,
    allowed_username: Option<String>,
    channels: HashMap<ChannelId, ChannelState>,
}

impl SshSessionHandler {
    fn new(
        context: AuthContext,
        authorized_keys: AuthorizedKeysProvider,
        extra_keys_path: Option<PathBuf>,
        allowed_username: Option<String>,
    ) -> Self {
        Self {
            context,
            authorized_keys,
            extra_keys_path,
            allowed_username,
            channels: HashMap::new(),
        }
    }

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
                if is_key_authorized(
                    offer.public_key,
                    &self.authorized_keys,
                    self.extra_keys_path.as_deref(),
                ) {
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
                if is_key_authorized(
                    key.public_key,
                    &self.authorized_keys,
                    self.extra_keys_path.as_deref(),
                ) {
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
                        let _ = pty.resize(PtySize {
                            rows,
                            cols,
                            pixel_width: 0,
                            pixel_height: 0,
                        });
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

pub(crate) struct LocalPtyHandle {
    pub master: Arc<Mutex<Option<Box<dyn MasterPty + Send>>>>,
    pub input_tx: std_mpsc::SyncSender<Vec<u8>>,
    pub output_rx: mpsc::Receiver<Vec<u8>>,
    pub stopped: Arc<AtomicBool>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
}

impl LocalPtyHandle {
    pub(crate) fn resize(&self, cols: u16, rows: u16) {
        if let Ok(guard) = self.master.lock() {
            if let Some(pty) = guard.as_ref() {
                let _ = pty.resize(PtySize {
                    rows: rows.clamp(2, 500),
                    cols: cols.clamp(2, 500),
                    pixel_width: 0,
                    pixel_height: 0,
                });
            }
        }
    }

    pub(crate) async fn wait_and_cleanup(mut self) -> u32 {
        let stopped = self.stopped.clone();
        let master = self.master.clone();
        tokio::task::spawn_blocking(move || {
            if stopped.load(Ordering::Acquire) {
                let _ = self.child.kill();
            }
            let code = self
                .child
                .wait()
                .map(|status| status.exit_code())
                .unwrap_or(1);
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

pub(crate) fn spawn_local_pty_shell(cols: u16, rows: u16) -> Result<LocalPtyHandle, String> {
    spawn_local_pty(cols, rows, "xterm-256color", &HashMap::new(), None)
}

pub(crate) fn spawn_local_pty(
    cols: u16,
    rows: u16,
    term: &str,
    env: &HashMap<String, String>,
    exec_command: Option<&str>,
) -> Result<LocalPtyHandle, String> {
    let pair = native_pty_system()
        .openpty(PtySize {
            rows: rows.clamp(2, 500),
            cols: cols.clamp(2, 500),
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|error| format!("Failed to allocate PTY: {error}"))?;

    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into());
    let mut cmd = CommandBuilder::new(&shell);
    if let Some(exec_cmd) = exec_command {
        cmd.arg("-c");
        cmd.arg(exec_cmd);
    }
    if let Some(home) = user_home_dir().filter(|dir| dir.is_dir()) {
        cmd.cwd(home);
    }
    cmd.env("TERM", term);
    for (key, value) in env {
        cmd.env(key, value);
    }
    let child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|error| format!("Failed to spawn PTY shell: {error}"))?;

    drop(pair.slave);
    let mut reader = pair
        .master
        .try_clone_reader()
        .map_err(|error| format!("Failed to clone PTY reader: {error}"))?;
    let mut writer = pair
        .master
        .take_writer()
        .map_err(|error| format!("Failed to acquire PTY writer: {error}"))?;

    let master = Arc::new(Mutex::new(Some(pair.master)));
    let stopped = Arc::new(AtomicBool::new(false));
    let (input_tx, input_rx) = std_mpsc::sync_channel::<Vec<u8>>(PTY_INPUT_CAPACITY);
    let (output_tx, output_rx) = mpsc::channel::<Vec<u8>>(128);

    let writer_stopped = stopped.clone();
    thread::spawn(move || {
        while let Ok(bytes) = input_rx.recv() {
            if writer_stopped.load(Ordering::Acquire) || writer.write_all(&bytes).is_err() {
                break;
            }
            let _ = writer.flush();
        }
    });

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

fn spawn_pty_process(
    channel: ChannelId,
    handle: Handle,
    spec: PtyRequestSpec,
    env: HashMap<String, String>,
    exec_command: Option<String>,
) -> Result<ChannelRuntime, String> {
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

fn spawn_exec_process(
    channel: ChannelId,
    handle: Handle,
    env: HashMap<String, String>,
    command: String,
) -> Result<ChannelRuntime, String> {
    let mut cmd = tokio::process::Command::new("/bin/sh");
    cmd.args(["-c", &command]);
    if let Some(home) = user_home_dir().filter(|dir| dir.is_dir()) {
        cmd.current_dir(home);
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
                if n == 0
                    || stdout_handle
                        .data(channel, buf[..n].to_vec())
                        .await
                        .is_err()
                {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::ssh_tunnel;
    use crate::ctun::{
        self, CtunEndpoint, CtunStreamKind, GrantAuthorizer, GrantBinding, GrantRegistry,
    };
    use rcgen::{generate_simple_self_signed, CertifiedKey};
    use russh::{client, keys::PublicKeyOrCertificate, ChannelMsg};
    use rustls::pki_types::PrivatePkcs8KeyDer;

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

    #[tokio::test]
    async fn ctun_loopback_executes_ssh_command_through_embedded_sshd() {
        crate::cli::init_tls();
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
            nonce: "nonce_ssh_loopback_test_123".into(),
        };
        let registry = Arc::new(GrantRegistry::default());
        registry.allow_scoped(
            binding.clone(),
            &[CtunStreamKind::Control, CtunStreamKind::Terminal],
        );
        let authorizer: Arc<dyn GrantAuthorizer> = registry.clone();

        let sshd = Arc::new(EmbeddedSshServer::new_ephemeral(Arc::new(Vec::new)));
        let server_ep_task = server_ep.clone();
        let auth_task = authorizer.clone();
        let sshd_task = sshd.clone();
        tokio::spawn(async move {
            let conn = server_ep_task.accept(auth_task).await.unwrap();
            let frame = conn.recv().await.unwrap();
            let (_tx, cancel_rx) = watch::channel(false);
            let (duplex, _pump) =
                ssh_tunnel::serve_target_stream(conn, frame, || true, cancel_rx.clone())
                    .await
                    .unwrap();
            sshd_task.serve_ctun_stream(duplex, None, cancel_rx).await;
        });

        let client_ep = ctun::pinned_client(cert_der).unwrap();
        let client_conn = ctun::connect_pinned(&client_ep, addr, authorizer)
            .await
            .unwrap();
        let client_duplex =
            ssh_tunnel::open_client_stream(client_conn, binding, ssh_tunnel::TARGET_SSH_PORT)
                .await
                .unwrap();

        let mut ssh_session = client::connect_stream(
            Arc::new(client::Config::default()),
            client_duplex,
            TrustAnyServerKey,
        )
        .await
        .unwrap();
        assert!(ssh_session
            .authenticate_none("cli")
            .await
            .unwrap()
            .success());

        let mut channel = ssh_session.channel_open_session().await.unwrap();
        channel.exec(true, "echo aixnn_cli_ssh_ok").await.unwrap();

        let mut stdout = Vec::new();
        let mut exit_code = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
                _ => {}
            }
        }
        assert_eq!(exit_code, Some(0));
        assert!(String::from_utf8_lossy(&stdout).contains("aixnn_cli_ssh_ok"));
        server_ep.close();
    }
}
