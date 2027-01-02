//! MagicDNS SSH proxy (`aixnn-cli ssh-proxy %h %p`), direct CLI SSH client
//! (`aixnn-cli ssh <target>`), `~/.ssh/config` integration, and local loopback
//! proxy listener inside `aixnn-cli serve`.

use crate::cli::{
    api::CliApiClient,
    ssh_tunnel::{self, TARGET_SSH_PORT},
    state::{random_hex, CliStateStore, ProxyDescriptor},
    transport::{connect_endpoint, ConnectedSession},
    DEFAULT_CONTROL_PLANE,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};

const BEGIN_MARKER: &str = "# >>> aixnn-cli managed ssh begin >>>";
const END_MARKER: &str = "# <<< aixnn-cli managed ssh end <<<";
const DESCRIPTOR_VERSION: u8 = 1;
const MAX_HANDSHAKE_BYTES: usize = 4096;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const RELAY_CHUNK_BYTES: usize = 16 * 1024;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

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

    pub async fn close(mut self) {
        if let Some(teardown) = self.teardown.take() {
            teardown().await;
        }
    }
}

pub type TunnelConnector =
    Arc<dyn Fn(MagicDnsTarget) -> BoxFuture<'static, Result<SshCtunTunnel, String>> + Send + Sync>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MagicDnsTarget {
    DeviceId(String),
    SshToken(String),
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
    error: Option<String>,
}

pub fn control_plane_host_suffix(base_url: Option<&str>) -> String {
    let raw = base_url.unwrap_or(DEFAULT_CONTROL_PLANE).trim();
    let parsed = if raw.contains("://") {
        reqwest::Url::parse(raw).ok()
    } else {
        reqwest::Url::parse(&format!("https://{raw}")).ok()
    };
    parsed
        .and_then(|u| u.host_str().map(str::to_owned))
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "aixnn.com".to_owned())
}

/// Validates a MagicDNS hostname label as a canonical 12-digit numeric device ID.
///
/// Leading zeros are permitted for legacy 6-11 digit numeric IDs zero-padded on
/// the left; non-numeric legacy IDs (`AX-*`) are no longer accepted.
fn canonicalize_magic_dns_device_id(label: &str) -> Option<String> {
    if label.len() == 12 && label.bytes().all(|b| b.is_ascii_digit()) {
        return Some(label.to_owned());
    }
    None
}

pub fn parse_magic_dns_target(host: &str, expected_suffix: &str) -> Result<MagicDnsTarget, String> {
    let clean_host = host.trim().trim_end_matches('.');
    let clean_suffix = expected_suffix
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean_host.is_empty() || clean_suffix.is_empty() {
        return Err("Invalid MagicDNS host or control-plane suffix".into());
    }
    let lowered = clean_host.to_ascii_lowercase();
    let expected_dot_suffix = format!(".{clean_suffix}");
    let label = if let Some(prefix_len) = lowered.len().checked_sub(expected_dot_suffix.len()) {
        if lowered.ends_with(&expected_dot_suffix) && prefix_len > 0 {
            &clean_host[..prefix_len]
        } else {
            return Err(format!(
                "Host `{clean_host}` does not match *.{clean_suffix}"
            ));
        }
    } else {
        return Err(format!(
            "Host `{clean_host}` does not match *.{clean_suffix}"
        ));
    };
    if label.contains('.') || label.is_empty() {
        return Err(format!("Invalid MagicDNS label `{label}`"));
    }
    let lower_label = label.to_ascii_lowercase();
    if let Some(token) = lower_label
        .strip_prefix("mdns-")
        .or_else(|| lower_label.strip_prefix("mdns_"))
    {
        let raw_token = &label[label.len() - token.len()..];
        if raw_token.len() < 16
            || raw_token.len() > 128
            || !raw_token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("Invalid MagicDNS SSH token".into());
        }
        return Ok(MagicDnsTarget::SshToken(raw_token.to_owned()));
    }
    if let Some(device_id) = canonicalize_magic_dns_device_id(label) {
        return Ok(MagicDnsTarget::DeviceId(device_id));
    }
    Err(format!("Unsupported MagicDNS target `{label}`"))
}

/// Starts the private loopback IPC server for OpenSSH `ProxyCommand` while
/// `aixnn-cli serve` is running.
pub async fn start_local_proxy_server(
    store: CliStateStore,
    suffix: String,
    connector: TunnelConnector,
    mut stop: watch::Receiver<bool>,
) -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("Failed to bind local SSH proxy listener: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed to read SSH proxy port: {e}"))?
        .port();
    let token = random_hex(32)?;
    store.save_proxy(&ProxyDescriptor {
        version: DESCRIPTOR_VERSION,
        port,
        token: token.clone(),
    })?;

    loop {
        let accepted = tokio::select! {
            biased;
            _ = stop.changed() => {
                if *stop.borrow() {
                    break;
                }
                continue;
            }
            res = listener.accept() => res,
        };
        let Ok((stream, _)) = accepted else {
            continue;
        };
        let expected_token = token.clone();
        let suffix = suffix.clone();
        let connector = connector.clone();
        tokio::spawn(async move {
            let _ = handle_proxy_client(stream, &expected_token, &suffix, connector).await;
        });
    }
    let _ = store.delete_proxy();
    Ok(())
}

async fn read_handshake_line(stream: &mut TcpStream) -> Result<String, String> {
    let mut bytes = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = timeout(HANDSHAKE_TIMEOUT, stream.read(&mut byte))
            .await
            .map_err(|_| "Timed out reading ssh-proxy handshake".to_owned())?
            .map_err(|e| format!("Failed to read ssh-proxy handshake: {e}"))?;
        if n == 0 {
            return Err("Unexpected EOF reading ssh-proxy handshake".into());
        }
        if byte[0] == b'\n' {
            break;
        }
        bytes.push(byte[0]);
        if bytes.len() > MAX_HANDSHAKE_BYTES {
            return Err("Invalid ssh-proxy handshake".into());
        }
    }
    String::from_utf8(bytes).map_err(|_| "Invalid UTF-8 in ssh-proxy handshake".to_owned())
}

async fn handle_proxy_client(
    mut stream: TcpStream,
    expected_token: &str,
    suffix: &str,
    connector: TunnelConnector,
) -> Result<(), String> {
    let line = read_handshake_line(&mut stream).await?;
    let req: ProxyHandshakeRequest = serde_json::from_str(line.trim())
        .map_err(|_| "Malformed ssh-proxy handshake".to_owned())?;
    if req.version != DESCRIPTOR_VERSION || !constant_time_eq(&req.token, expected_token) {
        let _ = send_proxy_resp(&mut stream, false, Some("Unauthorized proxy token")).await;
        return Err("Unauthorized proxy token".into());
    }
    if req.port != TARGET_SSH_PORT && req.port != 22 {
        let _ = send_proxy_resp(&mut stream, false, Some("Unsupported target SSH port")).await;
        return Err("Unsupported target SSH port".into());
    }
    let target = match parse_magic_dns_target(&req.host, suffix) {
        Ok(target) => target,
        Err(err) => {
            let _ = send_proxy_resp(&mut stream, false, Some(&err)).await;
            return Err(err);
        }
    };
    let mut tunnel = match connector(target).await {
        Ok(tunnel) => tunnel,
        Err(err) => {
            let _ = send_proxy_resp(&mut stream, false, Some(&err)).await;
            return Err(err);
        }
    };
    send_proxy_resp(&mut stream, true, None).await?;
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut tunnel.duplex).await;
    tunnel.close().await;
    Ok(())
}

async fn send_proxy_resp<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    ok: bool,
    error: Option<&str>,
) -> Result<(), String> {
    let mut payload = serde_json::to_vec(&ProxyHandshakeResponse {
        ok,
        error: error.map(str::to_owned),
    })
    .map_err(|e| e.to_string())?;
    payload.push(b'\n');
    writer
        .write_all(&payload)
        .await
        .map_err(|e| format!("Failed to send proxy handshake response: {e}"))?;
    writer.flush().await.map_err(|e| e.to_string())
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Establishes a direct CTUN SSH tunnel to a device or MagicDNS token using saved CLI state.
pub async fn open_ssh_tunnel_for_target(
    store: &CliStateStore,
    target: MagicDnsTarget,
    security_code: Option<&str>,
) -> Result<SshCtunTunnel, String> {
    let session = store.load_session()?;
    let base_url = session
        .as_ref()
        .map(|s| s.base_url.as_str())
        .unwrap_or(DEFAULT_CONTROL_PLANE);
    let mut api = CliApiClient::new(base_url, session.as_ref().map(|s| s.access_token.clone()))?;
    if let Ok(Some(device)) = store.load_device() {
        if device.registered && device.claimed {
            api = api.with_device_identity(device.device_id.clone(), device.install_proof.clone());
        }
    }
    let nonce = random_hex(24)?;

    match target {
        MagicDnsTarget::SshToken(ssh_token) => {
            let (device_id, wire) = api.connect_mdns_ssh(&ssh_token, &nonce).await?;
            let direct_session_id = wire.direct_session_id.clone();
            let ConnectedSession {
                connection,
                binding,
                registry,
                _relay_socket,
                ..
            } = connect_endpoint(&wire, &nonce).await?;
            let duplex = ssh_tunnel::open_client_stream(
                connection.clone(),
                binding.clone(),
                TARGET_SSH_PORT,
            )
            .await?;
            let api_close = api.clone();
            let nonce_close = nonce.clone();
            Ok(SshCtunTunnel::new(duplex, move || {
                Box::pin(async move {
                    let _ = _relay_socket;
                    registry.revoke(&binding);
                    connection.close();
                    let _ = api_close
                        .disconnect_mdns_ssh(
                            &ssh_token,
                            &device_id,
                            &direct_session_id,
                            &nonce_close,
                        )
                        .await;
                })
            }))
        }
        MagicDnsTarget::DeviceId(device_id) => {
            let explicit = security_code.map(|code| (code, "security_code"));
            let (wire, credential) = api
                .authorize_temporary_connection(&device_id, explicit, "terminal", &nonce, || {
                    eprintln!("Waiting for primary device approval on your primary device...");
                })
                .await?;
            let direct_session_id = wire.direct_session_id.clone();
            let ConnectedSession {
                connection,
                binding,
                registry,
                _relay_socket,
                ..
            } = connect_endpoint(&wire, &nonce).await?;
            let duplex = ssh_tunnel::open_client_stream(
                connection.clone(),
                binding.clone(),
                TARGET_SSH_PORT,
            )
            .await?;
            let api_close = api.clone();
            let nonce_close = nonce.clone();
            Ok(SshCtunTunnel::new(duplex, move || {
                Box::pin(async move {
                    let _ = _relay_socket;
                    registry.revoke(&binding);
                    connection.close();
                    let _ = api_close
                        .disconnect_temporary_access(
                            &device_id,
                            &direct_session_id,
                            &nonce_close,
                            &credential,
                        )
                        .await;
                })
            }))
        }
    }
}

#[derive(Debug)]
enum ProxyForwardOutcome {
    Connected(TcpStream),
    Rejected(String),
    Unreachable,
}

/// Attempts the local loopback IPC handshake against a running CLI daemon or
/// desktop `aixnn` app proxy (`ProxyDescriptor`).
async fn try_proxy_handshake(
    desc: &ProxyDescriptor,
    host: &str,
    port: u16,
) -> ProxyForwardOutcome {
    if desc.version != DESCRIPTOR_VERSION {
        return ProxyForwardOutcome::Unreachable;
    }
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", desc.port)).await else {
        return ProxyForwardOutcome::Unreachable;
    };
    let req = ProxyHandshakeRequest {
        version: DESCRIPTOR_VERSION,
        token: desc.token.clone(),
        host: host.to_owned(),
        port,
    };
    let Ok(mut payload) = serde_json::to_vec(&req) else {
        return ProxyForwardOutcome::Unreachable;
    };
    payload.push(b'\n');
    if stream.write_all(&payload).await.is_err() {
        return ProxyForwardOutcome::Unreachable;
    }
    let Ok(line) = read_handshake_line(&mut stream).await else {
        return ProxyForwardOutcome::Unreachable;
    };
    let Ok(resp) = serde_json::from_str::<ProxyHandshakeResponse>(line.trim()) else {
        return ProxyForwardOutcome::Unreachable;
    };
    if resp.ok {
        ProxyForwardOutcome::Connected(stream)
    } else {
        ProxyForwardOutcome::Rejected(
            resp.error
                .unwrap_or_else(|| "aixnn denied or failed to open SSH tunnel".into()),
        )
    }
}

/// Locates the desktop `aixnn` app's loopback SSH proxy descriptor (`proxy.json`)
/// so `aixnn-cli ssh-proxy` can delegate when both CLI and desktop are installed
/// on the same machine and only the desktop app is signed in.
fn desktop_app_proxy_descriptor_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let root = std::env::var_os("LOCALAPPDATA").map(PathBuf::from)?;
        Some(root.join("AixnnSshProxy").join("proxy.json"))
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from)?;
        Some(
            home.join("Library")
                .join("Application Support")
                .join("com.aixnew.aixnn")
                .join("ssh-proxy")
                .join("proxy.json"),
        )
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|value| !value.is_empty()) {
            return Some(PathBuf::from(xdg).join("aixnn-ssh-proxy").join("proxy.json"));
        }
        let home = std::env::var_os("HOME").map(PathBuf::from)?;
        Some(
            home.join(".local")
                .join("share")
                .join("aixnn-ssh-proxy")
                .join("proxy.json"),
        )
    }
}

fn load_desktop_app_proxy_descriptor() -> Option<ProxyDescriptor> {
    let path = desktop_app_proxy_descriptor_path()?;
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Runs `aixnn-cli ssh-proxy <host> <port>` for OpenSSH `ProxyCommand`.
/// Prefers an active local daemon's `proxy.json` if running, delegates to a
/// signed-in desktop `aixnn` app when `aixnn-cli` has no session, and otherwise
/// dials CTUN directly so `ssh <device>.aixnn.com` works even without `serve` running!
pub async fn run_ssh_proxy_command(
    store: &CliStateStore,
    host: &str,
    port: u16,
    security_code: Option<&str>,
) -> Result<(), String> {
    if security_code.is_none() {
        if let Ok(Some(desc)) = store.load_proxy() {
            if let ProxyForwardOutcome::Connected(stream) =
                try_proxy_handshake(&desc, host, port).await
            {
                let (mut s_read, mut s_write) = tokio::io::split(stream);
                let _ = bridge_stdio_and_stream(&mut s_read, &mut s_write).await;
                return Ok(());
            }
        }
    }

    let session = store.load_session()?;
    let suffix = control_plane_host_suffix(session.as_ref().map(|s| s.base_url.as_str()));
    let target = parse_magic_dns_target(host, &suffix)?;

    // When both `aixnn-cli` and the desktop `aixnn` app write `Host *.aixnn.com`
    // blocks into `~/.ssh/config`, the CLI block may take precedence even when
    // only the desktop app is signed in. Forward device-ID tunnels to the desktop
    // proxy using TARGET_SSH_PORT (the desktop proxy rejects port 22).
    if security_code.is_none() && session.is_none() {
        if let MagicDnsTarget::DeviceId(ref device_id) = target {
            if let Some(desc) = load_desktop_app_proxy_descriptor() {
                let canonical_host = format!("{device_id}.{suffix}");
                let desktop_port = if port == 22 || port == TARGET_SSH_PORT {
                    TARGET_SSH_PORT
                } else {
                    port
                };
                match try_proxy_handshake(&desc, &canonical_host, desktop_port).await {
                    ProxyForwardOutcome::Connected(stream) => {
                        let (mut s_read, mut s_write) = tokio::io::split(stream);
                        let _ = bridge_stdio_and_stream(&mut s_read, &mut s_write).await;
                        return Ok(());
                    }
                    ProxyForwardOutcome::Rejected(err) => {
                        return Err(format!(
                            "aixnn-cli is not logged in; desktop aixnn proxy failed: {err}"
                        ));
                    }
                    ProxyForwardOutcome::Unreachable => {}
                }
            }
        }
    }

    let mut tunnel = open_ssh_tunnel_for_target(store, target, security_code).await?;
    let (mut t_read, mut t_write) = tokio::io::split(&mut tunnel.duplex);
    let _ = bridge_stdio_and_stream(&mut t_read, &mut t_write).await;
    tunnel.close().await;
    Ok(())
}

async fn bridge_stdio_and_stream<R, W>(
    remote_read: &mut R,
    remote_write: &mut W,
) -> Result<(), String>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut in_buf = vec![0u8; RELAY_CHUNK_BYTES];
    let mut out_buf = vec![0u8; RELAY_CHUNK_BYTES];
    let mut stdin_closed = false;

    loop {
        tokio::select! {
            res = remote_read.read(&mut out_buf) => match res {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stdout.write_all(&out_buf[..n]).await.is_err() {
                        break;
                    }
                    let _ = stdout.flush().await;
                }
            },
            res = stdin.read(&mut in_buf), if !stdin_closed => match res {
                Ok(0) | Err(_) => {
                    stdin_closed = true;
                    let _ = remote_write.shutdown().await;
                }
                Ok(n) => {
                    if remote_write.write_all(&in_buf[..n]).await.is_err() {
                        break;
                    }
                    let _ = remote_write.flush().await;
                }
            }
        }
    }
    Ok(())
}

/// Idempotently installs or updates the managed MagicDNS SSH block in `~/.ssh/config`.
pub fn install_ssh_config(
    ssh_config_path: &Path,
    suffix: &str,
    cli_bin: &Path,
) -> Result<(), String> {
    if let Some(parent) = ssh_config_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create {}: {e}", parent.display()))?;
    }
    let existing = fs::read_to_string(ssh_config_path).unwrap_or_default();
    let escaped_bin = cli_bin.display().to_string().replace('"', "\\\"");
    let block = format!(
        "{BEGIN_MARKER}\nHost *.{suffix}\n  Port {TARGET_SSH_PORT}\n  ProxyCommand \"{escaped_bin}\" ssh-proxy %h %p\n  ServerAliveInterval 15\n  ServerAliveCountMax 3\n{END_MARKER}\n"
    );

    let updated = if let (Some(start), Some(end_rel)) =
        (existing.find(BEGIN_MARKER), existing.find(END_MARKER))
    {
        if end_rel >= start {
            let end_line = existing[end_rel..]
                .find('\n')
                .map(|off| end_rel + off + 1)
                .unwrap_or(existing.len());
            let mut out = String::new();
            out.push_str(&existing[..start]);
            out.push_str(&block);
            out.push_str(&existing[end_line..]);
            out
        } else {
            format!("{existing}\n{block}")
        }
    } else if existing.trim().is_empty() {
        block
    } else {
        format!("{}\n\n{block}", existing.trim_end())
    };

    fs::write(ssh_config_path, updated)
        .map_err(|e| format!("Failed to write {}: {e}", ssh_config_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(ssh_config_path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn default_ssh_config_path() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or("HOME directory is unavailable")?;
    Ok(PathBuf::from(home).join(".ssh").join("config"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_magic_dns_device_and_token_targets() {
        assert_eq!(
            parse_magic_dns_target("123456789012.aixnn.com", "aixnn.com").unwrap(),
            MagicDnsTarget::DeviceId("123456789012".into())
        );
        assert_eq!(
            parse_magic_dns_target("000878223943.aixnn.com", "aixnn.com").unwrap(),
            MagicDnsTarget::DeviceId("000878223943".into())
        );
        assert_eq!(
            parse_magic_dns_target("mdns-abcdef0123456789.aixnn.com", "aixnn.com").unwrap(),
            MagicDnsTarget::SshToken("abcdef0123456789".into())
        );
        assert!(parse_magic_dns_target("123456789.aixnn.com", "aixnn.com").is_err());
        assert!(parse_magic_dns_target("123456.aixnn.com", "aixnn.com").is_err());
        assert!(parse_magic_dns_target("ax-535aa756b658c213c54f5ea3.aixnn.com", "aixnn.com").is_err());
        assert!(parse_magic_dns_target("AX-abc123.AIXNN.COM.", "aixnn.com").is_err());
        assert!(parse_magic_dns_target("123456789012.evil.com", "aixnn.com").is_err());
        assert!(parse_magic_dns_target("a.b.aixnn.com", "aixnn.com").is_err());
        assert!(parse_magic_dns_target("12345.aixnn.com", "aixnn.com").is_err());
    }

    #[tokio::test]
    async fn try_proxy_handshake_handles_connected_rejected_and_unreachable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        // Spawn a mock proxy server handling two sequential requests: accept then reject.
        let server = tokio::spawn(async move {
            for (ok, err_msg) in [(true, None), (false, Some("Sign in to connect"))] {
                let (mut sock, _) = listener.accept().await.unwrap();
                let line = read_handshake_line(&mut sock).await.unwrap();
                let req: ProxyHandshakeRequest = serde_json::from_str(line.trim()).unwrap();
                assert_eq!(req.host, "000878223943.aixnn.com");
                assert_eq!(req.port, TARGET_SSH_PORT);
                send_proxy_resp(&mut sock, ok, err_msg).await.unwrap();
            }
        });

        let desc = ProxyDescriptor {
            version: DESCRIPTOR_VERSION,
            port,
            token: "test-token".into(),
        };
        let host = "000878223943.aixnn.com";

        match try_proxy_handshake(&desc, host, TARGET_SSH_PORT).await {
            ProxyForwardOutcome::Connected(_) => {}
            other => panic!("expected Connected, got {other:?}"),
        }
        match try_proxy_handshake(&desc, host, TARGET_SSH_PORT).await {
            ProxyForwardOutcome::Rejected(msg) => assert_eq!(msg, "Sign in to connect"),
            other => panic!("expected Rejected, got {other:?}"),
        }
        server.await.unwrap();

        // Listener has exited, so subsequent handshakes should report Unreachable.
        match try_proxy_handshake(&desc, host, TARGET_SSH_PORT).await {
            ProxyForwardOutcome::Unreachable => {}
            other => panic!("expected Unreachable, got {other:?}"),
        }
    }

    #[test]
    fn installs_and_updates_ssh_config_block_idempotently() {
        let dir = std::env::temp_dir().join(format!("aixnn-sshcfg-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("config");
        fs::write(&cfg, "Host example\n  HostName 10.0.0.1\n").unwrap();
        let bin = PathBuf::from("/usr/local/bin/aixnn-cli");

        install_ssh_config(&cfg, "aixnn.com", &bin).unwrap();
        let first = fs::read_to_string(&cfg).unwrap();
        assert!(first.contains("Host *.aixnn.com"));
        assert!(first.contains("Host example"));

        install_ssh_config(&cfg, "mesh.example.org", &bin).unwrap();
        let second = fs::read_to_string(&cfg).unwrap();
        assert_eq!(second.matches(BEGIN_MARKER).count(), 1);
        assert!(second.contains("Host *.mesh.example.org"));
        assert!(!second.contains("Host *.aixnn.com"));

        let _ = fs::remove_dir_all(dir);
    }
}
