//! Opaque QUIC relay transport.
//!
//! The relay is deliberately below QUIC: it authenticates a short-lived route
//! registration capability, then forwards encapsulated raw QUIC packets. No
//! CTUN frame, SSH payload, media frame, or grant metadata is decoded here.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use quinn::{AsyncUdpSocket, Runtime, UdpPoller};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::sync::Notify;

const REGISTRATION_MAGIC: &[u8; 8] = b"AIXRLY02";
const ACK_MAGIC: &[u8; 8] = b"AIXACK02";
const DATA_MAGIC: &[u8; 8] = b"AIXDAT02";
const MAX_ROUTE: usize = 256;
const REGISTRATION_TOKEN_BYTES: usize = 8 + 32;
const DATA_HEADER: usize = 8 + 32;
const ACK_LENGTH: usize = 8 + 32 + 1;
const REGISTRATION_RETRY_INTERVAL: Duration = Duration::from_millis(250);
const REGISTRATION_ACK_TIMEOUT: Duration = Duration::from_secs(3);
// WebSocket 隧道建立后等待中继返回 AIXACK02 的超时放宽至 5s，避免高 RTT 代理链路误判超时。
const WS_REGISTRATION_ACK_TIMEOUT: Duration = Duration::from_secs(5);
/// Keeps NAT UDP mappings warm (<20-30s router timeouts) and resets the relay
/// server's 60-second WebSocket bridge idle timer while a route remains valid.
const REGISTRATION_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// If no `AIXACK02` heartbeat acknowledgement arrives across 6 keepalive cycles
/// (90s at 15s interval), mark the relay socket unhealthy so maintenance rotates
/// without prematurely churning routes during short UDP loss bursts.
const REGISTRATION_ACK_STALE_AFTER: Duration = Duration::from_secs(90);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RelayRole {
    Initiator = 1,
    Target = 2,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OpaqueRelayError {
    #[error("relay route is invalid")]
    InvalidRoute,
    #[error("relay registration is invalid")]
    InvalidRegistration,
    #[error("relay runtime is unavailable")]
    RuntimeUnavailable,
    #[error("relay socket failed: {0}")]
    Io(String),
}

pub fn validate_route(route: &str) -> Result<(), OpaqueRelayError> {
    if route.is_empty()
        || route.len() > MAX_ROUTE
        || !route
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(OpaqueRelayError::InvalidRoute);
    }
    Ok(())
}

pub fn validate_registration(registration: &str) -> Result<(), OpaqueRelayError> {
    let token = URL_SAFE_NO_PAD
        .decode(registration)
        .map_err(|_| OpaqueRelayError::InvalidRegistration)?;
    if token.len() != REGISTRATION_TOKEN_BYTES {
        return Err(OpaqueRelayError::InvalidRegistration);
    }
    Ok(())
}

fn token_remaining(token: &[u8]) -> Option<Duration> {
    let prefix = token.get(..8)?;
    let bytes = <[u8; 8]>::try_from(prefix).ok()?;
    let expiry = u64::from_be_bytes(bytes);
    if expiry == 0 {
        return Some(Duration::MAX);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    Some(Duration::from_secs(expiry.saturating_sub(now)))
}

fn token_has_expired(token: &[u8]) -> bool {
    token_remaining(token).is_none_or(|remaining| remaining.is_zero())
}

struct RegistrationState {
    token: Option<Vec<u8>>,
    acknowledged: bool,
    last_sent: Option<Instant>,
    /// Timestamp of the most recent valid `AIXACK02` for the active generation,
    /// used to detect silent NAT port rebinds or blackholed relay routes.
    last_ack_at: Option<Instant>,
}

/// An opaque relay socket suitable for `quinn::Endpoint::new_with_abstract_socket`.
pub struct OpaqueRelaySocket {
    weak_self: std::sync::Weak<Self>,
    inner: Mutex<Arc<dyn AsyncUdpSocket>>,
    websocket_carrier: Mutex<Option<Arc<crate::opaque_relay_ws::WebSocketPacketSocket>>>,
    websocket_url: Mutex<Option<String>>,
    generation: std::sync::atomic::AtomicUsize,
    closed: std::sync::atomic::AtomicBool,
    receive_waker: futures_util::task::AtomicWaker,
    write_waker: futures_util::task::AtomicWaker,
    relay: SocketAddr,
    route: String,
    route_hash: [u8; 32],
    role: RelayRole,
    registration: Mutex<RegistrationState>,
    registration_acknowledged: Notify,
    reconnect_needed: Arc<Notify>,
    keepalive: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for OpaqueRelaySocket {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.keepalive.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
        if let Ok(mut ws) = self.websocket_carrier.lock() {
            if let Some(carrier) = ws.take() {
                carrier.close();
            }
        }
    }
}

impl fmt::Debug for OpaqueRelaySocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaqueRelaySocket")
            .field("relay", &self.relay)
            .field("route_len", &self.route.len())
            .finish()
    }
}

impl OpaqueRelaySocket {
    pub fn bind(
        relay: SocketAddr,
        route: &str,
        role: RelayRole,
        registration: Option<&str>,
    ) -> Result<(Arc<Self>, Arc<dyn Runtime>), OpaqueRelayError> {
        validate_route(route)?;
        if let Some(registration) = registration {
            validate_registration(registration)?;
        }
        let runtime = quinn::default_runtime().ok_or(OpaqueRelayError::RuntimeUnavailable)?;
        let bind_ip = match relay.ip() {
            std::net::IpAddr::V4(ip) if ip.is_loopback() => {
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
            }
            std::net::IpAddr::V4(_) => std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            std::net::IpAddr::V6(ip) if ip.is_loopback() => {
                std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            }
            std::net::IpAddr::V6(_) => std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        };
        // Keep the UDP socket unconnected: `quinn-udp` passes `msg_name` on
        // every `sendmsg`, which macOS/BSD rejects with `EISCONN` on connected
        // datagram sockets (silently dropping all UDP relay packets). Source
        // address filtering is enforced explicitly in `poll_recv`.
        let socket = std::net::UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .map_err(|error| OpaqueRelayError::Io(error.to_string()))?;
        socket
            .set_nonblocking(true)
            .map_err(|error| OpaqueRelayError::Io(error.to_string()))?;
        let inner = runtime
            .wrap_udp_socket(socket)
            .map_err(|error| OpaqueRelayError::Io(error.to_string()))?;
        let decoded_token = registration.map(|value| {
            URL_SAFE_NO_PAD
                .decode(value)
                .expect("validated relay token")
        });
        let socket = Arc::new_cyclic(|weak| Self {
            weak_self: weak.clone(),
            inner: Mutex::new(inner),
            websocket_carrier: Mutex::new(None),
            websocket_url: Mutex::new(None),
            generation: std::sync::atomic::AtomicUsize::new(0),
            closed: std::sync::atomic::AtomicBool::new(false),
            receive_waker: futures_util::task::AtomicWaker::new(),
            write_waker: futures_util::task::AtomicWaker::new(),
            relay,
            route: route.to_owned(),
            route_hash: Sha256::digest(route.as_bytes()).into(),
            role,
            registration: Mutex::new(RegistrationState {
                token: decoded_token,
                acknowledged: false,
                last_sent: None,
                last_ack_at: None,
            }),
            registration_acknowledged: Notify::new(),
            reconnect_needed: Arc::new(Notify::new()),
            keepalive: Mutex::new(None),
        });
        if registration.is_some() {
            if let Err(error) = socket.send_registration(true) {
                if error.kind() != io::ErrorKind::WouldBlock {
                    return Err(OpaqueRelayError::Io(error.to_string()));
                }
            }
        }
        Ok((socket, runtime))
    }

    pub fn close(&self) {
        self.closed
            .store(true, std::sync::atomic::Ordering::Release);
        if let Ok(mut guard) = self.keepalive.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
        if let Ok(mut ws) = self.websocket_carrier.lock() {
            if let Some(carrier) = ws.take() {
                carrier.close();
            }
        }
        self.registration_acknowledged.notify_waiters();
        self.reconnect_needed.notify_waiters();
        self.receive_waker.wake();
        self.write_waker.wake();
    }

    fn inner(&self) -> Arc<dyn AsyncUdpSocket> {
        self.inner.lock().expect("relay socket lock").clone()
    }

    fn websocket_is_closed(&self) -> bool {
        self.websocket_carrier
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
            .is_some_and(|carrier| carrier.is_closed())
    }

    /// Returns whether the relay registration is still active, not expired, and
    /// recently acknowledged by `AIXACK02` so stale NAT mappings trigger rotation.
    pub fn is_healthy(&self) -> bool {
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
            return false;
        }
        let Ok(state) = self.registration.lock() else {
            return false;
        };
        let Some(token) = state.token.as_ref() else {
            return false;
        };
        state.acknowledged
            && !token_has_expired(token)
            && state
                .last_ack_at
                .is_some_and(|ack_at| ack_at.elapsed() <= REGISTRATION_ACK_STALE_AFTER)
    }

    /// Returns the remaining lifetime of the installed relay capability token,
    /// or `None` if closed or unregistered.
    pub fn token_remaining(&self) -> Option<Duration> {
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
            return None;
        }
        let state = self.registration.lock().ok()?;
        let token = state.token.as_ref()?;
        token_remaining(token)
    }

    fn active_valid_registration(&self) -> Option<String> {
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
            return None;
        }
        let state = self.registration.lock().ok()?;
        let token = state.token.as_ref()?;
        if token_has_expired(token) {
            return None;
        }
        Some(URL_SAFE_NO_PAD.encode(token))
    }

    fn can_recover_websocket(&self) -> bool {
        !self.closed.load(std::sync::atomic::Ordering::Acquire)
            && self.uses_websocket()
            && self.active_valid_registration().is_some()
    }

    fn ensure_keepalive(&self) {
        self.ensure_keepalive_with_interval(REGISTRATION_KEEPALIVE_INTERVAL);
    }

    fn ensure_keepalive_with_interval(&self, interval: Duration) {
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let Ok(mut guard) = self.keepalive.lock() else {
            return;
        };
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        if guard.as_ref().is_some_and(|handle| !handle.is_finished()) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let weak = self.weak_self.clone();
        let reconnect_needed = self.reconnect_needed.clone();
        *guard = Some(handle.spawn(async move {
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = reconnect_needed.notified() => {}
                }
                let Some(socket) = weak.upgrade() else {
                    break;
                };
                if socket.closed.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                let Some(registration) = socket.active_valid_registration() else {
                    break;
                };
                if socket.uses_websocket() && socket.websocket_is_closed() {
                    if socket
                        .connect_websocket_carrier(&registration)
                        .await
                        .is_err()
                    {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                    continue;
                }
                let _ = socket.send_registration_heartbeat();
            }
        }));
    }

    pub fn set_websocket_url(&self, url: &str) -> Result<(), OpaqueRelayError> {
        crate::opaque_relay_ws::validate_url(url)
            .map_err(|e| OpaqueRelayError::Io(e.to_string()))?;
        *self.websocket_url.lock().expect("relay URL lock") = Some(url.to_owned());
        Ok(())
    }

    pub fn uses_websocket(&self) -> bool {
        self.generation.load(std::sync::atomic::Ordering::Acquire) > 0
    }

    pub async fn register_with_fallback(&self, registration: &str) -> Result<(), OpaqueRelayError> {
        self.register_with_fallback_with_env(registration, |name| std::env::var(name).ok())
            .await
    }

    async fn register_with_fallback_with_env(
        &self,
        registration: &str,
        env_lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<(), OpaqueRelayError> {
        validate_registration(registration)?;
        if self.uses_websocket() {
            return self.register_websocket(registration).await;
        }
        let ws_url = self.websocket_url.lock().expect("relay URL lock").clone();
        if let Some(ref url) = ws_url {
            if should_prefer_websocket_for_url(url, env_lookup) {
                match self.register_websocket(registration).await {
                    Ok(()) => return Ok(()),
                    Err(ws_err) => {
                        // 若代理环境变量过期或直连 UDP 实际可用，再尝试 UDP；若均失败则保留更具诊断价值的 WSS/代理错误。
                        if self.register_and_wait(registration).await.is_ok() {
                            return Ok(());
                        }
                        return Err(ws_err);
                    }
                }
            }
        }
        let result = self.register_and_wait(registration).await;
        if result.is_ok() || ws_url.is_none() {
            return result;
        }
        self.register_websocket(registration).await
    }

    pub async fn register_websocket(&self, registration: &str) -> Result<(), OpaqueRelayError> {
        self.connect_websocket_carrier(registration).await?;
        self.ensure_keepalive();
        Ok(())
    }

    async fn connect_websocket_carrier(&self, registration: &str) -> Result<(), OpaqueRelayError> {
        validate_registration(registration)?;
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
            return Err(OpaqueRelayError::Io("relay socket closed".into()));
        }
        let url = self.websocket_url.lock().expect("relay URL lock").clone();
        let Some(url) = url else {
            return Err(OpaqueRelayError::Io(
                "relay WebSocket URL unavailable".into(),
            ));
        };
        let local = self
            .inner()
            .local_addr()
            .map_err(|e| OpaqueRelayError::Io(e.to_string()))?;
        let socket =
            crate::opaque_relay_ws::WebSocketPacketSocket::connect(&url, local, self.relay)
                .await
                .map_err(|e| OpaqueRelayError::Io(e.to_string()))?;
        // Queue authentication before exposing the carrier to concurrent Quinn sends.
        // Renewal may happen while established streams are still transmitting.
        validate_registration(registration)?;
        let token = URL_SAFE_NO_PAD
            .decode(registration)
            .map_err(|_| OpaqueRelayError::InvalidRegistration)?;
        let mut packet = Vec::with_capacity(13 + self.route.len() + token.len());
        packet.extend_from_slice(REGISTRATION_MAGIC);
        packet.extend_from_slice(&(self.route.len() as u16).to_be_bytes());
        packet.push(self.role as u8);
        packet.extend_from_slice(&(token.len() as u16).to_be_bytes());
        packet.extend_from_slice(self.route.as_bytes());
        packet.extend_from_slice(&token);
        let previous = {
            // Match registration state and carrier atomically with send snapshots.
            let mut state = self
                .registration
                .lock()
                .map_err(|_| OpaqueRelayError::Io("relay registration lock poisoned".into()))?;
            let mut carrier = self
                .websocket_carrier
                .lock()
                .expect("relay WebSocket carrier lock");
            if self.closed.load(std::sync::atomic::Ordering::Acquire) {
                socket.close();
                return Err(OpaqueRelayError::Io("relay socket closed".into()));
            }
            socket
                .try_send(&quinn::udp::Transmit {
                    destination: self.relay,
                    ecn: None,
                    contents: &packet,
                    segment_size: None,
                    src_ip: None,
                })
                .map_err(|error| OpaqueRelayError::Io(error.to_string()))?;
            state.token = Some(token);
            state.acknowledged = false;
            state.last_sent = Some(Instant::now());
            state.last_ack_at = None;
            let previous = carrier.replace(socket.clone());
            *self.inner.lock().expect("relay socket lock") = socket;
            self.generation
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            previous
        };
        if let Some(previous) = previous {
            previous.close();
        }
        self.receive_waker.wake();
        self.write_waker.wake();
        self.wait_registration_with_timeout(WS_REGISTRATION_ACK_TIMEOUT)
            .await
    }

    pub fn relay_addr(&self) -> SocketAddr {
        self.relay
    }

    /// Returns the exact relay route bound to this socket so initiator-side
    /// renewal can request a fresh capability for an active draining route.
    pub fn route(&self) -> &str {
        &self.route
    }

    /// Installs the device-authenticated target registration capability and
    /// waits for a relay acknowledgement. The socket retries registration so a
    /// relay that starts late cannot leave a published endpoint unreachable.
    pub async fn register_and_wait(&self, registration: &str) -> Result<(), OpaqueRelayError> {
        validate_registration(registration)?;
        let token = URL_SAFE_NO_PAD
            .decode(registration)
            .map_err(|_| OpaqueRelayError::InvalidRegistration)?;
        {
            let mut state = self
                .registration
                .lock()
                .map_err(|_| OpaqueRelayError::Io("relay registration lock poisoned".into()))?;
            state.token = Some(token);
            state.acknowledged = false;
            state.last_sent = None;
            state.last_ack_at = None;
        }
        self.wait_registration().await?;
        self.ensure_keepalive();
        Ok(())
    }

    async fn wait_registration(&self) -> Result<(), OpaqueRelayError> {
        self.wait_registration_with_timeout(REGISTRATION_ACK_TIMEOUT)
            .await
    }

    async fn wait_registration_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<(), OpaqueRelayError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Err(error) = self.send_registration(true) {
                if error.kind() != io::ErrorKind::WouldBlock {
                    return Err(OpaqueRelayError::Io(error.to_string()));
                }
            }
            if self.is_registered()? {
                return Ok(());
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(OpaqueRelayError::Io(
                    "relay did not acknowledge route registration".into(),
                ));
            }
            let wait = std::cmp::min(REGISTRATION_RETRY_INTERVAL, deadline - now);
            let _ = tokio::time::timeout(wait, self.registration_acknowledged.notified()).await;
            if self.is_registered()? {
                return Ok(());
            }
        }
    }

    fn is_registered(&self) -> Result<bool, OpaqueRelayError> {
        self.registration
            .lock()
            .map(|state| state.acknowledged)
            .map_err(|_| OpaqueRelayError::Io("relay registration lock poisoned".into()))
    }

    fn send_registration_heartbeat(&self) -> io::Result<()> {
        let (packet, carrier) = {
            let mut state = self
                .registration
                .lock()
                .map_err(|_| io::Error::other("relay registration lock poisoned"))?;
            let Some(token) = state.token.as_ref() else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "relay route is not registered",
                ));
            };
            if token_has_expired(token) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "relay route registration expired",
                ));
            }
            let mut packet = Vec::with_capacity(13 + self.route.len() + token.len());
            packet.extend_from_slice(REGISTRATION_MAGIC);
            packet.extend_from_slice(&(self.route.len() as u16).to_be_bytes());
            packet.push(self.role as u8);
            packet.extend_from_slice(&(token.len() as u16).to_be_bytes());
            packet.extend_from_slice(self.route.as_bytes());
            packet.extend_from_slice(token);
            state.last_sent = Some(Instant::now());
            (packet, self.inner())
        };
        carrier.try_send(&quinn::udp::Transmit {
            destination: self.relay,
            ecn: None,
            contents: &packet,
            segment_size: None,
            src_ip: None,
        })
    }

    fn send_registration(&self, force: bool) -> io::Result<()> {
        let (packet, carrier) = {
            let mut state = self
                .registration
                .lock()
                .map_err(|_| io::Error::other("relay registration lock poisoned"))?;
            let Some(token) = state.token.as_ref() else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "relay route is not registered",
                ));
            };
            if state.acknowledged {
                if state
                    .last_sent
                    .is_none_or(|last| last.elapsed() < REGISTRATION_KEEPALIVE_INTERVAL)
                    || token_has_expired(token)
                {
                    return Ok(());
                }
            } else if !force
                && state
                    .last_sent
                    .is_some_and(|last| last.elapsed() < REGISTRATION_RETRY_INTERVAL)
            {
                return Ok(());
            }
            let mut packet = Vec::with_capacity(13 + self.route.len() + token.len());
            packet.extend_from_slice(REGISTRATION_MAGIC);
            packet.extend_from_slice(&(self.route.len() as u16).to_be_bytes());
            packet.push(self.role as u8);
            packet.extend_from_slice(&(token.len() as u16).to_be_bytes());
            packet.extend_from_slice(self.route.as_bytes());
            packet.extend_from_slice(token);
            state.last_sent = Some(Instant::now());
            (packet, self.inner())
        };
        let registration = quinn::udp::Transmit {
            destination: self.relay,
            ecn: None,
            contents: &packet,
            segment_size: None,
            src_ip: None,
        };
        carrier.try_send(&registration)
    }

    fn receive_acknowledgement(&self, packet: &[u8], generation: usize) -> bool {
        if !acknowledgement_matches(packet, &self.route_hash, self.role) {
            return false;
        }
        if let Ok(mut state) = self.registration.lock() {
            if generation != self.generation.load(std::sync::atomic::Ordering::Acquire) {
                return true;
            }
            state.acknowledged = true;
            state.last_ack_at = Some(Instant::now());
            self.registration_acknowledged.notify_waiters();
        }
        true
    }
}

fn acknowledgement_matches(packet: &[u8], route_hash: &[u8; 32], role: RelayRole) -> bool {
    packet.len() == ACK_LENGTH
        && &packet[..8] == ACK_MAGIC
        && packet[8..40] == route_hash[..]
        && packet[40] == role as u8
}

/// 当目标 relay 的 WSS URL 命中环境变量配置的 HTTP/HTTPS 代理时，优先直接走 WebSocket 中继，
/// 避免在仅允许 HTTP 代理出网的沙盒/企业网（如 Muse 云电脑）中每次重连都白白阻塞 3 秒等待必败的直连 UDP。
fn should_prefer_websocket_for_url(
    url: &str,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> bool {
    crate::ws_proxy::resolve_proxy_for_url(url, env_lookup).is_some()
}

#[derive(Debug)]
struct RelayPoller {
    socket: Arc<OpaqueRelaySocket>,
    poller: Pin<Box<dyn UdpPoller>>,
    generation: usize,
}
impl UdpPoller for RelayPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.write_waker.register(cx.waker());
        if self.generation
            != self
                .socket
                .generation
                .load(std::sync::atomic::Ordering::Acquire)
        {
            let generation = self
                .socket
                .generation
                .load(std::sync::atomic::Ordering::Acquire);
            self.poller = self.socket.inner().create_io_poller();
            self.generation = generation;
        }
        let generation = self.generation;
        let result = self.poller.as_mut().poll_writable(cx);
        if generation
            != self
                .socket
                .generation
                .load(std::sync::atomic::Ordering::Acquire)
        {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if matches!(result, Poll::Ready(Err(_))) && self.socket.can_recover_websocket() {
            self.socket.reconnect_needed.notify_one();
            return Poll::Pending;
        }
        result
    }
}

impl AsyncUdpSocket for OpaqueRelaySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let generation = self.generation.load(std::sync::atomic::Ordering::Acquire);
        let poller = self.inner().create_io_poller();
        Box::pin(RelayPoller {
            generation,
            socket: self,
            poller,
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        if let Err(error) = self.send_registration(false) {
            if self.can_recover_websocket() && self.websocket_is_closed() {
                self.reconnect_needed.notify_one();
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            return Err(error);
        }
        let mut packet = Vec::with_capacity(DATA_HEADER + transmit.contents.len());
        packet.extend_from_slice(DATA_MAGIC);
        packet.extend_from_slice(&self.route_hash);
        packet.extend_from_slice(transmit.contents);
        let packet = quinn::udp::Transmit {
            destination: self.relay,
            ecn: transmit.ecn,
            contents: &packet,
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        match self.inner().try_send(&packet) {
            Err(_) if self.can_recover_websocket() && self.websocket_is_closed() => {
                self.reconnect_needed.notify_one();
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            }
            other => other,
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.receive_waker.register(cx.waker());
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::other("relay socket closed")));
        }
        let generation = self.generation.load(std::sync::atomic::Ordering::Acquire);
        // Quinn sizes buffers for QUIC payloads; the carrier also needs room
        // for its envelope, including full-sized PMTU probes.
        let mut packets: Vec<Vec<u8>> = bufs
            .iter()
            .map(|buf| vec![0; (buf.len() + DATA_HEADER).min(65536)])
            .collect();
        let mut carrier_bufs: Vec<IoSliceMut<'_>> = packets
            .iter_mut()
            .map(|packet| IoSliceMut::new(packet))
            .collect();
        let Poll::Ready(result) = self.inner().poll_recv(cx, &mut carrier_bufs, meta) else {
            return Poll::Pending;
        };
        if generation != self.generation.load(std::sync::atomic::Ordering::Acquire) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let count = match result {
            Ok(count) => count,
            Err(_) if self.can_recover_websocket() => {
                self.reconnect_needed.notify_one();
                return Poll::Pending;
            }
            Err(error) => return Poll::Ready(Err(error)),
        };
        let mut accepted = 0;
        let uses_ws = generation > 0;
        for index in 0..count {
            if !uses_ws && meta[index].addr != self.relay {
                continue;
            }
            let received = &carrier_bufs[index][..meta[index].len];
            if self.receive_acknowledgement(received, generation) {
                continue;
            }
            if received.len() <= DATA_HEADER
                || &received[..8] != DATA_MAGIC
                || received[8..DATA_HEADER] != self.route_hash
            {
                continue;
            }
            let payload = &received[DATA_HEADER..];
            if payload.len() > bufs[accepted].len() {
                continue;
            }
            bufs[accepted][..payload.len()].copy_from_slice(payload);
            meta[accepted] = meta[index];
            meta[accepted].len = payload.len();
            meta[accepted].stride = payload.len();
            accepted += 1;
        }
        if accepted == 0 {
            // An ACK or malformed datagram may have been the only packet in
            // this poll. Wake Quinn so it re-arms the socket instead of
            // remaining pending without another readiness edge.
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(Ok(accepted))
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner().local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        // Each carrier payload must contain exactly one relay datagram.
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.inner().may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn full_sized_quic_datagram_has_envelope_headroom() {
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (socket, _) = OpaqueRelaySocket::bind(
            relay.local_addr().unwrap(),
            "headroom",
            RelayRole::Target,
            None,
        )
        .unwrap();
        let mut packet = DATA_MAGIC.to_vec();
        packet.extend_from_slice(&socket.route_hash);
        packet.extend_from_slice(&[7u8; 1472]);
        relay
            .send_to(&packet, socket.local_addr().unwrap())
            .await
            .unwrap();
        let mut payload = [0u8; 1472];
        let mut bufs = [IoSliceMut::new(&mut payload)];
        let mut metadata = [quinn::udp::RecvMeta::default()];
        let count = tokio::time::timeout(
            Duration::from_secs(2),
            futures_util::future::poll_fn(|cx| socket.poll_recv(cx, &mut bufs, &mut metadata)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(count, 1);
        assert_eq!(metadata[0].len, 1472);
        assert_eq!(payload, [7u8; 1472]);
    }

    #[test]
    fn route_and_registration_are_strictly_bounded() {
        assert!(validate_route("session-123.nonce").is_ok());
        assert!(validate_route("").is_err());
        assert!(validate_route("session/escape").is_err());
        assert!(validate_route(&"x".repeat(MAX_ROUTE + 1)).is_err());
        assert!(
            validate_registration(&URL_SAFE_NO_PAD.encode([0_u8; REGISTRATION_TOKEN_BYTES]))
                .is_ok()
        );
        assert!(validate_registration("not-base64").is_err());
        assert!(validate_registration(&URL_SAFE_NO_PAD.encode([0_u8; 39])).is_err());
    }

    #[test]
    fn acknowledgment_is_bound_to_the_exact_route_and_role() {
        let route_hash: [u8; 32] = Sha256::digest(b"session-1").into();
        let mut wrong = Vec::new();
        wrong.extend_from_slice(ACK_MAGIC);
        wrong.extend_from_slice(&Sha256::digest(b"other-route"));
        wrong.push(RelayRole::Initiator as u8);
        assert!(!acknowledgement_matches(
            &wrong,
            &route_hash,
            RelayRole::Initiator
        ));
        let mut matching = Vec::new();
        matching.extend_from_slice(ACK_MAGIC);
        matching.extend_from_slice(&route_hash);
        matching.push(RelayRole::Initiator as u8);
        assert!(acknowledgement_matches(
            &matching,
            &route_hash,
            RelayRole::Initiator
        ));
    }

    #[tokio::test]
    async fn dropped_websocket_carrier_automatically_reconnects_and_reauthenticates() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_url = format!("ws://{}/v1/relay/ws", listener.local_addr().unwrap());
        let route = "keepalive-ws-route";
        let route_hash: [u8; 32] = Sha256::digest(route.as_bytes()).into();
        let mut ack = Vec::with_capacity(ACK_LENGTH);
        ack.extend_from_slice(ACK_MAGIC);
        ack.extend_from_slice(&route_hash);
        ack.push(RelayRole::Target as u8);

        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_connections = connections.clone();
        let server_ack = ack.clone();
        let (drop_ws1_tx, drop_ws1_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            // Connection 1: accept registration, send ACK, then close when signaled.
            let (tcp1, _) = listener.accept().await.unwrap();
            let mut ws1 = tokio_tungstenite::accept_async(tcp1).await.unwrap();
            let first = ws1.next().await.unwrap().unwrap();
            assert!(matches!(first, Message::Binary(ref b) if b.starts_with(REGISTRATION_MAGIC)));
            server_connections.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ws1.send(Message::Binary(server_ack.clone())).await.unwrap();
            let _ = drop_ws1_rx.await;
            let _ = ws1.close(None).await;
            drop(ws1);

            // Connection 2: automatic reconnect re-sends registration and receives forwarded data.
            let (tcp2, _) = listener.accept().await.unwrap();
            let mut ws2 = tokio_tungstenite::accept_async(tcp2).await.unwrap();
            let second = ws2.next().await.unwrap().unwrap();
            assert!(matches!(second, Message::Binary(ref b) if b.starts_with(REGISTRATION_MAGIC)));
            server_connections.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ws2.send(Message::Binary(server_ack)).await.unwrap();

            let mut data = DATA_MAGIC.to_vec();
            data.extend_from_slice(&route_hash);
            data.extend_from_slice(b"recovered-payload");
            ws2.send(Message::Binary(data)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let relay_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (socket, _) = OpaqueRelaySocket::bind(
            relay_udp.local_addr().unwrap(),
            route,
            RelayRole::Target,
            None,
        )
        .unwrap();
        socket.set_websocket_url(&ws_url).unwrap();
        let token = URL_SAFE_NO_PAD.encode([0_u8; REGISTRATION_TOKEN_BYTES]);

        // Drive `poll_recv` concurrently, mirroring Quinn's `EndpointDriver`.
        let recv_socket = socket.clone();
        let reader = tokio::spawn(async move {
            let mut payload = [0u8; 64];
            let mut bufs = [IoSliceMut::new(&mut payload)];
            let mut metadata = [quinn::udp::RecvMeta::default()];
            let count = futures_util::future::poll_fn(|cx| {
                recv_socket.poll_recv(cx, &mut bufs, &mut metadata)
            })
            .await
            .unwrap();
            assert_eq!(count, 1);
            payload[..metadata[0].len].to_vec()
        });

        socket.register_websocket(&token).await.unwrap();
        // Now trigger server-side idle close on ws1; `poll_recv` should seamlessly recover onto ws2.
        let _ = drop_ws1_tx.send(());

        let received = tokio::time::timeout(Duration::from_secs(3), reader)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, b"recovered-payload");
        assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 2);
        socket.close();
        server.await.unwrap();
    }

    fn encode_test_token(expiry_secs: u64) -> (Vec<u8>, String) {
        let mut token = vec![0_u8; REGISTRATION_TOKEN_BYTES];
        token[..8].copy_from_slice(&expiry_secs.to_be_bytes());
        let b64 = URL_SAFE_NO_PAD.encode(&token);
        (token, b64)
    }

    #[tokio::test]
    async fn relay_health_tracks_ack_freshness_and_token_remaining() {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let (future_token, future_b64) = encode_test_token(now_secs + 300);
        let (expired_token, _) = encode_test_token(now_secs.saturating_sub(10));

        assert_eq!(token_remaining(&expired_token), Some(Duration::ZERO));
        assert!(token_remaining(&future_token).is_some_and(|d| d >= Duration::from_secs(290)));

        let relay_addr: SocketAddr = "127.0.0.1:19443".parse().unwrap();
        let (socket, _) = OpaqueRelaySocket::bind(
            relay_addr,
            "health-route",
            RelayRole::Target,
            Some(&future_b64),
        )
        .unwrap();

        // Must be unhealthy before initial ACK arrives.
        assert!(!socket.is_healthy());
        assert!(socket
            .token_remaining()
            .is_some_and(|d| d >= Duration::from_secs(290)));

        // Receiving a matching ACK marks the socket healthy.
        let mut ack = ACK_MAGIC.to_vec();
        ack.extend_from_slice(&socket.route_hash);
        ack.push(RelayRole::Target as u8);
        assert!(socket.receive_acknowledgement(&ack, 0));
        assert!(socket.is_healthy());

        // Exceeding REGISTRATION_ACK_STALE_AFTER simulates a blackholed NAT rebind.
        socket.registration.lock().unwrap().last_ack_at =
            Some(Instant::now() - REGISTRATION_ACK_STALE_AFTER - Duration::from_secs(1));
        assert!(!socket.is_healthy());

        // Expired capability tokens also report unhealthy even with a recent ACK.
        {
            let mut reg = socket.registration.lock().unwrap();
            reg.last_ack_at = Some(Instant::now());
            reg.token = Some(expired_token);
        }
        assert!(!socket.is_healthy());
        assert_eq!(socket.token_remaining(), Some(Duration::ZERO));

        socket.close();
        assert!(!socket.is_healthy());
        assert_eq!(socket.token_remaining(), None);
    }

    #[tokio::test]
    async fn route_returns_bound_relay_route() {
        let relay_addr: SocketAddr = "127.0.0.1:19443".parse().unwrap();
        let (socket, _) = OpaqueRelaySocket::bind(
            relay_addr,
            "bound-route-123",
            RelayRole::Initiator,
            None,
        )
        .unwrap();
        assert_eq!(socket.route(), "bound-route-123");
    }

    #[test]
    fn prefer_websocket_when_proxy_applies_to_relay_url() {
        let lookup_with_proxy = |k: &str| match k {
            "https_proxy" => Some("http://hatch-egress-proxy:3128".to_owned()),
            "no_proxy" => Some("localhost,127.0.0.1,.internal.local".to_owned()),
            _ => None,
        };
        assert!(should_prefer_websocket_for_url(
            "wss://relay.example.org/v1/relay/ws",
            lookup_with_proxy
        ));
        assert!(!should_prefer_websocket_for_url(
            "wss://relay.internal.local/v1/relay/ws",
            lookup_with_proxy
        ));
        assert!(!should_prefer_websocket_for_url(
            "wss://relay.example.org/v1/relay/ws",
            |_| None
        ));
    }

    #[tokio::test]
    async fn register_with_fallback_skips_udp_wait_when_proxy_is_configured() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_url = format!("ws://{}/v1/relay/ws", listener.local_addr().unwrap());
        let route = "proxy-fastpath-route";
        let route_hash: [u8; 32] = Sha256::digest(route.as_bytes()).into();
        let mut ack = Vec::with_capacity(ACK_LENGTH);
        ack.extend_from_slice(ACK_MAGIC);
        ack.extend_from_slice(&route_hash);
        ack.push(RelayRole::Target as u8);

        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let first = ws.next().await.unwrap().unwrap();
            assert!(matches!(first, Message::Binary(ref b) if b.starts_with(REGISTRATION_MAGIC)));
            ws.send(Message::Binary(ack)).await.unwrap();
            let _ = done_rx.await;
            let _ = ws.close(None).await;
        });

        // 绑定一个只收不回的 UDP 黑洞，若未跳过 3s UDP 等待则会明显超时或超过 1.5s。
        let blackhole_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (socket, _) = OpaqueRelaySocket::bind(
            blackhole_udp.local_addr().unwrap(),
            route,
            RelayRole::Target,
            None,
        )
        .unwrap();
        socket.set_websocket_url(&ws_url).unwrap();
        let token = URL_SAFE_NO_PAD.encode([0_u8; REGISTRATION_TOKEN_BYTES]);

        // 与 `CtunEndpoint` 中 Quinn EndpointDriver 相同，并发驱动 `poll_recv` 以消费 AIXACK02 回包。
        let recv_socket = socket.clone();
        let reader = tokio::spawn(async move {
            let mut payload = [0u8; 64];
            let mut bufs = [IoSliceMut::new(&mut payload)];
            let mut metadata = [quinn::udp::RecvMeta::default()];
            let _ = futures_util::future::poll_fn(|cx| {
                recv_socket.poll_recv(cx, &mut bufs, &mut metadata)
            })
            .await;
        });

        let started = Instant::now();
        socket
            .register_with_fallback_with_env(&token, |k| {
                (k == "http_proxy").then(|| "http://mock-proxy:3128".to_owned())
            })
            .await
            .unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(1500),
            "expected proxy fast-path to skip 3s UDP wait, took {elapsed:?}"
        );
        assert!(socket.uses_websocket());
        let _ = done_tx.send(());
        socket.close();
        let _ = reader.await;
        server.await.unwrap();
    }
}
