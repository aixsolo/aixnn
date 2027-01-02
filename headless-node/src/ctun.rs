//! CTUN is Aixnn's encrypted application transport.  It is QUIC/TLS 1.3,
//! not an IP tunnel: it never creates a TUN device, changes routes, or carries
//! arbitrary L3 packets.  Its relay adapter forwards opaque UDP ciphertext,
//! but cannot construct or inspect `CtunFrame`.
use futures_util::{
    future::BoxFuture,
    stream::{FuturesOrdered, FuturesUnordered},
    StreamExt,
};
use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, Endpoint, EndpointConfig, Runtime, ServerConfig,
    TransportConfig,
};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    client::WebPkiServerVerifier,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    CertificateError, DigitallySignedStruct, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

const MAGIC: &[u8; 4] = b"AXCT";
const VERSION: u8 = 1;
const MAX_METADATA: usize = 4096;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
// Allow 15s per bidirectional stream read so larger Media/screenshot frames can
// reassemble across high-RTT WAN relays without hitting silent slowloris drops,
// while still bounding incomplete streams that omit FIN.
const STREAM_READ_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PENDING_READS: usize = 4;
const MAX_PENDING_HANDSHAKES: usize = 32;

/// The only streams CTUN accepts.  These are application channels, never IP.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CtunStreamKind {
    Control,
    Terminal,
    Sftp,
    TcpForward,
    Usb,
    Bulk,
    /// End-to-end screen/media frames. This is deliberately distinct from
    /// `Bulk`: receivers must parse the bounded media envelope before using
    /// any bytes as image data.
    Media,
    /// Typed native desktop-input events. This channel never accepts generic
    /// commands or serialized input payloads from the WebView.
    DesktopInput,
    Clipboard,
    /// Grant-scoped SOCKS5 TCP proxy stream; carries typed open/data/close
    /// messages only and is not an IP tunnel.
    NetworkProxy,
}
impl CtunStreamKind {
    const DEVICE_STREAMS: &'static [Self] = &[
        Self::Control,
        Self::Terminal,
        Self::Sftp,
        Self::TcpForward,
        Self::Usb,
        Self::Bulk,
        Self::Media,
        Self::DesktopInput,
        Self::Clipboard,
        Self::NetworkProxy,
    ];
    fn wire(self) -> u8 {
        match self {
            Self::Control => 1,
            Self::Terminal => 2,
            Self::Sftp => 3,
            Self::TcpForward => 4,
            Self::Usb => 5,
            Self::Bulk => 6,
            Self::Media => 7,
            Self::DesktopInput => 8,
            Self::Clipboard => 9,
            Self::NetworkProxy => 10,
        }
    }
    fn from_wire(value: u8) -> Result<Self, CtunError> {
        match value {
            1 => Ok(Self::Control),
            2 => Ok(Self::Terminal),
            3 => Ok(Self::Sftp),
            4 => Ok(Self::TcpForward),
            5 => Ok(Self::Usb),
            6 => Ok(Self::Bulk),
            7 => Ok(Self::Media),
            8 => Ok(Self::DesktopInput),
            9 => Ok(Self::Clipboard),
            10 => Ok(Self::NetworkProxy),
            _ => Err(CtunError::MalformedFrame("unknown stream kind")),
        }
    }
    fn priority(self) -> i32 {
        match self {
            Self::Control => 100,
            Self::Terminal => 80,
            Self::Sftp | Self::TcpForward | Self::Usb | Self::NetworkProxy => 40,
            Self::Media => 20,
            Self::DesktopInput => 90,
            Self::Clipboard => 60,
            Self::Bulk => 1,
        }
    }
    pub fn max_payload(self) -> usize {
        match self {
            Self::Bulk | Self::Media => 8 * 1024 * 1024,
            // Input is one compact, typed native event. A hard bound prevents
            // the desktop channel from becoming a general data transport.
            Self::DesktopInput => 256,
            Self::Clipboard => 64 * 1024 + 16,
            _ => 1024 * 1024,
        }
    }
}

/// Bound into every stream header, so a captured QUIC connection cannot turn a
/// grant for one session into a stream in another session.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct GrantBinding {
    pub session_grant_id: String,
    pub access_grant_id: String,
    pub nonce: String,
}
impl GrantBinding {
    pub fn validate_shape(&self) -> Result<(), CtunError> {
        if self.session_grant_id.is_empty()
            || self.access_grant_id.is_empty()
            || self.nonce.len() < 16
            || [
                self.session_grant_id.len(),
                self.access_grant_id.len(),
                self.nonce.len(),
            ]
            .iter()
            .any(|n| *n > u16::MAX as usize)
        {
            return Err(CtunError::GrantDenied);
        }
        Ok(())
    }
}

pub trait GrantAuthorizer: Send + Sync + 'static {
    fn authorize(&self, binding: &GrantBinding, kind: CtunStreamKind) -> Result<(), CtunError>;
}

/// Small concrete policy adapter for the transport boundary.  Production code
/// should implement `GrantAuthorizer` by rechecking the durable grant state;
/// revocation takes effect before the next stream is opened or accepted.
#[derive(Default)]
pub struct GrantRegistry {
    active: Mutex<HashMap<GrantBinding, HashSet<CtunStreamKind>>>,
}
impl GrantRegistry {
    /// Convenience for a complete session grant. Prefer `allow_scoped` when
    /// a session grant permits only a subset of CTUN channels.
    pub fn allow(&self, binding: GrantBinding) {
        self.allow_scoped(binding, CtunStreamKind::DEVICE_STREAMS);
    }
    pub fn allow_scoped(&self, binding: GrantBinding, kinds: &[CtunStreamKind]) {
        self.active
            .lock()
            .expect("grant registry lock")
            .insert(binding, kinds.iter().copied().collect());
    }
    pub fn revoke(&self, binding: &GrantBinding) {
        self.active
            .lock()
            .expect("grant registry lock")
            .remove(binding);
    }
}
impl GrantAuthorizer for GrantRegistry {
    fn authorize(&self, binding: &GrantBinding, kind: CtunStreamKind) -> Result<(), CtunError> {
        binding.validate_shape()?;
        if self
            .active
            .lock()
            .map_err(|_| CtunError::GrantDenied)?
            .get(binding)
            .is_some_and(|kinds| kinds.contains(&kind))
        {
            Ok(())
        } else {
            Err(CtunError::GrantDenied)
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CtunError {
    #[error("CTUN grant is absent, expired, revoked, or does not authorize this stream")]
    GrantDenied,
    #[error("malformed CTUN frame: {0}")]
    MalformedFrame(&'static str),
    #[error("CTUN payload exceeds stream limit")]
    PayloadTooLarge,
    #[error("desktop preview receipts stalled")]
    PreviewStalled,
    #[error("desktop input rate limit exceeded")]
    InputRateLimited,
    #[error("QUIC transport: {0}")]
    Transport(#[from] quinn::ConnectionError),
    #[error("QUIC connection attempt timed out")]
    ConnectTimeout,
    #[error("QUIC write: {0}")]
    Write(#[from] quinn::WriteError),
    #[error("QUIC read: {0}")]
    Read(#[from] quinn::ReadToEndError),
    #[error("certificate setup: {0}")]
    Certificate(String),
}

/// A frame's payload is encrypted end-to-end by QUIC.  This type is only
/// available after TLS termination at the endpoint, never at a relay.
#[derive(Clone, Eq, PartialEq)]
pub struct CtunFrame {
    pub kind: CtunStreamKind,
    pub binding: GrantBinding,
    pub payload: Vec<u8>,
}

impl CtunFrame {
    pub fn encode(&self) -> Result<Vec<u8>, CtunError> {
        encode(self)
    }

    pub fn decode(data: &[u8]) -> Result<Self, CtunError> {
        decode(data)
    }
}

impl std::fmt::Debug for CtunFrame {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output
            .debug_struct("CtunFrame")
            .field("kind", &self.kind)
            .field("binding", &self.binding)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

/// Marker for a relay boundary: relay implementations should only forward
/// `OpaqueRelayDatagram` bytes and have no API returning `CtunFrame`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpaqueRelayDatagram(pub Vec<u8>);

type PendingAccepts = FuturesUnordered<BoxFuture<'static, Result<Connection, bool>>>;

pub struct CtunEndpoint {
    endpoint: Endpoint,
    certificate_fingerprint: String,
    relay_socket: Option<Arc<crate::opaque_relay::OpaqueRelaySocket>>,
    pending_accepts: tokio::sync::Mutex<PendingAccepts>,
}
impl CtunEndpoint {
    /// Binds an endpoint identity supplied by enrollment/provisioning.  The
    /// caller distributes `certificate` to peers through an authenticated
    /// control-plane path, where it is pinned with `pinned_client`.  No trust
    /// store fallback exists and TLS identity never replaces grant validation.
    pub fn bind_pinned_identity(
        certificate: CertificateDer<'static>,
        key: PrivatePkcs8KeyDer<'static>,
        bind_addr: SocketAddr,
    ) -> Result<Self, CtunError> {
        let runtime = quinn::default_runtime()
            .ok_or_else(|| CtunError::Certificate("QUIC runtime unavailable".into()))?;
        let socket = std::net::UdpSocket::bind(bind_addr)
            .map_err(|e| CtunError::Certificate(e.to_string()))?;
        Self::bind_pinned_identity_with_socket(certificate, key, socket, runtime)
    }

    /// Binds Quinn around a socket that has already performed native network
    /// discovery (for example an RFC 5389 Binding request). Keeping ownership
    /// of the same socket preserves the observed NAT mapping's local port.
    pub fn bind_pinned_identity_with_socket(
        certificate: CertificateDer<'static>,
        key: PrivatePkcs8KeyDer<'static>,
        socket: std::net::UdpSocket,
        runtime: Arc<dyn Runtime>,
    ) -> Result<Self, CtunError> {
        socket
            .set_nonblocking(true)
            .map_err(|error| CtunError::Certificate(error.to_string()))?;
        let socket: Arc<dyn AsyncUdpSocket> = runtime
            .wrap_udp_socket(socket)
            .map_err(|e| CtunError::Certificate(e.to_string()))?;
        Self::bind_pinned_identity_with_abstract_socket(certificate, key, socket, runtime)
    }

    pub fn bind_pinned_identity_with_abstract_socket(
        certificate: CertificateDer<'static>,
        key: PrivatePkcs8KeyDer<'static>,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
    ) -> Result<Self, CtunError> {
        let server = ServerConfig::with_single_cert(vec![certificate.clone()], key.into())
            .map_err(|e| CtunError::Certificate(e.to_string()))?;
        Self::bind_with_server_config(server, &certificate, socket, runtime, None)
    }

    pub fn bind_mutually_pinned_identity(
        certificate: CertificateDer<'static>,
        key: PrivatePkcs8KeyDer<'static>,
        peer: CertificateDer<'static>,
        socket: std::net::UdpSocket,
        runtime: Arc<dyn Runtime>,
    ) -> Result<Self, CtunError> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(peer)
            .map_err(|error| CtunError::Certificate(error.to_string()))?;
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|error| CtunError::Certificate(error.to_string()))?;
        let tls = rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![certificate.clone()], key.into())
            .map_err(|error| CtunError::Certificate(error.to_string()))?;
        let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
            .map_err(|error| CtunError::Certificate(error.to_string()))?;
        let server = ServerConfig::with_crypto(Arc::new(quic));
        socket
            .set_nonblocking(true)
            .map_err(|error| CtunError::Certificate(error.to_string()))?;
        let socket: Arc<dyn AsyncUdpSocket> = runtime
            .wrap_udp_socket(socket)
            .map_err(|e| CtunError::Certificate(e.to_string()))?;
        Self::bind_with_server_config(server, &certificate, socket, runtime, None)
    }

    fn bind_with_server_config(
        mut server: ServerConfig,
        certificate: &CertificateDer<'static>,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
        relay_socket: Option<Arc<crate::opaque_relay::OpaqueRelaySocket>>,
    ) -> Result<Self, CtunError> {
        configure_transport(&mut server.transport, relay_socket.is_some());
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server),
            socket,
            runtime,
        )
        .map_err(|e| CtunError::Certificate(e.to_string()))?;
        Ok(Self {
            endpoint,
            certificate_fingerprint: fingerprint(certificate),
            relay_socket,
            pending_accepts: tokio::sync::Mutex::new(FuturesUnordered::new()),
        })
    }

    /// Binds the same endpoint identity to an opaque relay socket. QUIC/TLS
    /// remains terminated by the peer endpoint; the relay only sees packets.
    pub fn bind_pinned_identity_via_relay(
        certificate: CertificateDer<'static>,
        key: PrivatePkcs8KeyDer<'static>,
        relay: SocketAddr,
        route: &str,
    ) -> Result<Self, CtunError> {
        let url = std::env::var("AIXNN_OPAQUE_RELAY_WEBSOCKET_URL").ok();
        Self::bind_pinned_identity_via_relay_with_websocket(
            certificate,
            key,
            relay,
            route,
            url.as_deref(),
        )
    }

    pub fn bind_pinned_identity_via_relay_with_websocket(
        certificate: CertificateDer<'static>,
        key: PrivatePkcs8KeyDer<'static>,
        relay: SocketAddr,
        route: &str,
        websocket_url: Option<&str>,
    ) -> Result<Self, CtunError> {
        let server = ServerConfig::with_single_cert(vec![certificate.clone()], key.into())
            .map_err(|e| CtunError::Certificate(e.to_string()))?;
        let (socket, runtime) = crate::opaque_relay::OpaqueRelaySocket::bind(
            relay,
            route,
            crate::opaque_relay::RelayRole::Target,
            None,
        )
        .map_err(|e| CtunError::Certificate(e.to_string()))?;
        if let Some(url) = websocket_url {
            socket
                .set_websocket_url(url)
                .map_err(|e| CtunError::Certificate(e.to_string()))?;
        }
        Self::bind_with_server_config(server, &certificate, socket.clone(), runtime, Some(socket))
    }

    pub async fn register_relay(&self, registration: &str) -> Result<(), CtunError> {
        let socket = self
            .relay_socket
            .as_ref()
            .ok_or_else(|| CtunError::Certificate("endpoint is not relay-backed".into()))?;
        socket
            .register_with_fallback(registration)
            .await
            .map_err(|error| CtunError::Certificate(error.to_string()))
    }

    pub async fn register_relay_websocket(&self, registration: &str) -> Result<(), CtunError> {
        let socket = self
            .relay_socket
            .as_ref()
            .ok_or_else(|| CtunError::Certificate("endpoint is not relay-backed".into()))?;
        socket
            .register_websocket(registration)
            .await
            .map_err(|error| CtunError::Certificate(error.to_string()))
    }

    pub fn local_addr(&self) -> Result<SocketAddr, CtunError> {
        self.endpoint
            .local_addr()
            .map_err(|e| CtunError::Certificate(e.to_string()))
    }
    pub fn certificate_fingerprint(&self) -> &str {
        &self.certificate_fingerprint
    }

    /// Returns whether the backing opaque relay registration is healthy (or true
    /// when this endpoint is not relay-backed).
    pub fn is_relay_healthy(&self) -> bool {
        self.relay_socket
            .as_ref()
            .is_none_or(|socket| socket.is_healthy())
    }

    /// Returns the remaining validity of the backing relay token, if any.
    pub fn relay_token_remaining(&self) -> Option<Duration> {
        self.relay_socket
            .as_ref()
            .and_then(|socket| socket.token_remaining())
    }
    pub async fn accept(
        &self,
        authorizer: Arc<dyn GrantAuthorizer>,
    ) -> Result<CtunConnection, CtunError> {
        // Candidates are dialed together. Keep in-progress handshakes on the
        // endpoint across accept() calls so completing or filtering one path
        // never aborts sibling handshakes that are still completing.
        let mut pending = self.pending_accepts.lock().await;
        loop {
            tokio::select! {
                incoming = self.endpoint.accept(), if pending.len() < MAX_PENDING_HANDSHAKES => {
                    let Some(incoming) = incoming else {
                        return Err(CtunError::Transport(quinn::ConnectionError::LocallyClosed));
                    };
                    pending.push(Box::pin(async move {
                        match tokio::time::timeout(CONNECT_TIMEOUT, incoming).await {
                            Ok(Ok(connection)) => Ok(connection),
                            Ok(Err(quinn::ConnectionError::LocallyClosed)) => Err(true),
                            _ => Err(false),
                        }
                    }));
                }
                Some(result) = pending.next(), if !pending.is_empty() => {
                    match result {
                        Ok(connection) => return Ok(CtunConnection::new(connection, authorizer)),
                        Err(true) => {
                            return Err(CtunError::Transport(quinn::ConnectionError::LocallyClosed));
                        }
                        Err(false) => {}
                    }
                }
            }
        }
    }

    /// Stops accepting new direct connections. Existing `CtunConnection`s
    /// retain their own QUIC handle and must be revoked/closed separately.
    pub fn close(&self) {
        if let Some(relay) = &self.relay_socket {
            relay.close();
        }
        self.endpoint.close(0_u32.into(), b"ctun endpoint stopped");
    }
}
fn bbr_controller() -> Arc<quinn::congestion::BbrConfig> {
    // Use BBR instead of CUBIC so random cross-border/Wi-Fi UDP packet loss (10-20%)
    // does not collapse cwnd to 2 packets and stall 100KB+ desktop Media frames.
    let mut bbr = quinn::congestion::BbrConfig::default();
    bbr.initial_window(64 * 1024);
    Arc::new(bbr)
}

fn configure_transport(slot: &mut Arc<TransportConfig>, via_relay: bool) {
    let config = Arc::get_mut(slot).expect("new server config transport");
    config.congestion_controller_factory(bbr_controller());
    if via_relay {
        // OpaqueRelaySocket adds a 40-byte DATA_HEADER, so keeping QUIC payload at 1200 bytes
        // yields 1240-byte UDP / 1268-byte IPv4 datagrams that fit safely inside 1492 PPPoE
        // and 1280 VPN/IPv6 MTUs with zero PMTU probe blackholing.
        config.initial_mtu(1200);
        config.mtu_discovery_config(None);
    }
    config.max_concurrent_bidi_streams(64_u8.into());
    config.max_concurrent_uni_streams(1_u8.into());
    config.stream_receive_window((1024 * 1024_u32).into());
    config.receive_window((8 * 1024 * 1024_u32).into());
    // 高延迟/高丢包中继链路需要更大的空闲容错窗口：5s 保活配合 120s 空闲超时，
    // 容忍连续 24 个心跳周期的极端突发丢包抖动而不误断已建立的 QUIC 会话。
    config.max_idle_timeout(Some(
        Duration::from_secs(120)
            .try_into()
            .expect("valid idle timeout"),
    ));
}
fn client_transport_config(via_relay: bool) -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport.congestion_controller_factory(bbr_controller());
    if via_relay {
        // Match server-side relay MTU cap so initiator probes/packets also stay <= 1240 UDP bytes.
        transport.initial_mtu(1200);
        transport.mtu_discovery_config(None);
    }
    transport.max_concurrent_bidi_streams(64_u8.into());
    transport.max_concurrent_uni_streams(1_u8.into());
    transport.stream_receive_window((1024 * 1024_u32).into());
    transport.receive_window((8 * 1024 * 1024_u32).into());
    // 与服务端保持一致：5 秒保活间隔配合 120 秒空闲超时，容纳高丢包中继极端抖动。
    transport.max_idle_timeout(Some(
        Duration::from_secs(120)
            .try_into()
            .expect("valid idle timeout"),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    Arc::new(transport)
}

#[derive(Debug)]
struct ExactServerPin {
    expected: CertificateDer<'static>,
    verifier: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for ExactServerPin {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if certificate != &self.expected {
            return Err(CertificateError::UnknownIssuer.into());
        }
        self.verifier
            .verify_server_cert(certificate, intermediates, server_name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier
            .verify_tls12_signature(message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier
            .verify_tls13_signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

fn pinned_client_builder(
    expected: CertificateDer<'static>,
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert>, CtunError>
{
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(expected.clone())
        .map_err(|error| CtunError::Certificate(error.to_string()))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|error| CtunError::Certificate(error.to_string()))?;
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| CtunError::Certificate(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ExactServerPin { expected, verifier })))
}

fn quic_client_config(
    tls: rustls::ClientConfig,
    via_relay: bool,
) -> Result<ClientConfig, CtunError> {
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|error| CtunError::Certificate(error.to_string()))?;
    let mut config = ClientConfig::new(Arc::new(quic));
    config.transport_config(client_transport_config(via_relay));
    Ok(config)
}

pub fn pinned_client_config(cert: CertificateDer<'static>) -> Result<ClientConfig, CtunError> {
    quic_client_config(pinned_client_builder(cert)?.with_no_client_auth(), false)
}

pub fn pinned_client_config_via_relay(
    cert: CertificateDer<'static>,
) -> Result<ClientConfig, CtunError> {
    quic_client_config(pinned_client_builder(cert)?.with_no_client_auth(), true)
}

pub fn pinned_client(cert: CertificateDer<'static>) -> Result<Endpoint, CtunError> {
    pinned_client_for_family(cert, false)
}
pub fn pinned_client_for(
    cert: CertificateDer<'static>,
    remote: SocketAddr,
) -> Result<Endpoint, CtunError> {
    pinned_client_for_family(cert, remote.is_ipv6())
}

/// A Mesh peer presents the very certificate advertised in its authenticated
/// rendezvous offer. Ordinary CTUN device sessions keep the existing TLS mode.
pub fn mutually_pinned_client(
    peer: CertificateDer<'static>,
    certificate: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    socket: std::net::UdpSocket,
) -> Result<Endpoint, CtunError> {
    let tls = pinned_client_builder(peer)?
        .with_client_auth_cert(vec![certificate], key.into())
        .map_err(|error| CtunError::Certificate(error.to_string()))?;
    let config = quic_client_config(tls, false)?;
    let runtime = quinn::default_runtime()
        .ok_or_else(|| CtunError::Certificate("QUIC runtime unavailable".into()))?;
    let mut endpoint = Endpoint::new(EndpointConfig::default(), None, socket, runtime)
        .map_err(|error| CtunError::Certificate(error.to_string()))?;
    endpoint.set_default_client_config(config);
    Ok(endpoint)
}
fn pinned_client_for_family(
    cert: CertificateDer<'static>,
    ipv6: bool,
) -> Result<Endpoint, CtunError> {
    let config = pinned_client_config(cert)?;
    let bind_ip = if ipv6 {
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    let mut endpoint = Endpoint::client(SocketAddr::new(bind_ip, 0))
        .map_err(|e| CtunError::Certificate(e.to_string()))?;
    endpoint.set_default_client_config(config);
    Ok(endpoint)
}

pub async fn pinned_client_via_relay(
    cert: CertificateDer<'static>,
    relay: SocketAddr,
    route: &str,
    registration: &str,
    websocket_url: Option<&str>,
) -> Result<(Endpoint, Arc<crate::opaque_relay::OpaqueRelaySocket>), CtunError> {
    let config = pinned_client_config_via_relay(cert)?;
    let runtime = quinn::default_runtime()
        .ok_or_else(|| CtunError::Certificate("QUIC runtime unavailable".into()))?;
    let (socket, _) = crate::opaque_relay::OpaqueRelaySocket::bind(
        relay,
        route,
        crate::opaque_relay::RelayRole::Initiator,
        Some(registration),
    )
    .map_err(|e| CtunError::Certificate(e.to_string()))?;
    let mut endpoint = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        socket.clone(),
        runtime,
    )
    .map_err(|e| CtunError::Certificate(e.to_string()))?;
    endpoint.set_default_client_config(config);
    if let Some(url) = websocket_url {
        socket
            .set_websocket_url(url)
            .map_err(|e| CtunError::Certificate(e.to_string()))?;
    }
    socket
        .register_with_fallback(registration)
        .await
        .map_err(|e| CtunError::Certificate(e.to_string()))?;
    Ok((endpoint, socket))
}

pub async fn connect_pinned(
    client: &Endpoint,
    address: SocketAddr,
    authorizer: Arc<dyn GrantAuthorizer>,
) -> Result<CtunConnection, CtunError> {
    connect_pinned_with_timeout(client, address, authorizer, CONNECT_TIMEOUT).await
}

pub async fn connect_pinned_with_timeout(
    client: &Endpoint,
    address: SocketAddr,
    authorizer: Arc<dyn GrantAuthorizer>,
    timeout: Duration,
) -> Result<CtunConnection, CtunError> {
    let connecting = client
        .connect(address, "localhost")
        .map_err(|e| CtunError::Certificate(e.to_string()))?;
    let connection = tokio::time::timeout(timeout, connecting)
        .await
        .map_err(|_| CtunError::ConnectTimeout)??;
    let mut connection = CtunConnection::new(connection, authorizer);
    connection.endpoint = Some(client.clone());
    Ok(connection)
}

type ReceivedFrame = (CtunFrame, quinn::SendStream);
type PendingFrameReads = FuturesOrdered<BoxFuture<'static, Result<Option<ReceivedFrame>, CtunError>>>;

pub struct CtunConnection {
    endpoint: Option<Endpoint>,
    connection: Connection,
    authorizer: Arc<dyn GrantAuthorizer>,
    receiving: Arc<tokio::sync::Mutex<PendingFrameReads>>,
}
impl Clone for CtunConnection {
    fn clone(&self) -> Self {
        Self {
            endpoint: self.endpoint.clone(),
            connection: self.connection.clone(),
            authorizer: self.authorizer.clone(),
            receiving: self.receiving.clone(),
        }
    }
}
impl CtunConnection {
    fn new(connection: Connection, authorizer: Arc<dyn GrantAuthorizer>) -> Self {
        Self {
            endpoint: None,
            connection,
            authorizer,
            receiving: Arc::new(tokio::sync::Mutex::new(FuturesOrdered::new())),
        }
    }
    pub fn stable_id(&self) -> usize {
        self.connection.stable_id()
    }
    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    /// Per-connection progress from decoded peer frames. Local sends and
    /// retransmissions cannot make an unreachable peer look responsive.
    pub fn peer_progress(&self) -> u64 {
        let rx = self.connection.stats().frame_rx;
        rx.acks.wrapping_add(rx.stream).wrapping_add(rx.ping)
    }

    /// Returns the current QUIC smoothed round-trip time for this live connection.
    /// Lock-free and zero extra wire traffic; QUIC keepalive keeps it fresh even on idle tabs.
    pub fn rtt(&self) -> Duration {
        self.connection.rtt()
    }

    pub fn matches_peer_certificate(&self, expected: &CertificateDer<'static>) -> bool {
        self.connection
            .peer_identity()
            .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
            .is_some_and(|chain| chain.first() == Some(expected))
    }
    /// Transport metadata used only for endpoint-side network admission.
    /// It is never an authorization identity or a browser-visible value.
    pub fn remote_addr(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    /// Completes when the underlying QUIC connection has closed. The caller
    /// owns the decision whether an active, still-authorized session may be
    /// re-nominated; this method does not reopen anything by itself.
    pub async fn closed(&self) {
        self.connection.closed().await;
    }

    /// Dedicated desktop preview lane. One stream per direction, separate from
    /// ordered RPC responses. The application checks the exact binding again
    /// after decoding the subscription and on every frame.
    pub fn check_preview(&self, binding: &GrantBinding) -> Result<(), CtunError> {
        self.authorizer.authorize(binding, CtunStreamKind::Media)
    }

    /// Best-effort cumulative receipt for the single desktop preview. This
    /// carries no control action and cannot compete with ordered input RPCs.
    pub fn acknowledge_preview(&self, token: u32, received: u32) {
        let mut bytes = [0u8; 12];
        bytes[..4].copy_from_slice(b"AXV1");
        bytes[4..8].copy_from_slice(&token.to_be_bytes());
        bytes[8..].copy_from_slice(&received.to_be_bytes());
        let _ = self.connection.send_datagram(bytes.to_vec().into());
    }

    pub fn supports_preview_receipts(&self) -> bool {
        self.connection.max_datagram_size().is_some_and(|size| size >= 12)
    }

    /// Wait before encoding more interdependent pictures. A lost receipt
    /// costs at most one probe interval. A newer receipt covers all older ones.
    pub async fn preview_credit(
        &self,
        token: u32,
        sent: u32,
        received: &mut u32,
        limit: u32,
    ) -> Result<(), CtunError> {
        let limit = limit.max(1);
        let pending = sent.saturating_sub(*received);
        if pending < limit {
            return Ok(());
        }
        // Cumulative receipts can themselves be lost. Allow two probes,
        // then wait for progress instead of queueing another stale frame
        // every 120 ms for as long as the connection remains alive.
        let probes = pending - limit;
        let wait = match probes {
            0 => self.rtt().saturating_mul(2).clamp(
                Duration::from_millis(50),
                Duration::from_millis(120),
            ),
            1 => Duration::from_millis(120),
            // The first IDR can take seconds to cross a congested WLAN.
            // Resetting the QUIC stream discards even its partially delivered
            // bytes. Wait for that receipt without granting any more sends.
            _ if *received == 0 => Duration::from_secs(7),
            _ => self.rtt().saturating_mul(3).clamp(
                Duration::from_millis(1200),
                Duration::from_secs(3),
            ),
        };
        let deadline = tokio::time::Instant::now() + wait;
        while sent.saturating_sub(*received) >= limit {
            let data = match tokio::time::timeout_at(deadline, self.connection.read_datagram()).await {
                Ok(data) => data?,
                Err(_) if sent.saturating_sub(*received) < limit.saturating_add(2) => break,
                Err(_) => return Err(CtunError::PreviewStalled),
            };
            if data.len() == 12 && &data[..4] == b"AXV1" && data[4..8] == token.to_be_bytes() {
                let n = u32::from_be_bytes(data[8..].try_into().unwrap());
                if *received < n && n <= sent {
                    *received = n;
                }
            }
        }
        Ok(())
    }

    pub async fn open_preview(&self, binding: &GrantBinding) -> Result<quinn::SendStream, CtunError> {
        self.check_preview(binding)?;
        let stream = self.connection.open_uni().await?;
        self.check_preview(binding)?;
        let _ = stream.set_priority(CtunStreamKind::Media.priority());
        Ok(stream)
    }

    pub async fn accept_preview(&self) -> Result<quinn::RecvStream, CtunError> {
        Ok(self.connection.accept_uni().await?)
    }

    pub async fn send(&self, frame: CtunFrame) -> Result<(), CtunError> {
        self.send_with_reply(frame).await.map(drop)
    }

    /// Keep the return half for a negotiated media stream. Regular RPCs still
    /// use separate ordered response frames and immediately drop this half.
    pub async fn send_with_reply(&self, frame: CtunFrame) -> Result<quinn::RecvStream, CtunError> {
        self.authorizer.authorize(&frame.binding, frame.kind)?;
        if frame.payload.len() > frame.kind.max_payload() {
            return Err(CtunError::PayloadTooLarge);
        }
        let (mut send, reply) = self.connection.open_bi().await?;
        let _ = send.set_priority(frame.kind.priority());
        send.write_all(&frame.encode()?).await?;
        send.finish()
            .map_err(|e| CtunError::Certificate(e.to_string()))?;
        Ok(reply)
    }

    /// Only a decoded, authorized frame can expose its bounded reply lane.
    pub async fn recv_with_reply(&self) -> Result<ReceivedFrame, CtunError> {
        self.receive_pair(STREAM_READ_TIMEOUT, 8 * 1024 * 1024).await
    }

    pub async fn recv(&self) -> Result<CtunFrame, CtunError> {
        self.recv_with_limit(8 * 1024 * 1024).await
    }

    pub async fn recv_with_limit(&self, max_payload: usize) -> Result<CtunFrame, CtunError> {
        let frame = self
            .recv_with_stream_timeout(STREAM_READ_TIMEOUT, max_payload.min(8 * 1024 * 1024))
            .await?;
        if frame.payload.len() > max_payload {
            return Err(CtunError::PayloadTooLarge);
        }
        Ok(frame)
    }

    async fn recv_with_stream_timeout(
        &self,
        deadline: Duration,
        max_payload: usize,
    ) -> Result<CtunFrame, CtunError> {
        self.receive_pair(deadline, max_payload).await.map(|(frame, _)| frame)
    }

    async fn receive_pair(
        &self,
        deadline: Duration,
        max_payload: usize,
    ) -> Result<ReceivedFrame, CtunError> {
        // Clones share a bounded, cancellation-safe receive queue. Read streams
        // independently, but deliver them in accept order so terminal input,
        // start/stop and file operations retain their existing serial ordering.
        // A peer cannot hold the queue forever by omitting a stream FIN.
        let mut pending = self.receiving.lock().await;
        loop {
            tokio::select! {
                biased;
                completed = pending.next(), if !pending.is_empty() => {
                    if let Some((frame, reply)) = completed.expect("nonempty receive queue")? {
                        // Permission may have changed while another stream was
                        // ahead of this completed frame. Recheck on delivery.
                        self.authorizer.authorize(&frame.binding, frame.kind)?;
                        return Ok((frame, reply));
                    }
                }
                accepted = self.connection.accept_bi(), if pending.len() < MAX_PENDING_READS => {
                    let (reply, mut recv) = accepted?;
                    let expires = tokio::time::Instant::now() + deadline;
                    pending.push_back(Box::pin(async move {
                        match tokio::time::timeout_at(expires, recv.read_to_end(MAX_METADATA + max_payload + 16)).await {
                            Ok(data) => Ok(Some((CtunFrame::decode(&data?)?, reply))),
                            Err(_) => {
                                let _ = recv.stop(0_u32.into());
                                Ok(None)
                            }
                        }
                    }));
                }
            }
        }
    }

    /// Receives one frame only when it carries the exact binding assigned to
    /// this connection. The normal authorizer still rechecks the grant and
    /// stream capability before this additional connection-level binding check.
    pub async fn recv_bound(&self, expected: &GrantBinding) -> Result<CtunFrame, CtunError> {
        let frame = self.recv().await?;
        if frame.binding != *expected {
            return Err(CtunError::GrantDenied);
        }
        Ok(frame)
    }

    pub async fn recv_bound_with_limit(
        &self,
        expected: &GrantBinding,
        max_payload: usize,
    ) -> Result<CtunFrame, CtunError> {
        let frame = self.recv_with_limit(max_payload).await?;
        if frame.binding != *expected {
            return Err(CtunError::GrantDenied);
        }
        Ok(frame)
    }
    pub fn close(&self) {
        self.connection.close(0_u32.into(), b"ctun closed");
    }
}
fn put_string(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value.as_bytes());
}
fn get_string(data: &[u8], at: &mut usize) -> Result<String, CtunError> {
    if *at + 2 > data.len() {
        return Err(CtunError::MalformedFrame("truncated metadata"));
    }
    let len = u16::from_be_bytes([data[*at], data[*at + 1]]) as usize;
    *at += 2;
    if len > MAX_METADATA || *at + len > data.len() {
        return Err(CtunError::MalformedFrame("invalid metadata length"));
    }
    let text = std::str::from_utf8(&data[*at..*at + len])
        .map_err(|_| CtunError::MalformedFrame("metadata is not UTF-8"))?
        .to_owned();
    *at += len;
    Ok(text)
}
fn encode(frame: &CtunFrame) -> Result<Vec<u8>, CtunError> {
    frame.binding.validate_shape()?;
    if frame.payload.len() > frame.kind.max_payload() {
        return Err(CtunError::PayloadTooLarge);
    }
    let mut out = Vec::with_capacity(64 + frame.payload.len());
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(frame.kind.wire());
    put_string(&mut out, &frame.binding.session_grant_id);
    put_string(&mut out, &frame.binding.access_grant_id);
    put_string(&mut out, &frame.binding.nonce);
    out.extend_from_slice(&(frame.payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&frame.payload);
    Ok(out)
}
fn decode(data: &[u8]) -> Result<CtunFrame, CtunError> {
    if data.len() < 10 || &data[..4] != MAGIC || data[4] != VERSION {
        return Err(CtunError::MalformedFrame("bad magic or version"));
    }
    let kind = CtunStreamKind::from_wire(data[5])?;
    let mut at = 6;
    let binding = GrantBinding {
        session_grant_id: get_string(data, &mut at)?,
        access_grant_id: get_string(data, &mut at)?,
        nonce: get_string(data, &mut at)?,
    };
    binding.validate_shape()?;
    if at + 4 > data.len() {
        return Err(CtunError::MalformedFrame("missing payload length"));
    }
    let len = u32::from_be_bytes(data[at..at + 4].try_into().expect("four bytes")) as usize;
    at += 4;
    if len > kind.max_payload() || data.len() != at + len {
        return Err(CtunError::MalformedFrame("payload length mismatch"));
    }
    Ok(CtunFrame {
        kind,
        binding,
        payload: data[at..].to_vec(),
    })
}
fn fingerprint(cert: &CertificateDer<'_>) -> String {
    format!("sha256:{:x}", Sha256::digest(cert.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;
    include!("ctun_wire_vector.rs");
    fn self_signed(bind_addr: SocketAddr) -> (CtunEndpoint, CertificateDer<'static>) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = certified.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let endpoint = CtunEndpoint::bind_pinned_identity(cert.clone(), key, bind_addr).unwrap();
        (endpoint, cert)
    }
    fn self_signed_loopback() -> (CtunEndpoint, CertificateDer<'static>) {
        self_signed(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
    }
    fn self_signed_wildcard() -> (CtunEndpoint, CertificateDer<'static>) {
        self_signed(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    }
    fn binding() -> GrantBinding {
        GrantBinding {
            session_grant_id: "session-1".into(),
            access_grant_id: "access-1".into(),
            nonce: "0123456789abcdef".into(),
        }
    }
    #[tokio::test]
    async fn pinned_quic_and_grant_frames_survive_udp_to_websocket_fallback() {
        use base64::Engine;
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v1/relay/ws", listener.local_addr().unwrap());
        let routes = Arc::new(std::sync::Mutex::new(std::collections::HashMap::<
            u8,
            tokio::sync::mpsc::Sender<Vec<u8>>,
        >::new()));
        let bridge = tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let routes = routes.clone();
                tokio::spawn(async move {
                    let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                    let (mut sink, mut source) = ws.split();
                    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
                    let mut role = None;
                    let mut identity: Option<Vec<u8>> = None;
                    loop {
                        tokio::select! {
                            packet = rx.recv() => { let Some(packet) = packet else { break; }; if sink.send(Message::Binary(packet)).await.is_err() { break; } },
                            packet = source.next() => {
                                let Some(Ok(Message::Binary(packet))) = packet else { break; };
                                if packet.starts_with(b"AIXRLY02") {
                                    if identity.as_ref().is_some_and(|previous| previous != &packet) { break; }
                                    identity = Some(packet.clone());
                                    let route_len = u16::from_be_bytes([packet[8],packet[9]]) as usize;
                                    let selected = packet[10];
                                    role = Some(selected);
                                    routes.lock().unwrap().insert(selected, tx.clone());
                                    let mut ack = b"AIXACK02".to_vec();
                                    ack.extend_from_slice(&Sha256::digest(&packet[13..13+route_len]));
                                    ack.push(selected);
                                    sink.send(Message::Binary(ack)).await.unwrap();
                                } else if packet.starts_with(b"AIXDAT02") {
                                    let other = if role == Some(1) {2} else {1};
                                    let peer = routes.lock().unwrap().get(&other).cloned();
                                    if let Some(peer) = peer { let _ = peer.try_send(packet); }
                                }
                            }
                        }
                    }
                });
            }
        });
        // A bound but silent UDP socket forces the native registration deadline.
        let silent_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let relay = silent_udp.local_addr().unwrap();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let certificate = certified.cert.der().clone();
        let target = CtunEndpoint::bind_pinned_identity_via_relay(
            certificate.clone(),
            PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()),
            relay,
            "test-route",
        )
        .unwrap();
        target
            .relay_socket
            .as_ref()
            .unwrap()
            .set_websocket_url(&url)
            .unwrap();
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 40]);
        let registry = Arc::new(GrantRegistry::default());
        registry.allow(binding());
        let accepting = {
            let registry = registry.clone();
            tokio::spawn(async move {
                target.register_relay(&token).await.unwrap();
                let connection = target.accept(registry).await.unwrap();
                let frame = connection.recv().await.unwrap();
                assert_eq!(frame.payload, b"pinned packet through websocket");
                assert_eq!(frame.binding, binding());
                let renewed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1u8; 40]);
                let sending = connection.clone();
                let during_renewal = tokio::spawn(async move {
                    for _ in 0..32 {
                        sending
                            .send(CtunFrame {
                                kind: CtunStreamKind::Terminal,
                                binding: binding(),
                                payload: b"during renewal".to_vec(),
                            })
                            .await
                            .unwrap();
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                });
                target.register_relay(&renewed).await.unwrap();
                during_renewal.await.unwrap();
                connection.send(frame).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
            })
        };
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 40]);
        let (client, socket) =
            pinned_client_via_relay(certificate, relay, "test-route", &token, Some(&url))
                .await
                .unwrap();
        assert!(socket.uses_websocket());
        let wrong_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut wrong_client = client.clone();
        wrong_client.set_default_client_config(
            pinned_client_config(wrong_cert.cert.der().clone()).unwrap(),
        );
        assert!(connect_pinned(&wrong_client, relay, registry.clone())
            .await
            .is_err());
        drop(wrong_client);
        let connection = connect_pinned(&client, relay, registry).await.unwrap();
        drop(client); // The returned connection retains its endpoint and packet pump.
        connection
            .send(CtunFrame {
                kind: CtunStreamKind::Terminal,
                binding: binding(),
                payload: b"pinned packet through websocket".to_vec(),
            })
            .await
            .unwrap();
        loop {
            let payload = connection.recv().await.unwrap().payload;
            if payload == b"pinned packet through websocket" {
                break;
            }
            assert_eq!(payload, b"during renewal");
        }
        accepting.await.unwrap();
        bridge.abort();
    }

    #[tokio::test]
    async fn failed_handshake_does_not_stop_accepting_and_local_close_exits() {
        let (server, cert) = self_signed_loopback();
        let address = server.local_addr().unwrap();
        let server = Arc::new(server);
        let registry = Arc::new(GrantRegistry::default());
        registry.allow(binding());
        let accepting = server.clone();
        let auth = registry.clone();
        let task = tokio::spawn(async move { accepting.accept(auth).await.unwrap() });
        let (_, incorrect_cert) = self_signed_loopback();
        let wrong = pinned_client(incorrect_cert).unwrap();
        assert!(connect_pinned(&wrong, address, registry.clone())
            .await
            .is_err());
        let client = pinned_client(cert).unwrap();
        let connection = connect_pinned(&client, address, registry.clone())
            .await
            .unwrap();
        let received = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        connection
            .send(CtunFrame {
                kind: CtunStreamKind::Control,
                binding: binding(),
                payload: vec![],
            })
            .await
            .unwrap();
        assert_eq!(received.recv().await.unwrap().kind, CtunStreamKind::Control);
        server.close();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), server.accept(registry))
                .await
                .unwrap(),
            Err(CtunError::Transport(quinn::ConnectionError::LocallyClosed))
        ));
        connection.close();
        wrong.close(0_u32.into(), b"done");
        client.close(0_u32.into(), b"done");
    }

    async fn receive_pair() -> (Endpoint, CtunConnection, CtunConnection, Arc<GrantRegistry>) {
        let (server, cert) = self_signed_loopback();
        let address = server.local_addr().unwrap();
        let registry = Arc::new(GrantRegistry::default());
        registry.allow(binding());
        let auth = registry.clone();
        let accepting = tokio::spawn(async move {
            // Keep the endpoint alive through the handshake. A connection
            // retains its endpoint after this function has accepted it.
            let connection = server.accept(auth).await.unwrap();
            (server, connection)
        });
        let client = pinned_client(cert).unwrap();
        let sender = connect_pinned(&client, address, registry.clone())
            .await
            .unwrap();
        let (_server, receiver) = accepting.await.unwrap();
        (client, sender, receiver, registry)
    }

    #[tokio::test]
    async fn stalled_stream_expires_without_permanently_blocking_later_control() {
        let (client, sender, receiver, _) = receive_pair().await;
        let mut stalled = sender.connection.open_bi().await.unwrap().0;
        stalled.write_all(b"AX").await.unwrap();
        sender
            .send(CtunFrame {
                kind: CtunStreamKind::Control,
                binding: binding(),
                payload: b"control".to_vec(),
            })
            .await
            .unwrap();
        let frame = tokio::time::timeout(
            Duration::from_secs(1),
            receiver.recv_with_stream_timeout(Duration::from_millis(100), 8 * 1024 * 1024),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(frame.payload, b"control");
        assert!(receiver.receiving.lock().await.len() <= MAX_PENDING_READS);
        sender.close();
        client.close(0_u32.into(), b"done");
    }

    #[tokio::test]
    async fn incomplete_stream_fanout_never_exceeds_the_receive_queue_budget() {
        let (client, sender, receiver, _) = receive_pair().await;
        let mut streams = Vec::new();
        for _ in 0..MAX_PENDING_READS + 3 {
            let mut stream = sender.connection.open_bi().await.unwrap().0;
            stream.write_all(b"AX").await.unwrap();
            streams.push(stream);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), receiver.recv())
                .await
                .is_err()
        );
        assert_eq!(receiver.receiving.lock().await.len(), MAX_PENDING_READS);
        sender.close();
        client.close(0_u32.into(), b"done");
    }

    #[tokio::test]
    async fn concurrent_reads_preserve_order_survive_cancel_and_recheck_revocation() {
        let (client, sender, receiver, registry) = receive_pair().await;
        let first = CtunFrame {
            kind: CtunStreamKind::Terminal,
            binding: binding(),
            payload: b"first".to_vec(),
        };
        let mut stream = sender.connection.open_bi().await.unwrap().0;
        stream.write_all(&encode(&first).unwrap()).await.unwrap();
        sender
            .send(CtunFrame {
                payload: b"second".to_vec(),
                ..first.clone()
            })
            .await
            .unwrap();
        // Cancel a caller while both streams are being read. The queue belongs
        // to the connection, so no accepted stream or ordering is lost.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), receiver.recv())
                .await
                .is_err()
        );
        assert_eq!(receiver.receiving.lock().await.len(), 2);
        stream.finish().unwrap();
        assert_eq!(receiver.recv().await.unwrap().payload, b"first");
        registry.revoke(&binding());
        assert!(matches!(receiver.recv().await, Err(CtunError::GrantDenied)));
        sender.close();
        client.close(0_u32.into(), b"done");
    }

    #[tokio::test]
    async fn real_quic_loopback_carries_framed_terminal() {
        let (server, cert) = self_signed_loopback();
        let registry = Arc::new(GrantRegistry::default());
        registry.allow(binding());
        let client = pinned_client(cert).unwrap();
        let address = server.local_addr().unwrap();
        let server_auth: Arc<dyn GrantAuthorizer> = registry.clone();
        let task = tokio::spawn(async move {
            let conn = server.accept(server_auth).await.unwrap();
            conn.recv().await.unwrap()
        });
        let conn = connect_pinned(&client, address, registry.clone())
            .await
            .unwrap();
        conn.send(CtunFrame {
            kind: CtunStreamKind::Terminal,
            binding: binding(),
            payload: b"echo safe".to_vec(),
        })
        .await
        .unwrap();
        let received = task.await.unwrap();
        assert_eq!(received.payload, b"echo safe");
        assert_eq!(received.kind, CtunStreamKind::Terminal);
        conn.close();
        client.close(0_u32.into(), b"done");
    }
    #[tokio::test]
    async fn real_pinned_quic_wildcard_bind_reaches_wildcard_server() {
        let (server, cert) = self_signed_wildcard();
        let registry = Arc::new(GrantRegistry::default());
        registry.allow(binding());
        let client = pinned_client(cert).unwrap();
        let client_addr = client.local_addr().unwrap();
        assert_eq!(client_addr.ip(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_ne!(client_addr.port(), 0);

        let wildcard_server_addr = server.local_addr().unwrap();
        assert_eq!(wildcard_server_addr.ip(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let loopback_candidate =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), wildcard_server_addr.port());
        let server_auth: Arc<dyn GrantAuthorizer> = registry.clone();
        let task = tokio::spawn(async move {
            let conn = server.accept(server_auth).await.unwrap();
            conn.recv().await.unwrap()
        });

        let conn = connect_pinned(&client, loopback_candidate, registry.clone())
            .await
            .unwrap();
        conn.send(CtunFrame {
            kind: CtunStreamKind::Terminal,
            binding: binding(),
            payload: b"wildcard payload".to_vec(),
        })
        .await
        .unwrap();
        let received = task.await.unwrap();
        assert_eq!(received.kind, CtunStreamKind::Terminal);
        assert_eq!(received.binding, binding());
        assert_eq!(received.payload, b"wildcard payload");

        conn.close();
        client.close(0_u32.into(), b"done");
    }

    #[tokio::test]
    async fn revoked_grant_is_refused_before_stream_open() {
        let (server, cert) = self_signed_loopback();
        let registry = Arc::new(GrantRegistry::default());
        registry.allow(binding());
        registry.revoke(&binding());
        let client = pinned_client(cert).unwrap();
        let address = server.local_addr().unwrap();
        let _accept_task = tokio::spawn(async move {
            let _ = server.accept(Arc::new(GrantRegistry::default())).await;
        });
        let conn = connect_pinned(&client, address, registry).await.unwrap();
        assert!(matches!(
            conn.send(CtunFrame {
                kind: CtunStreamKind::Control,
                binding: binding(),
                payload: vec![]
            })
            .await,
            Err(CtunError::GrantDenied)
        ));
        conn.close();
        client.close(0_u32.into(), b"done");
    }
    #[tokio::test]
    async fn receiver_rechecks_revocation_after_quic_handshake() {
        let (server, cert) = self_signed_loopback();
        let client_registry = Arc::new(GrantRegistry::default());
        client_registry.allow(binding());
        let server_registry = Arc::new(GrantRegistry::default());
        // The remote receiver has already revoked the identical binding.
        let server_auth: Arc<dyn GrantAuthorizer> = server_registry;
        let address = server.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let connection = server.accept(server_auth).await.unwrap();
            connection.recv().await
        });
        let client = pinned_client(cert).unwrap();
        let connection = connect_pinned(&client, address, client_registry)
            .await
            .unwrap();
        connection
            .send(CtunFrame {
                kind: CtunStreamKind::Sftp,
                binding: binding(),
                payload: b"metadata only".to_vec(),
            })
            .await
            .unwrap();
        assert!(matches!(task.await.unwrap(), Err(CtunError::GrantDenied)));
        connection.close();
        client.close(0_u32.into(), b"done");
    }
    #[tokio::test]
    async fn untrusted_certificate_cannot_connect() {
        let (server, _) = self_signed_loopback();
        let (_, wrong) = self_signed_loopback();
        let client = pinned_client(wrong).unwrap();
        let address = server.local_addr().unwrap();
        let _accept_task = tokio::spawn(async move {
            let _ = server.accept(Arc::new(GrantRegistry::default())).await;
        });
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            connect_pinned(&client, address, Arc::new(GrantRegistry::default())),
        )
        .await;
        assert!(matches!(result, Ok(Err(_))));
        client.close(0_u32.into(), b"done");
    }

    #[tokio::test]
    async fn certificate_pin_rejects_a_leaf_signed_by_the_pinned_certificate() {
        let mut issuer_params = rcgen::CertificateParams::default();
        issuer_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        issuer_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Pin regression CA");
        issuer_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let issuer_key = rcgen::KeyPair::generate().unwrap();
        let issuer_cert = issuer_params.self_signed(&issuer_key).unwrap();
        let issuer = rcgen::Issuer::new(issuer_params, issuer_key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        let endpoint = CtunEndpoint::bind_pinned_identity(
            leaf.der().clone(),
            PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let remote = endpoint.local_addr().unwrap();
        let auth = Arc::new(GrantRegistry::default());
        let server_auth = auth.clone();
        let accept = tokio::spawn(async move { endpoint.accept(server_auth).await });

        let pinned = pinned_client(issuer_cert.der().clone()).unwrap();
        assert!(connect_pinned(&pinned, remote, auth.clone()).await.is_err());

        let mut roots = rustls::RootCertStore::empty();
        roots.add(issuer_cert.der().clone()).unwrap();
        let trusted = ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
        let mut regular = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        regular.set_default_client_config(trusted);
        let connection = connect_pinned(&regular, remote, auth).await.unwrap();
        connection.close();
        let _ = accept.await.unwrap();
    }

    #[test]
    fn malformed_frame_and_bulk_bound_are_rejected() {
        assert!(decode(b"nope").is_err());
        let mut frame = CtunFrame {
            kind: CtunStreamKind::Control,
            binding: binding(),
            payload: vec![0; 1024 * 1024 + 1],
        };
        assert!(matches!(encode(&frame), Err(CtunError::PayloadTooLarge)));
        frame.kind = CtunStreamKind::Bulk;
        frame.payload = vec![0; 8 * 1024 * 1024 + 1];
        assert!(matches!(encode(&frame), Err(CtunError::PayloadTooLarge)));
    }

    #[tokio::test]
    async fn stalled_initial_packet_does_not_block_concurrent_reachable_accept() {
        let (server, cert) = self_signed("127.0.0.1:0".parse().unwrap());
        let address = server.local_addr().unwrap();
        let binding = GrantBinding {
            session_grant_id: "direct:11111111-1111-1111-1111-111111111111".into(),
            access_grant_id: "grant-1".into(),
            nonce: "0123456789abcdef".into(),
        };
        let registry = Arc::new(GrantRegistry::default());
        registry.allow_scoped(binding.clone(), &[CtunStreamKind::Control]);
        let server_auth = registry.clone();
        let accept_task = tokio::spawn(async move { server.accept(server_auth).await.unwrap() });

        // Launch a client whose reply packets are blackholed by binding a proxy socket
        // that forwards only the first client Initial packet and drops server replies.
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();
        let forward_once = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((len, _)) = blackhole.recv_from(&mut buf).await {
                let _ = blackhole.send_to(&buf[..len], address).await;
            }
            // Keep socket alive without forwarding server responses so handshake stalls.
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let stalled_client = pinned_client(cert.clone()).unwrap();
        let stalled_registry = registry.clone();
        let _stalled = tokio::spawn(async move {
            let _ = connect_pinned(&stalled_client, blackhole_addr, stalled_registry).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        // A reachable client must succeed immediately without waiting 8s for CONNECT_TIMEOUT.
        let started = std::time::Instant::now();
        let good_client = pinned_client(cert).unwrap();
        let conn = tokio::time::timeout(
            Duration::from_secs(2),
            connect_pinned(&good_client, address, registry),
        )
        .await
        .expect("reachable handshake must not wait behind stalled handshake")
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        let accepted = tokio::time::timeout(Duration::from_secs(2), accept_task)
            .await
            .unwrap()
            .unwrap();
        conn.close();
        accepted.close();
        forward_once.abort();
    }

    #[tokio::test]
    async fn relay_bbr_transfers_large_media_frame_under_loss_delay_and_pppoe_mtu() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        use sha2::{Digest, Sha256};

        const MAX_PPPOE_UDP_PAYLOAD: usize = 1464;
        let relay_udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_udp.local_addr().unwrap();
        let route = "bbr-lossy-pppoe-route";
        let route_hash: [u8; 32] = Sha256::digest(route.as_bytes()).into();
        let oversized_packets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let oversized_clone = oversized_packets.clone();

        let relay_loop = relay_udp.clone();
        let relay_task = tokio::spawn(async move {
            let mut initiator: Option<SocketAddr> = None;
            let mut target: Option<SocketAddr> = None;
            let mut buf = [0u8; 65535];
            let mut data_seq = 0_u64;
            while let Ok((len, src)) = relay_loop.recv_from(&mut buf).await {
                if len > MAX_PPPOE_UDP_PAYLOAD {
                    oversized_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    continue;
                }
                let pkt = buf[..len].to_vec();
                if pkt.len() >= 13 && &pkt[..8] == b"AIXRLY02" {
                    let role = pkt[10];
                    if role == 1 {
                        initiator = Some(src);
                    } else if role == 2 {
                        target = Some(src);
                    }
                    let mut ack = b"AIXACK02".to_vec();
                    ack.extend_from_slice(&route_hash);
                    ack.push(role);
                    let _ = relay_loop.send_to(&ack, src).await;
                } else if pkt.len() > 40 && &pkt[..8] == b"AIXDAT02" {
                    data_seq += 1;
                    // Deterministic ~16.7% packet drop on data traffic (~15% end-to-end lossy path).
                    if data_seq % 6 == 0 {
                        continue;
                    }
                    let dst = if Some(src) == initiator {
                        target
                    } else if Some(src) == target {
                        initiator
                    } else {
                        None
                    };
                    if let Some(dst) = dst {
                        let sock = relay_loop.clone();
                        tokio::spawn(async move {
                            // 70ms per hop (~140ms RTT) mirrors cross-region relay latency.
                            tokio::time::sleep(Duration::from_millis(70)).await;
                            let _ = sock.send_to(&pkt, dst).await;
                        });
                    }
                }
            }
        });

        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = CertificateDer::from(certified.cert.der().to_vec());
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let server =
            CtunEndpoint::bind_pinned_identity_via_relay(cert.clone(), key, relay_addr, route)
                .unwrap();
        let token = URL_SAFE_NO_PAD.encode([0_u8; 40]);
        server.register_relay(&token).await.unwrap();

        let binding = GrantBinding {
            session_grant_id: "direct:bbr-test".into(),
            access_grant_id: "grant-bbr".into(),
            nonce: "0123456789abcdef".into(),
        };
        let registry = Arc::new(GrantRegistry::default());
        registry.allow_scoped(
            binding.clone(),
            &[CtunStreamKind::Control, CtunStreamKind::Media],
        );

        let accept_registry = registry.clone();
        let accept_task = tokio::spawn(async move { server.accept(accept_registry).await.unwrap() });
        let (client_ep, _) = pinned_client_via_relay(cert, relay_addr, route, &token, None)
            .await
            .unwrap();
        let client = connect_pinned(&client_ep, relay_addr, registry)
            .await
            .unwrap();
        let server_conn = accept_task.await.unwrap();

        let media_payload: Vec<u8> = (0..(120 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected_payload = media_payload.clone();
        let send_binding = binding.clone();
        let send_task = tokio::spawn(async move {
            server_conn
                .send(CtunFrame {
                    kind: CtunStreamKind::Media,
                    binding: send_binding,
                    payload: media_payload,
                })
                .await
                .unwrap();
            server_conn
        });

        let received = tokio::time::timeout(Duration::from_secs(8), client.recv_bound(&binding))
            .await
            .expect("120 KB Media frame must arrive within 8s under 16.7% loss and 140ms RTT with BBR")
            .unwrap();
        assert_eq!(received.kind, CtunStreamKind::Media);
        assert_eq!(received.payload, expected_payload);
        assert_eq!(
            oversized_packets.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "relay transport must keep all UDP payloads within 1464-byte PPPoE limit"
        );

        let server_conn = send_task.await.unwrap();
        client.close();
        server_conn.close();
        relay_task.abort();
    }
}
