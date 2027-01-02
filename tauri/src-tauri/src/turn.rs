//! Native RFC 5766 UDP relay transport for QUIC.
//!
//! The control plane supplies short-lived REST credentials.  This module
//! performs the TURN allocation in the native process, creates permissions for
//! the authenticated peer relay address, and exposes the allocation as the
//! `quinn::AsyncUdpSocket` below QUIC.  TURN never sees CTUN or application
//! plaintext; it only carries UDP datagrams.

use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
#[path = "virtual_lan_transport.rs"]
mod virtual_lan_transport;
use quinn::{AsyncUdpSocket, Runtime, UdpPoller};
use sha1::Sha1;
use std::{
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;
#[cfg(test)]
pub(crate) use virtual_lan_transport::mock_relay;
pub use virtual_lan_transport::TurnDatagramTransport;

const MAGIC_COOKIE: u32 = 0x2112_A442;
const MAX_DATAGRAM: usize = 64 * 1024;
const SUCCESS_RESPONSE: u16 = 0x0100;
const ALLOCATE_REQUEST: u16 = 0x0003;
const REFRESH_REQUEST: u16 = 0x0004;
const CREATE_PERMISSION_REQUEST: u16 = 0x0008;
const DATA_INDICATION: u16 = 0x0017;
const SEND_INDICATION: u16 = 0x0016;
const XOR_RELAYED_ADDRESS: u16 = 0x0016;
const XOR_PEER_ADDRESS: u16 = 0x0012;
const USERNAME: u16 = 0x0006;
const MESSAGE_INTEGRITY: u16 = 0x0008;
const ERROR_CODE: u16 = 0x0009;
const LIFETIME: u16 = 0x000D;
const REALM: u16 = 0x0014;
const NONCE: u16 = 0x0015;
const DATA: u16 = 0x0013;
const REQUESTED_TRANSPORT: u16 = 0x0019;
const DEFAULT_LIFETIME: u32 = 600;
const MIN_LIFETIME: Duration = Duration::from_secs(60);
const REFRESH_INTERVAL: Duration = Duration::from_secs(240);
const TRANSACTION_TIMEOUT: Duration = Duration::from_millis(1200);

type HmacSha1 = Hmac<Sha1>;

#[derive(Clone)]
pub struct TurnCredentials {
    pub server: SocketAddr,
    pub username: String,
    pub credential: String,
    pub expires_at: Instant,
}

impl fmt::Debug for TurnCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnCredentials")
            .field("server", &self.server)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

pub(crate) fn credentials_from_environment() -> Result<Option<TurnCredentials>, TurnError> {
    let server = std::env::var("AIXNN_TURN_SERVER").ok();
    let username = std::env::var("AIXNN_TURN_USERNAME").ok();
    let credential = std::env::var("AIXNN_TURN_CREDENTIAL").ok();
    if server.is_none() && username.is_none() && credential.is_none() {
        return Ok(None);
    }
    let server = server
        .ok_or(TurnError::InvalidCredentials)?
        .parse()
        .map_err(|_| TurnError::InvalidCredentials)?;
    let username = username.ok_or(TurnError::InvalidCredentials)?;
    let credential = credential.ok_or(TurnError::InvalidCredentials)?;
    Ok(Some(TurnCredentials {
        server,
        username,
        credential,
        expires_at: Instant::now() + Duration::from_secs(300),
    }))
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TurnError {
    #[error("TURN credentials are invalid")]
    InvalidCredentials,
    #[error("TURN allocation failed: {0}")]
    Protocol(String),
    #[error("TURN socket failed: {0}")]
    Io(String),
    #[error("QUIC runtime unavailable")]
    RuntimeUnavailable,
}

#[derive(Clone, Copy)]
struct TransactionId([u8; 12]);

impl TransactionId {
    fn new() -> Self {
        let mut bytes = [0_u8; 12];
        getrandom::fill(&mut bytes).expect("OS randomness is required for TURN transactions");
        Self(bytes)
    }
}

#[derive(Default)]
struct AuthState {
    last_refresh: Option<Instant>,
}

pub struct TurnUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    server: SocketAddr,
    username: String,
    credential: String,
    realm: String,
    nonce: String,
    relay_addr: SocketAddr,
    peer_relays: Vec<SocketAddr>,
    expires_at: Instant,
    state: Mutex<AuthState>,
}

impl fmt::Debug for TurnUdpSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TurnUdpSocket")
            .field("server", &self.server)
            .field("relay_addr", &self.relay_addr)
            .finish()
    }
}

impl TurnUdpSocket {
    /// Allocates a UDP relay and authorizes every peer relay address before
    /// handing the socket to Quinn.  `peer_relays` must come from the
    /// authenticated endpoint advertisement, never from browser input.
    pub async fn allocate(
        credentials: TurnCredentials,
        peer_relays: &[SocketAddr],
    ) -> Result<(Arc<Self>, Arc<dyn Runtime>), TurnError> {
        if credentials.username.is_empty()
            || credentials.username.len() > 512
            || credentials.credential.is_empty()
            || credentials.credential.len() > 512
            || credentials.expires_at <= Instant::now() + MIN_LIFETIME
        {
            return Err(TurnError::InvalidCredentials);
        }
        if peer_relays.is_empty() || peer_relays.len() > 8 {
            return Err(TurnError::Protocol("TURN peer relay set is invalid".into()));
        }
        let bind_ip = match credentials.server.ip() {
            IpAddr::V4(ip) if ip.is_loopback() => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            IpAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(ip) if ip.is_loopback() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        };
        // Keep the UDP socket unconnected: `quinn-udp` passes `msg_name` on
        // every `sendmsg`, which macOS/BSD rejects with `EISCONN` on connected
        // datagram sockets. Server source filtering is enforced on receive.
        let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .map_err(|error| TurnError::Io(error.to_string()))?;
        let (realm, nonce, relay_addr) = allocate_transaction(&socket, &credentials).await?;
        for peer in peer_relays {
            create_permission(&socket, &credentials, &realm, &nonce, *peer).await?;
        }
        socket
            .set_broadcast(false)
            .map_err(|error| TurnError::Io(error.to_string()))?;
        let runtime = quinn::default_runtime().ok_or(TurnError::RuntimeUnavailable)?;
        let std_socket = socket
            .into_std()
            .map_err(|error| TurnError::Io(error.to_string()))?;
        std_socket
            .set_nonblocking(true)
            .map_err(|error| TurnError::Io(error.to_string()))?;
        let inner = runtime
            .wrap_udp_socket(std_socket)
            .map_err(|error| TurnError::Io(error.to_string()))?;
        Ok((
            Arc::new(Self {
                inner,
                server: credentials.server,
                username: credentials.username,
                credential: credentials.credential,
                realm,
                nonce,
                relay_addr,
                peer_relays: peer_relays.to_vec(),
                expires_at: credentials.expires_at,
                state: Mutex::new(AuthState::default()),
            }),
            runtime,
        ))
    }

    pub fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    fn auth_request(&self, method: u16, attributes: &[Attribute<'_>]) -> Vec<u8> {
        self.auth_request_with_transaction(method, attributes, TransactionId::new())
    }

    fn auth_request_with_transaction(
        &self,
        method: u16,
        attributes: &[Attribute<'_>],
        transaction: TransactionId,
    ) -> Vec<u8> {
        let mut attrs = Vec::new();
        add_attribute(&mut attrs, USERNAME, self.username.as_bytes());
        add_attribute(&mut attrs, REALM, self.realm.as_bytes());
        add_attribute(&mut attrs, NONCE, self.nonce.as_bytes());
        for attribute in attributes {
            add_attribute(&mut attrs, attribute.kind, attribute.value);
        }
        let mut body = attrs;
        let message_len = body.len() + 24;
        let mut header = header(method, message_len as u16, transaction);
        header.append(&mut body);
        let mut mac = HmacSha1::new_from_slice(&long_term_key(
            &self.username,
            &self.realm,
            &self.credential,
        ))
        .expect("HMAC accepts every non-empty key");
        mac.update(&header);
        let digest = mac.finalize().into_bytes();
        add_attribute(&mut header, MESSAGE_INTEGRITY, &digest);
        header
    }

    fn indication_request(
        &self,
        method: u16,
        attributes: &[Attribute<'_>],
        transaction: TransactionId,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        for attribute in attributes {
            add_attribute(&mut body, attribute.kind, attribute.value);
        }
        let mut packet = header(method, body.len() as u16, transaction);
        packet.extend_from_slice(&body);
        packet
    }

    fn maybe_refresh(&self) -> io::Result<()> {
        if Instant::now() >= self.expires_at {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TURN credentials expired",
            ));
        }
        let should_refresh = self
            .state
            .lock()
            .map(|mut state| {
                if state
                    .last_refresh
                    .is_some_and(|last| last.elapsed() < REFRESH_INTERVAL)
                {
                    false
                } else {
                    state.last_refresh = Some(Instant::now());
                    true
                }
            })
            .unwrap_or(false);
        if !should_refresh {
            return Ok(());
        }
        let packet = self.auth_request(
            REFRESH_REQUEST,
            &[Attribute {
                kind: LIFETIME,
                value: &DEFAULT_LIFETIME.to_be_bytes(),
            }],
        );
        self.inner.try_send(&quinn::udp::Transmit {
            destination: self.server,
            ecn: None,
            contents: &packet,
            segment_size: None,
            src_ip: None,
        })?;
        for peer in &self.peer_relays {
            let transaction = TransactionId::new();
            let peer_attr = encode_xor_address(*peer, transaction);
            let packet = self.auth_request_with_transaction(
                CREATE_PERMISSION_REQUEST,
                &[Attribute {
                    kind: XOR_PEER_ADDRESS,
                    value: &peer_attr,
                }],
                transaction,
            );
            self.inner.try_send(&quinn::udp::Transmit {
                destination: self.server,
                ecn: None,
                contents: &packet,
                segment_size: None,
                src_ip: None,
            })?;
        }
        Ok(())
    }
}

impl AsyncUdpSocket for TurnUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        if !self.peer_relays.contains(&transmit.destination) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TURN peer not authorized",
            ));
        }
        self.maybe_refresh()?;
        let transaction = TransactionId::new();
        let peer = encode_xor_address(transmit.destination, transaction);
        let packet = self.indication_request(
            SEND_INDICATION,
            &[
                Attribute {
                    kind: XOR_PEER_ADDRESS,
                    value: &peer,
                },
                Attribute {
                    kind: DATA,
                    value: transmit.contents,
                },
            ],
            transaction,
        );
        self.inner.try_send(&quinn::udp::Transmit {
            destination: self.server,
            ecn: transmit.ecn,
            contents: &packet,
            segment_size: None,
            src_ip: transmit.src_ip,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if Instant::now() >= self.expires_at {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TURN credentials expired",
            )));
        }
        let mut packets: Vec<Vec<u8>> = bufs
            .iter()
            .map(|buf| vec![0; (buf.len() + 64).min(65536)])
            .collect();
        let mut carrier_bufs: Vec<IoSliceMut<'_>> = packets
            .iter_mut()
            .map(|packet| IoSliceMut::new(packet))
            .collect();
        let Poll::Ready(result) = self.inner.poll_recv(cx, &mut carrier_bufs, meta) else {
            return Poll::Pending;
        };
        let count = result?;
        let mut accepted = 0;
        for index in 0..count {
            if meta[index].addr != self.server {
                continue;
            }
            let packet = &carrier_bufs[index][..meta[index].len];
            if let Some((peer, payload)) =
                parse_data_indication(packet).map(|(peer, payload)| (peer, payload.to_vec()))
            {
                if !self.peer_relays.contains(&peer) {
                    continue;
                }
                if payload.len() > bufs[accepted].len() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TURN data indication exceeds QUIC buffer",
                    )));
                }
                bufs[accepted][..payload.len()].copy_from_slice(&payload);
                meta[accepted] = meta[index];
                meta[accepted].addr = peer;
                meta[accepted].len = payload.len();
                meta[accepted].stride = payload.len();
                accepted += 1;
            }
        }
        if accepted == 0 {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(Ok(accepted))
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.relay_addr)
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

struct Attribute<'a> {
    kind: u16,
    value: &'a [u8],
}

fn header(kind: u16, length: u16, transaction: TransactionId) -> Vec<u8> {
    let mut result = Vec::with_capacity(20 + length as usize);
    result.extend_from_slice(&kind.to_be_bytes());
    result.extend_from_slice(&length.to_be_bytes());
    result.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    result.extend_from_slice(&transaction.0);
    result
}

fn add_attribute(buffer: &mut Vec<u8>, kind: u16, value: &[u8]) {
    buffer.extend_from_slice(&kind.to_be_bytes());
    buffer.extend_from_slice(&(value.len() as u16).to_be_bytes());
    buffer.extend_from_slice(value);
    buffer.resize((buffer.len() + 3) & !3, 0);
}

fn encode_xor_address(address: SocketAddr, transaction: TransactionId) -> Vec<u8> {
    let mut value = Vec::with_capacity(if address.is_ipv4() { 8 } else { 20 });
    value.push(0);
    value.push(if address.is_ipv4() { 1 } else { 2 });
    value.extend_from_slice(&(address.port() ^ (MAGIC_COOKIE >> 16) as u16).to_be_bytes());
    match address.ip() {
        IpAddr::V4(ip) => {
            value.extend_from_slice(&(u32::from(ip) ^ MAGIC_COOKIE).to_be_bytes());
        }
        IpAddr::V6(ip) => {
            let mut mask = MAGIC_COOKIE.to_be_bytes().to_vec();
            mask.extend_from_slice(&transaction.0);
            for (byte, mask_byte) in ip.octets().iter().zip(mask) {
                value.push(byte ^ mask_byte);
            }
        }
    }
    value
}

fn decode_xor_address(value: &[u8], transaction: TransactionId) -> Option<SocketAddr> {
    if value.len() < 4 || value[0] != 0 {
        return None;
    }
    let port = u16::from_be_bytes([value[2], value[3]]) ^ (MAGIC_COOKIE >> 16) as u16;
    match value[1] {
        1 if value.len() == 8 => Some(SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::from(
                u32::from_be_bytes(value[4..8].try_into().ok()?) ^ MAGIC_COOKIE,
            )),
            port,
        )),
        2 if value.len() == 20 => {
            let mut mask = MAGIC_COOKIE.to_be_bytes().to_vec();
            mask.extend_from_slice(&transaction.0);
            let mut bytes = [0_u8; 16];
            for (index, (byte, mask_byte)) in value[4..].iter().zip(mask).enumerate() {
                bytes[index] = byte ^ mask_byte;
            }
            Some(SocketAddr::new(IpAddr::V6(bytes.into()), port))
        }
        _ => None,
    }
}

async fn allocate_transaction(
    socket: &UdpSocket,
    credentials: &TurnCredentials,
) -> Result<(String, String, SocketAddr), TurnError> {
    let transaction = TransactionId::new();
    let mut request = header(ALLOCATE_REQUEST, 16, transaction);
    add_attribute(&mut request, REQUESTED_TRANSPORT, &[17, 0, 0, 0]);
    add_attribute(&mut request, LIFETIME, &DEFAULT_LIFETIME.to_be_bytes());
    let (response, _) =
        transaction_request(socket, credentials.server, &request, transaction).await?;
    if is_error_response(message_kind(&response)) {
        let (realm, nonce, code) = parse_error(&response).ok_or_else(|| {
            TurnError::Protocol("TURN allocation returned an invalid error".into())
        })?;
        if code != 401 {
            return Err(TurnError::Protocol(format!(
                "TURN allocation rejected ({code})"
            )));
        }
        let mut body = Vec::new();
        add_attribute(&mut body, USERNAME, credentials.username.as_bytes());
        add_attribute(&mut body, REALM, realm.as_bytes());
        add_attribute(&mut body, NONCE, nonce.as_bytes());
        add_attribute(&mut body, REQUESTED_TRANSPORT, &[17, 0, 0, 0]);
        add_attribute(&mut body, LIFETIME, &DEFAULT_LIFETIME.to_be_bytes());
        let mut authenticated = header(
            ALLOCATE_REQUEST,
            (body.len() + 24) as u16,
            TransactionId::new(),
        );
        authenticated.extend_from_slice(&body);
        let mut mac = HmacSha1::new_from_slice(&long_term_key(
            &credentials.username,
            &realm,
            &credentials.credential,
        ))
        .map_err(|_| TurnError::InvalidCredentials)?;
        mac.update(&authenticated);
        let digest = mac.finalize().into_bytes();
        add_attribute(&mut authenticated, MESSAGE_INTEGRITY, &digest);
        let transaction = TransactionId(authenticated[8..20].try_into().expect("fixed txid"));
        let (response, _) =
            transaction_request(socket, credentials.server, &authenticated, transaction).await?;
        if message_kind(&response) != SUCCESS_RESPONSE + ALLOCATE_REQUEST {
            return Err(TurnError::Protocol(
                "TURN allocation did not succeed".into(),
            ));
        }
        if !virtual_lan_transport::verify_integrity(
            &response,
            &long_term_key(&credentials.username, &realm, &credentials.credential),
        ) {
            return Err(TurnError::Protocol(
                "TURN allocation response integrity invalid".into(),
            ));
        }
        let lifetime = find_attribute(&response, LIFETIME)
            .and_then(|v| <[u8; 4]>::try_from(v).ok())
            .map(u32::from_be_bytes)
            .unwrap_or(0);
        if lifetime < 120 {
            return Err(TurnError::Protocol(
                "TURN allocation lifetime too short".into(),
            ));
        }
        let relay = find_attribute(&response, XOR_RELAYED_ADDRESS)
            .and_then(|value| decode_xor_address(value, transaction))
            .ok_or_else(|| TurnError::Protocol("TURN response omitted relay address".into()))?;
        Ok((realm, nonce, relay))
    } else {
        Err(TurnError::Protocol(
            "TURN server accepted unauthenticated allocation".into(),
        ))
    }
}

async fn create_permission(
    socket: &UdpSocket,
    credentials: &TurnCredentials,
    realm: &str,
    nonce: &str,
    peer: SocketAddr,
) -> Result<(), TurnError> {
    let mut body = Vec::new();
    add_attribute(&mut body, USERNAME, credentials.username.as_bytes());
    add_attribute(&mut body, REALM, realm.as_bytes());
    add_attribute(&mut body, NONCE, nonce.as_bytes());
    let transaction = TransactionId::new();
    let peer_attr = encode_xor_address(peer, transaction);
    add_attribute(&mut body, XOR_PEER_ADDRESS, &peer_attr);
    let mut request = header(
        CREATE_PERMISSION_REQUEST,
        (body.len() + 24) as u16,
        transaction,
    );
    request.extend_from_slice(&body);
    let mut mac = HmacSha1::new_from_slice(&long_term_key(
        &credentials.username,
        realm,
        &credentials.credential,
    ))
    .map_err(|_| TurnError::InvalidCredentials)?;
    mac.update(&request);
    let digest = mac.finalize().into_bytes();
    add_attribute(&mut request, MESSAGE_INTEGRITY, &digest);
    let (response, _) =
        transaction_request(socket, credentials.server, &request, transaction).await?;
    if !virtual_lan_transport::verify_integrity(
        &response,
        &long_term_key(&credentials.username, realm, &credentials.credential),
    ) {
        return Err(TurnError::Protocol(
            "TURN permission response integrity invalid".into(),
        ));
    }
    if message_kind(&response) != SUCCESS_RESPONSE + CREATE_PERMISSION_REQUEST {
        return Err(TurnError::Protocol(
            "TURN permission creation failed".into(),
        ));
    }
    Ok(())
}

async fn transaction_request(
    socket: &UdpSocket,
    server: SocketAddr,
    request: &[u8],
    transaction: TransactionId,
) -> Result<(Vec<u8>, SocketAddr), TurnError> {
    socket
        .send_to(request, server)
        .await
        .map_err(|error| TurnError::Io(error.to_string()))?;
    let deadline = tokio::time::Instant::now() + TRANSACTION_TIMEOUT;
    let mut buffer = vec![0_u8; MAX_DATAGRAM];
    let mut next_retry = tokio::time::Instant::now() + Duration::from_millis(500);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(TurnError::Protocol("TURN transaction timed out".into()));
        }
        let (length, address) =
            match tokio::time::timeout_at(next_retry.min(deadline), socket.recv_from(&mut buffer))
                .await
            {
                Ok(result) => result.map_err(|error| TurnError::Io(error.to_string()))?,
                Err(_) if tokio::time::Instant::now() < deadline => {
                    socket
                        .send_to(request, server)
                        .await
                        .map_err(|error| TurnError::Io(error.to_string()))?;
                    next_retry = deadline;
                    continue;
                }
                Err(_) => return Err(TurnError::Protocol("TURN transaction timed out".into())),
            };
        if address != server {
            continue;
        }
        let response = &buffer[..length];
        if virtual_lan_transport::valid_packet(response)
            && response[4..8] == MAGIC_COOKIE.to_be_bytes()
            && response[8..20] == transaction.0
        {
            return Ok((response.to_vec(), address));
        }
    }
}

fn message_kind(packet: &[u8]) -> u16 {
    packet
        .get(0..2)
        .and_then(|value| value.try_into().ok())
        .map(u16::from_be_bytes)
        .unwrap_or_default()
}

fn is_error_response(kind: u16) -> bool {
    kind & 0x0110 == 0x0110
}

fn attributes(packet: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let body = packet.get(20..).unwrap_or_default();
    let declared = packet
        .get(2..4)
        .and_then(|value| value.try_into().ok())
        .map(u16::from_be_bytes)
        .unwrap_or_default() as usize;
    let body = &body[..body.len().min(declared)];
    let mut cursor = 0;
    std::iter::from_fn(move || {
        if cursor + 4 > body.len() {
            return None;
        }
        let kind = u16::from_be_bytes(body[cursor..cursor + 2].try_into().ok()?);
        let length = u16::from_be_bytes(body[cursor + 2..cursor + 4].try_into().ok()?) as usize;
        let start = cursor + 4;
        let end = start.checked_add(length)?;
        if end > body.len() {
            cursor = body.len();
            return None;
        }
        cursor = (end + 3) & !3;
        Some((kind, &body[start..end]))
    })
}

fn find_attribute(packet: &[u8], kind: u16) -> Option<&[u8]> {
    attributes(packet).find_map(|(candidate, value)| (candidate == kind).then_some(value))
}

fn parse_error(packet: &[u8]) -> Option<(String, String, u16)> {
    let value = find_attribute(packet, ERROR_CODE)?;
    if value.len() < 4 {
        return None;
    }
    let code = (value[2] as u16) * 100 + value[3] as u16;
    let reason = String::from_utf8_lossy(&value[4..]).to_string();
    let realm = find_attribute(packet, REALM)
        .and_then(|value| std::str::from_utf8(value).ok())
        .unwrap_or_default()
        .to_owned();
    let nonce = find_attribute(packet, NONCE)
        .and_then(|value| std::str::from_utf8(value).ok())
        .unwrap_or_default()
        .to_owned();
    let _ = reason;
    Some((realm, nonce, code))
}

fn parse_data_indication(packet: &[u8]) -> Option<(SocketAddr, &[u8])> {
    if !virtual_lan_transport::valid_packet(packet) || message_kind(packet) != DATA_INDICATION {
        return None;
    }
    let transaction = TransactionId(packet.get(8..20)?.try_into().ok()?);
    let peer = decode_xor_address(find_attribute(packet, XOR_PEER_ADDRESS)?, transaction)?;
    Some((peer, find_attribute(packet, DATA)?))
}

fn long_term_key(username: &str, realm: &str, credential: &str) -> [u8; 16] {
    Md5::digest(format!("{username}:{realm}:{credential}").as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    #[test]
    fn xor_ipv4_round_trip() {
        let tx = TransactionId([7; 12]);
        let address: SocketAddr = "203.0.113.8:54321".parse().unwrap();
        assert_eq!(
            decode_xor_address(&encode_xor_address(address, tx), tx),
            Some(address)
        );
    }

    #[test]
    fn xor_ipv6_round_trip() {
        let tx = TransactionId([9; 12]);
        let address: SocketAddr = "[2001:db8::42]:443".parse().unwrap();
        assert_eq!(
            decode_xor_address(&encode_xor_address(address, tx), tx),
            Some(address)
        );
    }

    #[test]
    fn attributes_reject_truncated_values() {
        let mut packet = header(DATA_INDICATION, 4, TransactionId([1; 12]));
        packet.extend_from_slice(&[0, 1, 0, 8]);
        assert!(find_attribute(&packet, 1).is_none());
    }

    #[tokio::test]
    async fn allocation_performs_nonce_challenge_and_permission() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let relay: SocketAddr = "203.0.113.77:41000".parse().unwrap();
        let task = tokio::spawn(async move {
            let mut buffer = [0_u8; MAX_DATAGRAM];
            let mut challenged = false;
            let mut permissions = 0;
            loop {
                let (length, peer) = server.recv_from(&mut buffer).await.unwrap();
                let request = &buffer[..length];
                let transaction = TransactionId(request[8..20].try_into().unwrap());
                let kind = message_kind(request);
                let mut body = Vec::new();
                let response_kind;
                if kind == ALLOCATE_REQUEST && !challenged {
                    challenged = true;
                    response_kind = 0x0113;
                    add_attribute(&mut body, ERROR_CODE, &[0, 0, 4, 1]);
                    add_attribute(&mut body, REALM, b"aixnn.test");
                    add_attribute(&mut body, NONCE, b"nonce-1");
                } else if kind == ALLOCATE_REQUEST {
                    response_kind = SUCCESS_RESPONSE + ALLOCATE_REQUEST;
                    add_attribute(&mut body, LIFETIME, &600u32.to_be_bytes());
                    add_attribute(
                        &mut body,
                        XOR_RELAYED_ADDRESS,
                        &encode_xor_address(relay, transaction),
                    );
                } else if kind == CREATE_PERMISSION_REQUEST {
                    permissions += 1;
                    response_kind = SUCCESS_RESPONSE + CREATE_PERMISSION_REQUEST;
                } else {
                    panic!("unexpected TURN method {kind:#x}");
                }
                let authenticated = response_kind != 0x0113;
                let mut response = header(
                    response_kind,
                    (body.len() + if authenticated { 24 } else { 0 }) as u16,
                    transaction,
                );
                response.extend_from_slice(&body);
                if authenticated {
                    assert!(virtual_lan_transport::verify_integrity(
                        request,
                        &long_term_key("user", "aixnn.test", "password")
                    ));
                    let mut mac =
                        HmacSha1::new_from_slice(&long_term_key("user", "aixnn.test", "password"))
                            .unwrap();
                    mac.update(&response);
                    add_attribute(
                        &mut response,
                        MESSAGE_INTEGRITY,
                        &mac.finalize().into_bytes(),
                    );
                }
                server.send_to(&response, peer).await.unwrap();
                if permissions == 1 {
                    break;
                }
            }
        });
        let credentials = TurnCredentials {
            server: server_addr,
            username: "user".into(),
            credential: "password".into(),
            expires_at: Instant::now() + Duration::from_secs(300),
        };
        let (socket, _) =
            TurnUdpSocket::allocate(credentials, &["203.0.113.9:42000".parse().unwrap()])
                .await
                .unwrap();
        assert_eq!(socket.relay_addr(), relay);
        task.await.unwrap();
    }
}
