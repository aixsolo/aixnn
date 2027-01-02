//! Bounded opaque UDP forwarder for QUIC packets.
//!
//! It never parses QUIC or CTUN. Registrations carry control-plane-issued,
//! short-lived HMAC capabilities; relayed payloads remain opaque UDP bytes.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{net::UdpSocket, sync::Mutex, time::Instant};

type HmacSha256 = Hmac<Sha256>;

const REGISTRATION_MAGIC: &[u8; 8] = b"AIXRLY02";
const ACK_MAGIC: &[u8; 8] = b"AIXACK02";
const DATA_MAGIC: &[u8; 8] = b"AIXDAT02";
const MAX_ROUTE: usize = 256;
const MAX_PACKET: usize = 64 * 1024;
const MAX_ROUTES: usize = 4096;
const MAX_ROUTES_PER_SOURCE: usize = 64;
const REGISTRATION_TOKEN_BYTES: usize = 8 + 32;
const REGISTRATION_HEADER: usize = 13;
const DATA_HEADER: usize = 8 + 32;
const MAX_REGISTRATION_LIFETIME: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Role {
    Initiator = 1,
    Target = 2,
}

impl Role {
    fn from_byte(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Initiator),
            2 => Some(Self::Target),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Route {
    initiator: Option<SocketAddr>,
    target: Option<SocketAddr>,
    expires_at: Option<Instant>,
}

struct Registration {
    route: String,
    role: Role,
    token: Vec<u8>,
}

#[derive(Clone)]
pub struct OpaqueRelay {
    socket: Arc<UdpSocket>,
    routes: Arc<Mutex<HashMap<[u8; 32], Route>>>,
    registration_key: Arc<[u8; 32]>,
}

/// Creates the control-plane capability placed in one relay registration.
/// The target capability is released only after installation-proof
/// authentication; the initiator capability is released only after a session
/// grant is consumed.
pub fn registration_token(
    key: &[u8; 32],
    route: &str,
    role: Role,
    expires_at: DateTime<Utc>,
) -> Option<String> {
    let expiry = u64::try_from(expires_at.timestamp()).ok()?;
    let mut token = Vec::with_capacity(REGISTRATION_TOKEN_BYTES);
    token.extend_from_slice(&expiry.to_be_bytes());
    let mut mac = HmacSha256::new_from_slice(key).expect("fixed relay HMAC key length");
    mac.update(b"aixnn-opaque-relay-registration-v2\0");
    mac.update(&expiry.to_be_bytes());
    mac.update(&[role as u8]);
    mac.update(route.as_bytes());
    token.extend_from_slice(&mac.finalize().into_bytes());
    Some(URL_SAFE_NO_PAD.encode(token))
}

impl OpaqueRelay {
    pub async fn bind(bind: SocketAddr, registration_key: [u8; 32]) -> io::Result<Self> {
        Ok(Self {
            socket: Arc::new(UdpSocket::bind(bind).await?),
            routes: Arc::new(Mutex::new(HashMap::new())),
            registration_key: Arc::new(registration_key),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn spawn(self) {
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_PACKET];
            loop {
                let Ok((length, source)) = self.socket.recv_from(&mut buffer).await else {
                    break;
                };
                if length == 0 {
                    continue;
                }
                let packet = &buffer[..length];
                if let Some(registration) = parse_registration(packet) {
                    let Some(expires_at) = verify_registration(
                        &self.registration_key,
                        &registration.route,
                        registration.role,
                        &registration.token,
                    ) else {
                        continue;
                    };
                    let route_hash = route_hash(&registration.route);
                    let acknowledged = {
                        let mut routes = self.routes.lock().await;
                        prune_routes(&mut routes);
                        register_route(
                            &mut routes,
                            route_hash,
                            registration.role,
                            source,
                            expires_at,
                        )
                    };
                    if acknowledged {
                        let _ = self
                            .socket
                            .send_to(&ack_packet(route_hash, registration.role), source)
                            .await;
                    }
                    continue;
                }
                let Some((route_hash, _)) = parse_data(packet) else {
                    continue;
                };
                let destination = {
                    let mut routes = self.routes.lock().await;
                    prune_routes(&mut routes);
                    routes.get(&route_hash).and_then(|state| {
                        if state.initiator == Some(source) {
                            state.target
                        } else if state.target == Some(source) {
                            state.initiator
                        } else {
                            None
                        }
                    })
                };
                if let Some(destination) = destination {
                    let _ = self.socket.send_to(packet, destination).await;
                }
            }
        });
    }
}

/// Each admitted WebSocket has one connected UDP socket and no application queue.
/// TLS termination belongs to the existing HTTPS listener/reverse proxy.
#[derive(Clone)]
pub struct WebSocketRelay {
    destination: SocketAddr,
    max_per_source: usize,
    routes: Arc<Mutex<HashMap<[u8; 32], Route>>>,
    key: Arc<[u8; 32]>,
    connections: Arc<tokio::sync::Semaphore>,
    sources: Arc<std::sync::Mutex<HashMap<std::net::IpAddr, usize>>>,
}

impl OpaqueRelay {
    pub fn websocket_relay(&self) -> io::Result<WebSocketRelay> {
        let mut destination = self.local_addr()?;
        if destination.ip().is_unspecified() {
            destination.set_ip(if destination.is_ipv4() {
                std::net::Ipv4Addr::LOCALHOST.into()
            } else {
                std::net::Ipv6Addr::LOCALHOST.into()
            });
        }
        Ok(WebSocketRelay {
            destination,
            max_per_source: 16,
            routes: self.routes.clone(),
            key: self.registration_key.clone(),
            connections: Arc::new(tokio::sync::Semaphore::new(256)),
            sources: Arc::default(),
        })
    }
}

pub struct BridgePermit {
    _global: tokio::sync::OwnedSemaphorePermit,
    sources: Arc<std::sync::Mutex<HashMap<std::net::IpAddr, usize>>>,
    source: std::net::IpAddr,
}
impl Drop for BridgePermit {
    fn drop(&mut self) {
        if let Ok(mut sources) = self.sources.lock() {
            if let Some(count) = sources.get_mut(&self.source) {
                *count -= 1;
                if *count == 0 {
                    sources.remove(&self.source);
                }
            }
        }
    }
}

impl WebSocketRelay {
    pub fn with_source_limit(mut self, limit: usize) -> Self {
        self.max_per_source = limit.clamp(1, 256);
        self
    }

    pub fn admit(&self, source: std::net::IpAddr) -> Option<BridgePermit> {
        let global = self.connections.clone().try_acquire_owned().ok()?;
        let mut sources = self.sources.lock().ok()?;
        let count = sources.entry(source).or_default();
        if *count >= self.max_per_source {
            return None;
        }
        *count += 1;
        Some(BridgePermit {
            _global: global,
            sources: self.sources.clone(),
            source,
        })
    }

    pub async fn serve(self, mut ws: axum::extract::ws::WebSocket, _permit: BridgePermit) {
        use axum::extract::ws::Message;
        const IO_TIMEOUT: Duration = Duration::from_secs(5);
        let first = tokio::time::timeout(IO_TIMEOUT, ws.recv()).await;
        let Ok(Some(Ok(Message::Binary(first)))) = first else {
            return;
        };
        let Some(registration) = parse_registration(&first) else {
            return;
        };
        let Some(expiry) = verify_registration(
            &self.key,
            &registration.route,
            registration.role,
            &registration.token,
        ) else {
            return;
        };
        let hash = route_hash(&registration.route);
        // Allocate only after the capability has been authenticated.
        let bind = if self.destination.is_ipv4() {
            "127.0.0.1:0"
        } else {
            "[::1]:0"
        };
        let Ok(udp) = UdpSocket::bind(bind).await else {
            return;
        };
        if udp.connect(self.destination).await.is_err() {
            return;
        }
        let Ok(source) = udp.local_addr() else {
            return;
        };
        {
            // Only this server-internal path can move a role to a new source.
            // The capability above binds the move to the authenticated route,
            // role and absolute expiry. Public UDP registration stays pinned.
            let mut routes = self.routes.lock().await;
            prune_routes(&mut routes);
            if Instant::now() >= expiry
                || !register_authenticated_bridge(
                    &mut routes,
                    hash,
                    registration.role,
                    source,
                    expiry,
                )
            {
                return;
            }
        }
        if udp.send(&first).await.is_err() {
            return;
        }
        let mut buffer = vec![0; MAX_PACKET];
        let idle = tokio::time::sleep(Duration::from_secs(60));
        tokio::pin!(idle);
        loop {
            if Instant::now() >= expiry {
                break;
            }
            tokio::select! {
                _ = &mut idle => break,
                _ = tokio::time::sleep_until(expiry) => break,
                incoming = ws.recv() => {
                    match incoming {
                        Some(Ok(Message::Binary(packet))) => {
                            idle.as_mut().reset(Instant::now() + Duration::from_secs(60));
                            if packet.len() > MAX_PACKET { break; }
                            let valid = if packet.starts_with(REGISTRATION_MAGIC) {
                                packet == first
                            } else {
                                parse_data(&packet).is_some_and(|(route, _)| route == hash)
                            };
                            if !valid { break; }
                            if !matches!(tokio::time::timeout(IO_TIMEOUT, udp.send(&packet)).await, Ok(Ok(_))) { break; }
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            if !matches!(tokio::time::timeout_at(expiry.min(Instant::now() + IO_TIMEOUT), ws.send(Message::Pong(payload))).await, Ok(Ok(()))) { break; }
                        }
                        Some(Ok(Message::Pong(_))) => {},
                        _ => break,
                    }
                }
                received = udp.recv(&mut buffer) => {
                    let Ok(length) = received else { break; };
                    idle.as_mut().reset(Instant::now() + Duration::from_secs(60));
                    if !matches!(tokio::time::timeout_at(expiry.min(Instant::now() + IO_TIMEOUT), ws.send(Message::Binary(buffer[..length].to_vec()))).await, Ok(Ok(()))) { break; }
                }
            }
        }
    }
}

fn register_route(
    routes: &mut HashMap<[u8; 32], Route>,
    route_hash: [u8; 32],
    role: Role,
    source: SocketAddr,
    expires_at: Instant,
) -> bool {
    register_route_inner(routes, route_hash, role, source, expires_at, false)
}

// Called exclusively after server-side WebSocket capability verification.
fn register_authenticated_bridge(
    routes: &mut HashMap<[u8; 32], Route>,
    route_hash: [u8; 32],
    role: Role,
    source: SocketAddr,
    expires_at: Instant,
) -> bool {
    register_route_inner(routes, route_hash, role, source, expires_at, true)
}

fn register_route_inner(
    routes: &mut HashMap<[u8; 32], Route>,
    route_hash: [u8; 32],
    role: Role,
    source: SocketAddr,
    expires_at: Instant,
    authenticated_rebind: bool,
) -> bool {
    let is_new_route = !routes.contains_key(&route_hash);
    if is_new_route && routes.len() >= MAX_ROUTES {
        return false;
    }
    let source_routes = routes
        .values()
        .filter(|route| route.initiator == Some(source) || route.target == Some(source))
        .count();
    let slot_is_taken_by_other = routes.get(&route_hash).is_some_and(|route| match role {
        Role::Initiator => route
            .initiator
            .is_some_and(|registered| registered != source),
        Role::Target => route.target.is_some_and(|registered| registered != source),
    });
    if slot_is_taken_by_other && !authenticated_rebind {
        return false;
    }
    let slot_is_empty = routes.get(&route_hash).is_none_or(|route| match role {
        Role::Initiator => route.initiator.is_none(),
        Role::Target => route.target.is_none(),
    });
    if (slot_is_empty || slot_is_taken_by_other) && source_routes >= MAX_ROUTES_PER_SOURCE {
        return false;
    }
    let route = routes.entry(route_hash).or_default();
    let slot = match role {
        Role::Initiator => &mut route.initiator,
        Role::Target => &mut route.target,
    };
    *slot = Some(source);
    // 防止旧/短过期时间的对端心跳将另一端已续期的路由有效期往回覆盖，导致活跃中继链路被误回收。
    route.expires_at = Some(
        route
            .expires_at
            .map_or(expires_at, |current| current.max(expires_at)),
    );
    true
}

fn prune_routes(routes: &mut HashMap<[u8; 32], Route>) {
    let now = Instant::now();
    routes.retain(|_, route| route.expires_at.is_some_and(|until| until > now));
}

fn registration_signing_bytes(route: &str, role: Role, expiry: u64) -> Vec<u8> {
    let mut signed = Vec::with_capacity(48 + route.len());
    signed.extend_from_slice(b"aixnn-opaque-relay-registration-v2\0");
    signed.extend_from_slice(&expiry.to_be_bytes());
    signed.push(role as u8);
    signed.extend_from_slice(route.as_bytes());
    signed
}

fn verify_registration(key: &[u8; 32], route: &str, role: Role, token: &[u8]) -> Option<Instant> {
    if token.len() != REGISTRATION_TOKEN_BYTES {
        return None;
    }
    let expiry = u64::from_be_bytes(token[..8].try_into().expect("eight-byte expiry"));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let remaining = expiry.checked_sub(now)?;
    if remaining == 0 || remaining > MAX_REGISTRATION_LIFETIME.as_secs() {
        return None;
    }
    let mut mac = HmacSha256::new_from_slice(key).expect("fixed relay HMAC key length");
    mac.update(&registration_signing_bytes(route, role, expiry));
    mac.verify_slice(&token[8..]).ok()?;
    Some(Instant::now() + Duration::from_secs(remaining))
}

fn parse_registration(packet: &[u8]) -> Option<Registration> {
    if packet.len() < REGISTRATION_HEADER || &packet[..8] != REGISTRATION_MAGIC {
        return None;
    }
    let route_length = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let role = Role::from_byte(packet[10])?;
    let token_length = u16::from_be_bytes([packet[11], packet[12]]) as usize;
    if route_length == 0
        || route_length > MAX_ROUTE
        || token_length != REGISTRATION_TOKEN_BYTES
        || packet.len() != REGISTRATION_HEADER + route_length + token_length
    {
        return None;
    }
    let route_end = REGISTRATION_HEADER + route_length;
    let route = std::str::from_utf8(&packet[REGISTRATION_HEADER..route_end])
        .ok()?
        .to_owned();
    if !valid_route(&route) {
        return None;
    }
    Some(Registration {
        route,
        role,
        token: packet[route_end..].to_vec(),
    })
}

fn valid_route(route: &str) -> bool {
    !route.is_empty()
        && route.len() <= MAX_ROUTE
        && route
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn route_hash(route: &str) -> [u8; 32] {
    Sha256::digest(route.as_bytes()).into()
}

fn parse_data(packet: &[u8]) -> Option<([u8; 32], &[u8])> {
    if packet.len() <= DATA_HEADER || &packet[..8] != DATA_MAGIC {
        return None;
    }
    Some((
        packet[8..DATA_HEADER].try_into().ok()?,
        &packet[DATA_HEADER..],
    ))
}

fn ack_packet(route_hash: [u8; 32], role: Role) -> Vec<u8> {
    let mut packet = Vec::with_capacity(8 + route_hash.len() + 1);
    packet.extend_from_slice(ACK_MAGIC);
    packet.extend_from_slice(&route_hash);
    packet.push(role as u8);
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registration_packet_with_expiry(
        key: &[u8; 32],
        route: &str,
        role: Role,
        expires_at: DateTime<Utc>,
    ) -> Vec<u8> {
        let token = registration_token(key, route, role, expires_at).unwrap();
        let token = URL_SAFE_NO_PAD.decode(token).unwrap();
        let mut packet = Vec::new();
        packet.extend_from_slice(REGISTRATION_MAGIC);
        packet.extend_from_slice(&(route.len() as u16).to_be_bytes());
        packet.push(role as u8);
        packet.extend_from_slice(&(token.len() as u16).to_be_bytes());
        packet.extend_from_slice(route.as_bytes());
        packet.extend_from_slice(&token);
        packet
    }

    fn registration_packet(key: &[u8; 32], route: &str, role: Role) -> Vec<u8> {
        registration_packet_with_expiry(key, route, role, Utc::now() + chrono::Duration::minutes(5))
    }

    fn data_packet(route: &str, payload: &[u8]) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(DATA_MAGIC);
        packet.extend_from_slice(&route_hash(route));
        packet.extend_from_slice(payload);
        packet
    }

    async fn websocket_fixture() -> (String, SocketAddr, tokio::task::JoinHandle<()>) {
        use axum::{routing::get, Router};
        let relay = OpaqueRelay::bind("0.0.0.0:0".parse().unwrap(), [19; 32])
            .await
            .unwrap();
        let bridge = relay.websocket_relay().unwrap();
        let udp = bridge.destination;
        relay.spawn();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v1/relay/ws", listener.local_addr().unwrap());
        let app = Router::new().route(
            "/v1/relay/ws",
            get(move |upgrade: axum::extract::ws::WebSocketUpgrade| {
                let bridge = bridge.clone();
                async move {
                    let permit = bridge.admit(std::net::Ipv4Addr::LOCALHOST.into()).unwrap();
                    upgrade
                        .max_message_size(MAX_PACKET)
                        .max_frame_size(MAX_PACKET)
                        .on_upgrade(move |ws| bridge.serve(ws, permit))
                }
            }),
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (url, udp, server)
    }

    #[tokio::test]
    async fn websocket_bridges_udp_and_rejects_changed_registration() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::{connect_async, tungstenite::Message};
        let (url, address, server) = websocket_fixture().await;
        let old_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let registration = registration_packet(&[19; 32], "ws-route", Role::Initiator);
        old_udp.send_to(&registration, address).await.unwrap();
        let mut initial_ack = [0; 128];
        old_udp.recv(&mut initial_ack).await.unwrap();
        let (mut ws, _) = connect_async(&url).await.unwrap();
        ws.send(Message::Binary(registration.clone()))
            .await
            .unwrap();
        assert_eq!(
            ws.next().await.unwrap().unwrap().into_data(),
            ack_packet(route_hash("ws-route"), Role::Initiator)
        );
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.send_to(
            &registration_packet(&[19; 32], "ws-route", Role::Target),
            address,
        )
        .await
        .unwrap();
        let mut buffer = [0; 256];
        udp.recv(&mut buffer).await.unwrap();
        let packet = data_packet("ws-route", b"opaque encrypted QUIC");
        old_udp.send_to(&packet, address).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), udp.recv(&mut buffer))
                .await
                .is_err()
        );
        // Even replaying the valid registration on public UDP cannot rebind.
        old_udp.send_to(&registration, address).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), old_udp.recv(&mut buffer))
                .await
                .is_err()
        );
        ws.send(Message::Binary(packet.clone())).await.unwrap();
        let length = tokio::time::timeout(Duration::from_secs(1), udp.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..length], packet);
        udp.send_to(&packet, address).await.unwrap();
        assert_eq!(ws.next().await.unwrap().unwrap().into_data(), packet);
        ws.send(Message::Binary(registration_packet(
            &[19; 32],
            "different-route",
            Role::Initiator,
        )))
        .await
        .unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(1), ws.next())
            .await
            .unwrap()
            .is_none_or(|result| result.is_err() || result.unwrap().is_close()));
        server.abort();
    }

    #[tokio::test]
    async fn websocket_bridges_two_roles_and_rejects_oversized_frame() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::{connect_async, tungstenite::Message};
        let (url, _, server) = websocket_fixture().await;
        let (mut initiator, _) = connect_async(&url).await.unwrap();
        let (mut target, _) = connect_async(&url).await.unwrap();
        initiator
            .send(Message::Binary(registration_packet(
                &[19; 32],
                "ws-pair",
                Role::Initiator,
            )))
            .await
            .unwrap();
        target
            .send(Message::Binary(registration_packet(
                &[19; 32],
                "ws-pair",
                Role::Target,
            )))
            .await
            .unwrap();
        assert!(initiator.next().await.unwrap().unwrap().is_binary());
        assert!(target.next().await.unwrap().unwrap().is_binary());
        // A fresh authenticated bridge can replace this role. Teardown of the
        // old bridge must leave the replacement's relay slot untouched.
        let (mut replacement, _) = connect_async(&url).await.unwrap();
        replacement
            .send(Message::Binary(registration_packet(
                &[19; 32],
                "ws-pair",
                Role::Initiator,
            )))
            .await
            .unwrap();
        assert!(replacement.next().await.unwrap().unwrap().is_binary());
        initiator.close(None).await.unwrap();
        let mut initiator = replacement;
        let packet = data_packet("ws-pair", b"opaque QUIC bytes");
        initiator
            .send(Message::Binary(packet.clone()))
            .await
            .unwrap();
        assert_eq!(target.next().await.unwrap().unwrap().into_data(), packet);
        let _ = initiator
            .send(Message::Binary(vec![0; MAX_PACKET + 1]))
            .await;
        assert!(
            tokio::time::timeout(Duration::from_secs(1), initiator.next())
                .await
                .unwrap()
                .is_none_or(|result| result.is_err() || result.unwrap().is_close())
        );
        server.abort();
    }

    #[tokio::test]
    async fn websocket_expires_even_while_ping_is_active() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::{connect_async, tungstenite::Message};
        let (url, _, server) = websocket_fixture().await;
        let (mut ws, _) = connect_async(&url).await.unwrap();
        let token = registration_token(
            &[19; 32],
            "expiry-route",
            Role::Initiator,
            Utc::now() + chrono::Duration::seconds(2),
        )
        .unwrap();
        let token = URL_SAFE_NO_PAD.decode(token).unwrap();
        let mut packet = registration_packet(&[19; 32], "expiry-route", Role::Initiator);
        let length = packet.len();
        packet[length - token.len()..].copy_from_slice(&token);
        ws.send(Message::Binary(packet)).await.unwrap();
        assert!(ws.next().await.unwrap().unwrap().is_binary());
        let ended = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                if ws.send(Message::Ping(vec![])).await.is_err() {
                    break;
                }
                match ws.next().await {
                    Some(Ok(Message::Pong(_))) => {
                        tokio::time::sleep(Duration::from_millis(50)).await
                    }
                    _ => break,
                }
            }
        })
        .await;
        assert!(ended.is_ok());
        server.abort();
    }

    #[tokio::test]
    async fn websocket_rejects_bad_auth_and_caps_connections() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::{connect_async, tungstenite::Message};
        let (url, _, server) = websocket_fixture().await;
        let (mut ws, _) = connect_async(&url).await.unwrap();
        ws.send(Message::Binary(registration_packet(
            &[20; 32],
            "ws-route",
            Role::Initiator,
        )))
        .await
        .unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(1), ws.next())
            .await
            .unwrap()
            .is_none_or(|result| result.is_err() || result.unwrap().is_close()));
        let relay = OpaqueRelay::bind("127.0.0.1:0".parse().unwrap(), [19; 32])
            .await
            .unwrap();
        let bridge = relay.websocket_relay().unwrap();
        let source = std::net::Ipv4Addr::LOCALHOST.into();
        let permits: Vec<_> = (0..16).map(|_| bridge.admit(source).unwrap()).collect();
        assert!(bridge.admit(source).is_none());
        drop(permits);
        assert!(bridge.admit(source).is_some());
        server.abort();
    }

    #[test]
    fn registration_capability_is_role_route_and_expiry_bound() {
        let key = [7; 32];
        let route = "relay-route-123456";
        let token = registration_token(
            &key,
            route,
            Role::Initiator,
            Utc::now() + chrono::Duration::minutes(5),
        )
        .unwrap();
        let token = URL_SAFE_NO_PAD.decode(token).unwrap();
        assert!(verify_registration(&key, route, Role::Initiator, &token).is_some());
        assert!(verify_registration(&key, route, Role::Target, &token).is_none());
        assert!(verify_registration(&key, "other-route-123456", Role::Initiator, &token).is_none());
        let expired = registration_token(
            &key,
            route,
            Role::Initiator,
            Utc::now() - chrono::Duration::seconds(1),
        )
        .unwrap();
        assert!(verify_registration(
            &key,
            route,
            Role::Initiator,
            &URL_SAFE_NO_PAD.decode(expired).unwrap()
        )
        .is_none());
    }

    #[tokio::test]
    async fn rejects_unauthenticated_registration_and_acks_valid_retries() {
        let key = [8; 32];
        let relay = OpaqueRelay::bind("127.0.0.1:0".parse().unwrap(), key)
            .await
            .unwrap();
        let relay_addr = relay.local_addr().unwrap();
        relay.spawn();
        let source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let route = "relay-route-123456";
        let mut unauthenticated = registration_packet(&key, route, Role::Initiator);
        *unauthenticated.last_mut().unwrap() ^= 1;
        source.send_to(&unauthenticated, relay_addr).await.unwrap();
        let mut received = [0u8; 128];
        assert!(
            tokio::time::timeout(Duration::from_millis(100), source.recv_from(&mut received))
                .await
                .is_err()
        );

        let registration = registration_packet(&key, route, Role::Initiator);
        source.send_to(&registration, relay_addr).await.unwrap();
        let (_, _) = tokio::time::timeout(Duration::from_secs(1), source.recv_from(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received[..8], ACK_MAGIC);
        source.send_to(&registration, relay_addr).await.unwrap();
        let (length, _) =
            tokio::time::timeout(Duration::from_secs(1), source.recv_from(&mut received))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&received[..8], ACK_MAGIC);
        assert_eq!(received[length - 1], Role::Initiator as u8);
    }

    #[tokio::test]
    async fn forwards_only_authorized_enveloped_opaque_payloads() {
        let key = [9; 32];
        let relay = OpaqueRelay::bind("127.0.0.1:0".parse().unwrap(), key)
            .await
            .unwrap();
        let relay_addr = relay.local_addr().unwrap();
        relay.spawn();
        let initiator = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let route = "relay-route-123456";
        initiator
            .send_to(
                &registration_packet(&key, route, Role::Initiator),
                relay_addr,
            )
            .await
            .unwrap();
        target
            .send_to(&registration_packet(&key, route, Role::Target), relay_addr)
            .await
            .unwrap();
        let mut acknowledgement = [0u8; 128];
        initiator.recv_from(&mut acknowledgement).await.unwrap();
        target.recv_from(&mut acknowledgement).await.unwrap();
        initiator
            .send_to(&data_packet(route, b"opaque-quic"), relay_addr)
            .await
            .unwrap();
        let mut received = [0u8; 128];
        let (length, _) =
            tokio::time::timeout(Duration::from_secs(1), target.recv_from(&mut received))
                .await
                .unwrap()
                .unwrap();
        let (_, payload) = parse_data(&received[..length]).unwrap();
        assert_eq!(payload, b"opaque-quic");
    }

    #[test]
    fn caps_routes_per_source_without_evicting_existing_routes() {
        let source: SocketAddr = "127.0.0.1:10000".parse().unwrap();
        let until = Instant::now() + Duration::from_secs(60);
        let mut routes = HashMap::new();
        for index in 0..MAX_ROUTES_PER_SOURCE {
            assert!(register_route(
                &mut routes,
                route_hash(&format!("route-{index}")),
                Role::Initiator,
                source,
                until,
            ));
        }
        assert!(!register_route(
            &mut routes,
            route_hash("route-overflow"),
            Role::Initiator,
            source,
            until,
        ));
        assert_eq!(routes.len(), MAX_ROUTES_PER_SOURCE);
    }

    #[tokio::test]
    async fn shorter_peer_heartbeat_does_not_shrink_route_expiry() {
        let key = [13; 32];
        let relay = OpaqueRelay::bind("127.0.0.1:0".parse().unwrap(), key)
            .await
            .unwrap();
        let relay_addr = relay.local_addr().unwrap();
        relay.spawn();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let initiator = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let route = "relay-monotonic-route";

        // Target registers a 60s route; initiator follows with a 2s heartbeat.
        // Monotonic route expiry must preserve the 60s ceiling so initiator's
        // shorter token expiry never causes premature route pruning.
        let target_reg = registration_packet_with_expiry(
            &key,
            route,
            Role::Target,
            Utc::now() + chrono::Duration::seconds(60),
        );
        let initiator_reg = registration_packet_with_expiry(
            &key,
            route,
            Role::Initiator,
            Utc::now() + chrono::Duration::seconds(2),
        );
        target.send_to(&target_reg, relay_addr).await.unwrap();
        let mut ack = [0u8; 128];
        target.recv_from(&mut ack).await.unwrap();

        initiator.send_to(&initiator_reg, relay_addr).await.unwrap();
        initiator.recv_from(&mut ack).await.unwrap();

        tokio::time::sleep(Duration::from_millis(2500)).await;

        initiator
            .send_to(&data_packet(route, b"still-alive"), relay_addr)
            .await
            .unwrap();
        let mut received = [0u8; 128];
        let (length, _) =
            tokio::time::timeout(Duration::from_secs(1), target.recv_from(&mut received))
                .await
                .unwrap()
                .unwrap();
        let (_, payload) = parse_data(&received[..length]).unwrap();
        assert_eq!(payload, b"still-alive");
    }
}
