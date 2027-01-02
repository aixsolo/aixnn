//! Native, encrypted layer-3 virtual LAN transport.
//! The relay only receives a fixed routing header and AEAD ciphertext.
use crate::turn::{TurnCredentials, TurnDatagramTransport};
use std::collections::HashMap;
#[cfg(not(target_os = "windows"))]
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command;
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit, Nonce,
};
use futures_util::{SinkExt, StreamExt};
use hkdf::Hkdf;
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::sync::oneshot;
use tokio_tungstenite::{connect_async, tungstenite::Message};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

const MAX_PACKET: usize = 1160;
const WIRE_VERSION: u8 = 1;
const HEADER_LEN: usize = 1 + 4 + 4 + 12;

pub(crate) async fn parse_turn_credentials(
    response: serde_json::Value,
) -> Result<TurnCredentials, String> {
    use serde_json::Value;
    if response["provider"].as_str() != Some("cloudflare_turn") {
        return Err("Unsupported virtual LAN provider".into());
    }
    let expires = response["expires_at"]
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .ok_or("Invalid TURN credential expiry")?;
    let measured_at = std::time::Instant::now();
    let lifetime = (expires.with_timezone(&chrono::Utc) - chrono::Utc::now())
        .to_std()
        .map_err(|_| "TURN credentials expired")?;
    let servers = response["ice_servers"]
        .as_array()
        .ok_or("TURN servers missing")?;
    let mut selected = None;
    for server in servers {
        let urls: Vec<&str> = match &server["urls"] {
            Value::String(url) => vec![url.as_str()],
            Value::Array(urls) => urls.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        };
        for url in urls {
            let Some(authority) = url.strip_prefix("turn:") else {
                continue;
            };
            if authority.contains("transport=tcp") {
                continue;
            }
            let authority = authority.split('?').next().ok_or("Invalid TURN URL")?;
            let authority = if authority.contains(':') {
                authority.to_string()
            } else {
                format!("{authority}:3478")
            };
            let endpoint = tokio::net::lookup_host(&authority)
                .await
                .map_err(|e| format!("TURN DNS failed: {e}"))?
                .find(|address| address.is_ipv4())
                .ok_or("TURN IPv4 endpoint unavailable")?;
            selected = Some(crate::turn::TurnCredentials {
                server: endpoint,
                username: server["username"]
                    .as_str()
                    .ok_or("TURN username missing")?
                    .to_owned(),
                credential: server["credential"]
                    .as_str()
                    .ok_or("TURN credential missing")?
                    .to_owned(),
                expires_at: measured_at + lifetime,
            });
            break;
        }
        if selected.is_some() {
            break;
        }
    }
    selected.ok_or("TURN UDP endpoint missing".into())
}

/// Provider selection is explicit; unavailable providers never fall back to backend relay.
#[derive(Clone)]
pub enum TransportProvider {
    CloudflareTurn(TurnCredentials),
    LegacyWss,
}
impl TransportProvider {
    pub fn name(&self) -> &'static str {
        match self {
            Self::CloudflareTurn(_) => "cloudflare_turn",
            Self::LegacyWss => "legacy_wss",
        }
    }
}
/// Provider-neutral encrypted datagram boundary. Add suppliers here, leaving TUN and crypto unchanged.
enum DatagramProvider {
    CloudflareTurn(Arc<TurnDatagramTransport>),
}
impl DatagramProvider {
    fn relay_addr(&self) -> SocketAddr {
        match self {
            Self::CloudflareTurn(t) => t.relay_addr(),
        }
    }
    async fn add_peer(&self, peer: SocketAddr) -> Result<(), String> {
        match self {
            Self::CloudflareTurn(t) => t.add_peer(peer).await.map_err(|e| e.to_string()),
        }
    }
    async fn remove_peer(&self, peer: SocketAddr) -> Result<(), String> {
        match self {
            Self::CloudflareTurn(t) => t.remove_peer(peer).await.map_err(|e| e.to_string()),
        }
    }
    async fn send_to(&self, peer: SocketAddr, payload: &[u8]) -> Result<(), String> {
        match self {
            Self::CloudflareTurn(t) => t.send_to(peer, payload).await.map_err(|e| e.to_string()),
        }
    }
    async fn recv_from(&self) -> Result<(SocketAddr, Vec<u8>), String> {
        match self {
            Self::CloudflareTurn(t) => t.recv_from().await.map_err(|e| e.to_string()),
        }
    }
    async fn shutdown(&self) {
        match self {
            Self::CloudflareTurn(t) => {
                let _ = t.shutdown().await;
            }
        }
    }
}

#[derive(Clone)]
pub struct VirtualLanConfig {
    pub network_id: String,
    pub cidr: Ipv4Net,
    pub virtual_ip: Ipv4Addr,
    pub tunnel_url: String,
    pub access_token: String,
    pub device_id: String,
    pub install_proof: String,
    pub provider: TransportProvider,
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VirtualLanStatus {
    pub provider: &'static str,
    pub interface_name: String,
    pub virtual_ip: Ipv4Addr,
    pub cidr: String,
}

pub struct VirtualLanRuntime {
    pub status: VirtualLanStatus,
    stop_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<Result<(), String>>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ServerEvent {
    Ready {
        virtual_ip: Ipv4Addr,
        cidr: String,
        peers: Vec<Peer>,
        #[serde(default)]
        session_id: String,
        #[serde(default)]
        lease_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    },
    PeerOnline {
        peer: Peer,
    },
    TurnCredentials {
        provider: String,
        ice_servers: serde_json::Value,
        expires_at: String,
    },
    Reallocated {
        virtual_ip: Ipv4Addr,
        cidr: String,
        session_id: String,
        lease_expires_at: chrono::DateTime<chrono::Utc>,
        peers: Vec<Peer>,
    },
    Lease {
        session_id: String,
        lease_expires_at: chrono::DateTime<chrono::Utc>,
    },
    PeerOffline {
        virtual_ip: Ipv4Addr,
        #[serde(default)]
        session_id: String,
    },
}

#[derive(Deserialize)]
struct Peer {
    virtual_ip: Ipv4Addr,
    public_key: String,
    #[serde(default)]
    device_id: String,
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    endpoint: Option<SocketAddr>,
    #[serde(default)]
    lease_expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

struct PeerKey {
    device_id: String,
    lease_deadline: Option<tokio::time::Instant>,
    endpoint: Option<SocketAddr>,
    session_id: String,
    public_key: String,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    nonce_prefix: Option<[u8; 4]>,
    max_seen: u64,
    replay_bits: u64,
}

impl Drop for PeerKey {
    fn drop(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
    }
}

impl VirtualLanRuntime {
    /// Opens a real TUN device. OS route configuration requires root/CAP_NET_ADMIN.
    pub async fn start(mut config: VirtualLanConfig) -> Result<Self, String> {
        validate_config(&config)?;
        let mut secret_bytes = [0u8; 32];
        getrandom::fill(&mut secret_bytes).map_err(|e| format!("key generation failed: {e}"))?;
        let secret = StaticSecret::from(secret_bytes);
        secret_bytes.fill(0);
        let public = PublicKey::from(&secret);
        // Complete system authorization before exposing a live relay peer.
        let mut tun_config = config.clone();
        tun_config.access_token.zeroize();
        tun_config.install_proof.zeroize();
        tun_config.provider = TransportProvider::LegacyWss;
        let runtime = tokio::runtime::Handle::current();
        let tun = tokio::task::spawn_blocking(move || {
            let _entered = runtime.enter();
            Tun::open(&tun_config)
        })
        .await
        .map_err(|e| e.to_string())??;
        let provider_name = config.provider.name();
        let credential_expiry = match &config.provider {
            TransportProvider::CloudflareTurn(credentials) => Some(
                chrono::Utc::now()
                    + chrono::Duration::from_std(
                        credentials
                            .expires_at
                            .saturating_duration_since(std::time::Instant::now()),
                    )
                    .map_err(|_| "invalid credential expiry")?,
            ),
            TransportProvider::LegacyWss => None,
        };
        let transport = match std::mem::replace(&mut config.provider, TransportProvider::LegacyWss)
        {
            TransportProvider::CloudflareTurn(credentials) => {
                Some(DatagramProvider::CloudflareTurn(
                    TurnDatagramTransport::allocate(credentials)
                        .await
                        .map_err(|e| e.to_string())?,
                ))
            }
            TransportProvider::LegacyWss => None,
        };
        let (mut ws, _) = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            connect_async(&config.tunnel_url),
        )
        .await
        .map_err(|_| "virtual LAN tunnel connection timed out")?
        .map_err(|e| format!("virtual LAN tunnel connection failed: {e}"))?;
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            ws.send(Message::Text(
                serde_json::json!({
                    "access_token": &config.access_token,
                    "device_id": &config.device_id,
                    "install_proof": &config.install_proof,
                    "public_key": BASE64.encode(public.as_bytes()),
                    "provider": if transport.is_some() { "cloudflare_turn" } else { "legacy_wss" },
                    "endpoint": transport.as_ref().map(|t| t.relay_addr()),
                    "credentials_expires_at": credential_expiry,
                })
                .to_string(),
            )),
        )
        .await
        .map_err(|_| "virtual LAN authentication timed out")?
        .map_err(|e| format!("virtual LAN authentication failed: {e}"))?;
        config.access_token.zeroize();
        config.install_proof.zeroize();
        let ready = tokio::time::timeout(std::time::Duration::from_secs(10), ws.next())
            .await
            .map_err(|_| "tunnel ready event timed out")?
            .ok_or("tunnel closed before authentication")?
            .map_err(|e| e.to_string())?;
        let ServerEvent::Ready {
            virtual_ip,
            cidr,
            peers,
            session_id,
            lease_expires_at,
        } = parse_event(ready)?
        else {
            return Err("tunnel did not confirm membership".into());
        };
        if virtual_ip != config.virtual_ip || cidr.parse::<Ipv4Net>().ok() != Some(config.cidr) {
            return Err("tunnel assignment differs from control plane".into());
        }
        if transport.is_some() && (session_id.is_empty() || lease_expires_at.is_none()) {
            return Err("control plane did not provide a session lease".into());
        }
        if transport.is_some()
            && lease_expires_at.is_none_or(|expiry| {
                expiry <= chrono::Utc::now()
                    || expiry > chrono::Utc::now() + chrono::Duration::seconds(45)
            })
        {
            return Err("invalid initial authorization lease".into());
        }
        config.session_id = session_id;
        let mut peer_keys = HashMap::new();
        for peer in peers {
            let endpoint = peer.endpoint;
            install_peer(&config, &secret, peer, &mut peer_keys)?;
            if let Some(t) = &transport {
                t.add_peer(endpoint.ok_or("peer has no relay endpoint")?)
                    .await?;
            }
        }
        let status = VirtualLanStatus {
            provider: provider_name,
            interface_name: tun.name.clone(),
            virtual_ip: config.virtual_ip,
            cidr: config.cidr.to_string(),
        };
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(run(
            config,
            secret,
            tun,
            ws,
            peer_keys,
            transport,
            lease_expires_at,
            stop_rx,
        ));
        Ok(Self {
            status,
            stop_tx: Some(stop_tx),
            task,
        })
    }

    pub async fn stop(mut self) -> Result<(), String> {
        if let Some(stop) = self.stop_tx.take() {
            let _ = stop.send(());
        }
        (&mut self.task).await.map_err(|e| e.to_string())?
    }

    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

impl Drop for VirtualLanRuntime {
    fn drop(&mut self) {
        if let Some(stop) = self.stop_tx.take() {
            let _ = stop.send(());
        }
    }
}

fn validate_config(config: &VirtualLanConfig) -> Result<(), String> {
    if config.cidr.prefix_len() != 24
        || !config.cidr.contains(&config.virtual_ip)
        || config.virtual_ip == config.cidr.network()
        || config.virtual_ip == config.cidr.broadcast()
    {
        return Err("virtual LAN requires a usable IPv4 address within a /24 network".into());
    }
    validate_overlay_address(config.virtual_ip, config.cidr)?;
    if config.network_id.is_empty()
        || config.network_id.len() > 128
        || config.device_id.is_empty()
        || config.access_token.is_empty()
        || config.install_proof.is_empty()
    {
        return Err("virtual LAN credentials or network ID are missing".into());
    }
    let url = reqwest::Url::parse(&config.tunnel_url).map_err(|_| "invalid tunnel URL")?;
    if url.scheme() != "wss" && !(url.scheme() == "ws" && url.host_str() == Some("127.0.0.1")) {
        return Err("virtual LAN tunnel requires WSS".into());
    }
    for (name, existing) in local_ipv4_networks()? {
        if existing.contains(&config.cidr.network()) || config.cidr.contains(&existing.network()) {
            return Err(format!(
                "virtual LAN subnet conflicts with interface {name} ({existing})"
            ));
        }
    }
    Ok(())
}

#[cfg(any(target_os = "windows", test))]
fn ipv4_network_from_native_dwords(
    address: u32,
    mask: u32,
) -> Result<Ipv4Net, ipnet::PrefixLenError> {
    Ipv4Net::with_netmask(
        Ipv4Addr::from(address.to_ne_bytes()),
        Ipv4Addr::from(mask.to_ne_bytes()),
    )
}

// get_if_addrs 0.5 reconstructs Windows non-byte-aligned prefix masks
// incorrectly. Use the native IPv4 table, whose address/mask DWORDs retain
// network-order bytes, and keep the same strict subnet overlap checks.
#[cfg(target_os = "windows")]
fn local_ipv4_networks() -> Result<Vec<(String, Ipv4Net)>, String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIpAddrTable, MIB_IPADDRTABLE};
    let mut bytes = 0u32;
    let result = unsafe { GetIpAddrTable(std::ptr::null_mut(), &mut bytes, 0) };
    if result != 122 && result != 0 {
        return Err(format!("IPv4 interface enumeration failed: {result}"));
    }
    for _ in 0..3 {
        if bytes as usize > 4 * 1024 * 1024
            || (bytes as usize) < std::mem::size_of::<MIB_IPADDRTABLE>()
        {
            return Err("invalid IPv4 interface table size".into());
        }
        // DWORD storage guarantees the table's required alignment.
        let mut storage = vec![0u32; (bytes as usize).div_ceil(4)];
        let available = storage.len() * std::mem::size_of::<u32>();
        let table = storage.as_mut_ptr().cast::<MIB_IPADDRTABLE>();
        let result = unsafe { GetIpAddrTable(table, &mut bytes, 0) };
        if result == 122 {
            continue;
        }
        if result != 0 {
            return Err(format!("IPv4 interface enumeration failed: {result}"));
        }
        let count = unsafe { (*table).dwNumEntries as usize };
        let row_size = std::mem::size_of_val(unsafe { &(*table).table[0] });
        let offset = std::mem::size_of::<u32>();
        if count > available.saturating_sub(offset) / row_size {
            return Err("invalid IPv4 interface table length".into());
        }
        let rows = unsafe { std::slice::from_raw_parts((*table).table.as_ptr(), count) };
        return rows
            .iter()
            .map(|row| {
                ipv4_network_from_native_dwords(row.dwAddr, row.dwMask)
                    .map(|network| (format!("index {}", row.dwIndex), network))
                    .map_err(|error| format!("invalid native IPv4 interface mask: {error}"))
            })
            .collect();
    }
    Err("IPv4 interface table changed repeatedly".into())
}

#[cfg(not(target_os = "windows"))]
fn local_ipv4_networks() -> Result<Vec<(String, Ipv4Net)>, String> {
    get_if_addrs::get_if_addrs()
        .map_err(|error| error.to_string())?
        .into_iter()
        .filter_map(|iface| match iface.addr {
            get_if_addrs::IfAddr::V4(v4) => Some(
                Ipv4Net::with_netmask(v4.ip, v4.netmask)
                    .map(|network| (iface.name, network))
                    .map_err(|error| error.to_string()),
            ),
            _ => None,
        })
        .collect()
}

fn validate_overlay_address(ip: Ipv4Addr, cidr: Ipv4Net) -> Result<(), String> {
    let pool: Ipv4Net = "100.96.0.0/11".parse().expect("fixed overlay pool");
    if cidr.prefix_len() != 24
        || !pool.contains(&cidr.network())
        || !cidr.contains(&ip)
        || ip.octets()[3] < 2
        || ip.octets()[3] > 254
    {
        return Err("virtual LAN assignment is outside the allowed overlay pool".into());
    }
    Ok(())
}

fn parse_event(message: Message) -> Result<ServerEvent, String> {
    match message {
        Message::Text(text) => {
            serde_json::from_str(&text).map_err(|e| format!("invalid tunnel event: {e}"))
        }
        _ => Err("unexpected tunnel control frame".into()),
    }
}

fn install_peer(
    config: &VirtualLanConfig,
    secret: &StaticSecret,
    peer: Peer,
    keys: &mut HashMap<Ipv4Addr, PeerKey>,
) -> Result<(), String> {
    if !config.cidr.contains(&peer.virtual_ip)
        || peer.virtual_ip == config.virtual_ip
        || peer.virtual_ip == config.cidr.network()
        || peer.virtual_ip == config.cidr.broadcast()
    {
        return Err("invalid peer virtual IP".into());
    }
    if !config.session_id.is_empty()
        && (peer.device_id.is_empty() || peer.session_id.is_empty() || peer.endpoint.is_none())
    {
        return Err("peer identity or session endpoint missing".into());
    }
    let peer_deadline = peer.lease_expires_at.map(lease_deadline).transpose()?;
    if !config.session_id.is_empty() && peer_deadline.is_none() {
        return Err("peer authorization lease missing".into());
    }
    if let Some(existing) = keys.get_mut(&peer.virtual_ip) {
        if existing.session_id == peer.session_id
            && existing.public_key == peer.public_key
            && existing.device_id == peer.device_id
        {
            existing.lease_deadline = peer_deadline;
            existing.endpoint = peer.endpoint;
            return Ok(());
        }
    }
    let bytes = BASE64
        .decode(&peer.public_key)
        .map_err(|_| "invalid peer public key")?;
    let public_bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "invalid peer public key length")?;
    let shared = secret.diffie_hellman(&PublicKey::from(public_bytes));
    if shared.as_bytes().iter().all(|b| *b == 0) {
        return Err("invalid peer public key".into());
    }
    let mut context = Vec::with_capacity(160);
    context.extend_from_slice(b"aixnn-virtual-lan-v1\0");
    context.extend_from_slice(config.network_id.as_bytes());
    context.push(0);
    let (lower, upper) = if config.virtual_ip < peer.virtual_ip {
        (config.virtual_ip, peer.virtual_ip)
    } else {
        (peer.virtual_ip, config.virtual_ip)
    };
    context.extend_from_slice(&lower.octets());
    context.extend_from_slice(&upper.octets());
    if !config.session_id.is_empty() {
        let identities = if config.virtual_ip < peer.virtual_ip {
            [
                &config.device_id,
                &config.session_id,
                &peer.device_id,
                &peer.session_id,
            ]
        } else {
            [
                &peer.device_id,
                &peer.session_id,
                &config.device_id,
                &config.session_id,
            ]
        };
        for identity in identities {
            context.extend_from_slice(&(identity.len() as u32).to_be_bytes());
            context.extend_from_slice(identity.as_bytes());
        }
    }
    let hkdf = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut send_key = [0; 32];
    let mut recv_key = [0; 32];
    context.extend_from_slice(&config.virtual_ip.octets());
    context.extend_from_slice(&peer.virtual_ip.octets());
    hkdf.expand(&context, &mut send_key)
        .map_err(|_| "peer key derivation failed")?;
    context.truncate(context.len() - 8);
    context.extend_from_slice(&peer.virtual_ip.octets());
    context.extend_from_slice(&config.virtual_ip.octets());
    hkdf.expand(&context, &mut recv_key)
        .map_err(|_| "peer key derivation failed")?;
    keys.insert(
        peer.virtual_ip,
        PeerKey {
            device_id: peer.device_id,
            lease_deadline: peer_deadline,
            endpoint: peer.endpoint,
            session_id: peer.session_id,
            public_key: peer.public_key,
            send_key,
            recv_key,
            nonce_prefix: None,
            max_seen: 0,
            replay_bits: 0,
        },
    );
    Ok(())
}

fn lease_deadline(expiry: chrono::DateTime<chrono::Utc>) -> Result<tokio::time::Instant, String> {
    let remaining = (expiry - chrono::Utc::now())
        .to_std()
        .map_err(|_| "authorization lease expired")?;
    if remaining.is_zero() || remaining > std::time::Duration::from_secs(45) {
        return Err("invalid authorization lease duration".into());
    }
    Ok(tokio::time::Instant::now() + remaining.min(std::time::Duration::from_secs(30)))
}

fn packet_addresses(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if packet.len() < 20 || packet.len() > MAX_PACKET || packet[0] >> 4 != 4 {
        return None;
    }
    let header_len = ((packet[0] & 15) as usize) * 4;
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if header_len < 20 || total_len < header_len || total_len != packet.len() {
        return None;
    }
    let mut sum = 0u32;
    for word in packet[..header_len].as_chunks::<2>().0 {
        sum += u16::from_be_bytes([word[0], word[1]]) as u32;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    if sum != 0xffff {
        return None;
    }
    Some((
        Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
    ))
}

fn encrypt_packet(
    config: &VirtualLanConfig,
    packet: &[u8],
    keys: &HashMap<Ipv4Addr, PeerKey>,
    nonce_prefix: [u8; 4],
    counter: &mut u64,
) -> Option<Vec<u8>> {
    let (src, dst) = packet_addresses(packet)?;
    if src != config.virtual_ip || !config.cidr.contains(&dst) {
        return None;
    }
    let peer = keys.get(&dst)?;
    if peer
        .lease_deadline
        .is_some_and(|expiry| tokio::time::Instant::now() >= expiry)
    {
        return None;
    }
    let key = &peer.send_key;
    let mut wire = Vec::with_capacity(HEADER_LEN + packet.len() + 16);
    wire.push(WIRE_VERSION);
    wire.extend_from_slice(&src.octets());
    wire.extend_from_slice(&dst.octets());
    *counter = counter.checked_add(1)?;
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&nonce_prefix);
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    wire.extend_from_slice(&nonce);
    let mut aad = wire[..9].to_vec();
    aad.extend_from_slice(config.network_id.as_bytes());
    let cipher = ChaCha20Poly1305::new_from_slice(key).ok()?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: packet,
                aad: &aad,
            },
        )
        .ok()?;
    wire.extend_from_slice(&ciphertext);
    Some(wire)
}

fn decrypt_packet(
    config: &VirtualLanConfig,
    wire: &[u8],
    keys: &mut HashMap<Ipv4Addr, PeerKey>,
) -> Option<Vec<u8>> {
    if wire.len() < HEADER_LEN + 20 + 16
        || wire.len() > HEADER_LEN + MAX_PACKET + 16
        || wire[0] != WIRE_VERSION
    {
        return None;
    }
    let src = Ipv4Addr::new(wire[1], wire[2], wire[3], wire[4]);
    let dst = Ipv4Addr::new(wire[5], wire[6], wire[7], wire[8]);
    if dst != config.virtual_ip || !config.cidr.contains(&src) {
        return None;
    }
    let peer = keys.get_mut(&src)?;
    if peer
        .lease_deadline
        .is_some_and(|expiry| tokio::time::Instant::now() >= expiry)
    {
        return None;
    }
    let nonce_prefix: [u8; 4] = wire[9..13].try_into().ok()?;
    let counter = u64::from_be_bytes(wire[13..21].try_into().ok()?);
    if counter == 0
        || peer
            .nonce_prefix
            .is_some_and(|prefix| prefix != nonce_prefix)
    {
        return None;
    }
    if peer.nonce_prefix.is_some() && counter <= peer.max_seen {
        let gap = peer.max_seen - counter;
        if gap >= 64 || peer.replay_bits & (1u64 << gap) != 0 {
            return None;
        }
    }
    let key = &peer.recv_key;
    let mut aad = wire[..9].to_vec();
    aad.extend_from_slice(config.network_id.as_bytes());
    let cipher = ChaCha20Poly1305::new_from_slice(key).ok()?;
    let packet = cipher
        .decrypt(
            Nonce::from_slice(&wire[9..21]),
            Payload {
                msg: &wire[21..],
                aad: &aad,
            },
        )
        .ok()?;
    if packet_addresses(&packet) != Some((src, dst)) {
        return None;
    }
    if peer.nonce_prefix.is_none() {
        peer.nonce_prefix = Some(nonce_prefix);
    }
    if counter > peer.max_seen {
        let shift = counter - peer.max_seen;
        peer.replay_bits = if shift >= 64 {
            0
        } else {
            peer.replay_bits << shift
        };
        peer.replay_bits |= 1;
        peer.max_seen = counter;
    } else {
        peer.replay_bits |= 1u64 << (peer.max_seen - counter);
    }
    Some(packet)
}

// Each argument is a distinct actor resource or protocol field.
#[allow(clippy::too_many_arguments)]
async fn renew_transport(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    config: &mut VirtualLanConfig,
    secret: &mut StaticSecret,
    keys: &mut HashMap<Ipv4Addr, PeerKey>,
    transport: &mut Option<DatagramProvider>,
    authorization_deadline: &mut Option<tokio::time::Instant>,
    nonce_prefix: &mut [u8; 4],
    counter: &mut u64,
    credential_response: serde_json::Value,
) -> Result<(), String> {
    let credentials = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        parse_turn_credentials(credential_response),
    )
    .await
    .map_err(|_| "TURN credential resolution timed out")??;
    let replacement = DatagramProvider::CloudflareTurn(
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            TurnDatagramTransport::allocate(credentials),
        )
        .await
        .map_err(|_| "TURN renewal allocation timed out")?
        .map_err(|e| e.to_string())?,
    );
    let mut fresh_secret = [0u8; 32];
    getrandom::fill(&mut fresh_secret).map_err(|e| e.to_string())?;
    *secret = StaticSecret::from(fresh_secret);
    fresh_secret.zeroize();
    // Pause the packet loop until the control plane binds the new allocation and key to a fresh session.
    tokio::time::timeout(std::time::Duration::from_secs(5), ws.send(Message::Text(serde_json::json!({
        "type": "reallocate", "endpoint": replacement.relay_addr(), "public_key": BASE64.encode(PublicKey::from(&*secret).as_bytes()),
    }).to_string()))).await.map_err(|_| "TURN renewal advertisement timed out")?.map_err(|e| e.to_string())?;
    let renewed = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let message = ws
                .next()
                .await
                .ok_or("control closed during TURN renewal")?
                .map_err(|e| e.to_string())?;
            match message {
                Message::Text(text) => {
                    let event: ServerEvent =
                        serde_json::from_str(&text).map_err(|e| e.to_string())?;
                    if matches!(event, ServerEvent::Reallocated { .. }) {
                        return Ok::<_, String>(event);
                    }
                    if matches!(
                        event,
                        ServerEvent::Ready { .. } | ServerEvent::TurnCredentials { .. }
                    ) {
                        return Err("invalid event during TURN renewal".into());
                    }
                }
                Message::Ping(payload) => ws
                    .send(Message::Pong(payload))
                    .await
                    .map_err(|e| e.to_string())?,
                Message::Pong(_) => {}
                _ => return Err("control disconnected during TURN renewal".into()),
            }
        }
    })
    .await
    .map_err(|_| "TURN renewal confirmation timed out")??;
    let ServerEvent::Reallocated {
        virtual_ip,
        cidr,
        session_id,
        lease_expires_at,
        peers,
    } = renewed
    else {
        unreachable!()
    };
    if virtual_ip != config.virtual_ip
        || cidr.parse::<Ipv4Net>().ok() != Some(config.cidr)
        || session_id.is_empty()
        || session_id == config.session_id
    {
        return Err("invalid renewed control session".into());
    }
    *authorization_deadline = Some(lease_deadline(lease_expires_at)?);
    config.session_id = session_id;
    keys.clear();
    for peer in peers {
        let endpoint = peer.endpoint;
        install_peer(config, secret, peer, keys)?;
        replacement
            .add_peer(endpoint.ok_or("renewed peer endpoint missing")?)
            .await?;
    }
    getrandom::fill(nonce_prefix).map_err(|e| e.to_string())?;
    *counter = 0;
    if let Some(old) = transport.replace(replacement) {
        old.shutdown().await;
    }
    Ok(())
}

// Each argument is a distinct actor resource or protocol field.
#[allow(clippy::too_many_arguments)]
async fn run(
    mut config: VirtualLanConfig,
    mut secret: StaticSecret,
    tun: Tun,
    mut ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    mut keys: HashMap<Ipv4Addr, PeerKey>,
    mut transport: Option<DatagramProvider>,
    lease_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    mut stop_rx: oneshot::Receiver<()>,
) -> Result<(), String> {
    let mut buf = [0u8; MAX_PACKET + 4];
    let mut nonce_prefix = [0u8; 4];
    getrandom::fill(&mut nonce_prefix).map_err(|e| e.to_string())?;
    let mut counter = 0u64;
    let mut heartbeat = tokio::time::interval(std::time::Duration::from_secs(25));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;
    let mut last_received = tokio::time::Instant::now();
    let mut lease_check = tokio::time::interval(std::time::Duration::from_secs(1));
    let mut authorization_deadline = lease_expires_at.map(lease_deadline).transpose()?;
    let result = async {
    loop {
        tokio::select! {
            _ = &mut stop_rx => break Ok(()),
            _ = lease_check.tick(), if transport.is_some() => {
                if authorization_deadline.is_none_or(|expiry| tokio::time::Instant::now() >= expiry) {
                    break Err("virtual LAN authorization lease expired".into());
                }
            }
            relayed = async { transport.as_ref().unwrap().recv_from().await }, if transport.is_some() => {
                if authorization_deadline.is_none_or(|expiry| tokio::time::Instant::now() >= expiry) {
                    break Err("virtual LAN authorization lease expired".into());
                }
                let (endpoint, wire) = relayed.map_err(|e| e.to_string())?;
                if wire.len() < HEADER_LEN { continue; }
                let src = Ipv4Addr::new(wire[1], wire[2], wire[3], wire[4]);
                if keys.get(&src).and_then(|key| key.endpoint) != Some(endpoint) { continue; }
                if let Some(packet) = decrypt_packet(&config, &wire, &mut keys) {
                    tokio::time::timeout(std::time::Duration::from_secs(5), tun.write(&packet))
                        .await.map_err(|_| "TUN write timed out")?.map_err(|e| e.to_string())?;
                }
            }
            _ = heartbeat.tick() => {
                if last_received.elapsed() > std::time::Duration::from_secs(75) {
                    break Err("virtual LAN heartbeat timed out".into());
                }
                match tokio::time::timeout(std::time::Duration::from_secs(5), ws.send(Message::Ping(Vec::new()))).await {
                    Ok(Ok(())) => {},
                    Ok(Err(error)) => break Err(format!("virtual LAN heartbeat failed: {error}")),
                    Err(_) => break Err("virtual LAN heartbeat send timed out".into()),
                }
            }
            read = tun.read(&mut buf) => {
                if transport.is_some() && authorization_deadline.is_none_or(|expiry| tokio::time::Instant::now() >= expiry) {
                    break Err("virtual LAN authorization lease expired".into());
                }
                let count = read.map_err(|e| format!("TUN read failed: {e}"))?;
                if let Some(wire) = encrypt_packet(&config, &buf[..count], &keys, nonce_prefix, &mut counter) {
                    if let Some(t) = &transport {
                        let (_, dst) = packet_addresses(&buf[..count]).ok_or("invalid outgoing packet")?;
                        let endpoint = keys.get(&dst).and_then(|key| key.endpoint).ok_or("peer relay endpoint missing")?;
                        t.send_to(endpoint, &wire).await.map_err(|e| e.to_string())?;
                        continue;
                    }
                    match tokio::time::timeout(std::time::Duration::from_secs(5), ws.send(Message::Binary(wire))).await {
                        Ok(Ok(())) => {}, Ok(Err(e)) => break Err(format!("tunnel send failed: {e}")),
                        Err(_) => break Err("tunnel send timed out".into()),
                    }
                }
            }
            received = ws.next() => {
                let Some(received) = received else { break Err("tunnel disconnected".into()); };
                last_received = tokio::time::Instant::now();
                match received.map_err(|e| format!("tunnel receive failed: {e}"))? {
                    Message::Binary(wire) => {
                        if transport.is_some() { break Err("control plane sent prohibited business data".into()); }
                        if wire.len() < HEADER_LEN { continue; }
                        if let Some(packet) = decrypt_packet(&config, &wire, &mut keys) {
                            match tokio::time::timeout(std::time::Duration::from_secs(5), tun.write(&packet)).await {
                                Ok(Ok(())) => {}, Ok(Err(e)) => break Err(format!("TUN write failed: {e}")),
                                Err(_) => break Err("TUN write timed out".into()),
                            }
                        }
                    }
                    Message::Text(text) => match serde_json::from_str::<ServerEvent>(&text).map_err(|e| e.to_string())? {
                        ServerEvent::PeerOnline { peer } => {
                            let old_endpoint = keys.get(&peer.virtual_ip).and_then(|key| key.endpoint);
                            let endpoint = peer.endpoint;
                            install_peer(&config, &secret, peer, &mut keys)?;
                            if old_endpoint != endpoint {
                                if let Some(t) = &transport {
                                    if let Some(old) = old_endpoint { t.remove_peer(old).await?; }
                                    t.add_peer(endpoint.ok_or("peer relay endpoint missing")?).await?;
                                }
                            }
                        },
                        ServerEvent::TurnCredentials { provider, ice_servers, expires_at } => {
                            if transport.is_none() { break Err("unexpected provider credentials".into()); }
                            renew_transport(&mut ws, &mut config, &mut secret, &mut keys, &mut transport, &mut authorization_deadline, &mut nonce_prefix, &mut counter,
                                serde_json::json!({"provider":provider,"ice_servers":ice_servers,"expires_at":expires_at})).await?;
                            last_received = tokio::time::Instant::now();
                        },
                        ServerEvent::Reallocated { .. } => break Err("unsolicited TURN renewal confirmation".into()),
                        ServerEvent::Lease { session_id, lease_expires_at: expiry } => {
                            if session_id != config.session_id { break Err("authorization session mismatch".into()); }
                            authorization_deadline = Some(lease_deadline(expiry)?);
                        },
                        ServerEvent::PeerOffline { virtual_ip, session_id } => {
                            if transport.is_some() && keys.get(&virtual_ip).is_some_and(|key| key.session_id != session_id) { continue; }
                            if let Some(key) = keys.remove(&virtual_ip) {
                                if let (Some(t), Some(endpoint)) = (&transport, key.endpoint) { t.remove_peer(endpoint).await.map_err(|e| e.to_string())?; }
                            }
                        },
                        ServerEvent::Ready { .. } => break Err("duplicate tunnel ready event".into()),
                    },
                    Message::Close(_) => break Err("tunnel closed".into()),
                    _ => {}
                }
            }
        }
    }
    }.await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), ws.close(None)).await;
    if let Some(t) = transport {
        let _ = t.shutdown().await;
    }
    result
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
struct Tun {
    fd: tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    name: String,
    #[cfg(target_os = "macos")]
    cidr: Ipv4Net,
    #[cfg(target_os = "macos")]
    route_owned: bool,
    #[cfg(target_os = "macos")]
    helper_control: Option<std::os::unix::net::UnixStream>,
    #[cfg(target_os = "macos")]
    helper_child: Option<std::process::Child>,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Tun {
    fn open(config: &VirtualLanConfig) -> Result<Self, String> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        #[cfg(target_os = "macos")]
        let (raw_fd, name, helper_control, helper_child) = if unsafe { libc::geteuid() } == 0 {
            let (fd, name) = open_macos_utun()?;
            (fd, name, None, None)
        } else {
            let (fd, name, control, child) = open_macos_privileged(config)?;
            (fd, name, Some(control), Some(child))
        };
        #[cfg(target_os = "linux")]
        let (raw_fd, name) = open_linux_tun()?;
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        #[cfg(target_os = "macos")]
        let route_owned = if helper_control.is_none() {
            configure_interface(&name, config)?
        } else {
            false
        };
        #[cfg(target_os = "linux")]
        configure_interface(&name, config)?;
        // SAFETY: `owned` uniquely owns the open, nonblocking TUN descriptor.
        // Moving OwnedFd into AsyncFd keeps its raw descriptor stable and open
        // until deregistration/drop. We only borrow it for read/write; no code
        // closes, replaces, or transfers that descriptor while registered.
        // On registration failure the returned error owns and drops OwnedFd.
        let fd = unsafe { tokio::io::unix::AsyncFd::register(owned) }.map_err(|e| e.to_string())?;
        let _ = fd.get_ref().as_raw_fd();
        Ok(Self {
            fd,
            name,
            #[cfg(target_os = "macos")]
            cidr: config.cidr,
            #[cfg(target_os = "macos")]
            route_owned,
            #[cfg(target_os = "macos")]
            helper_control,
            #[cfg(target_os = "macos")]
            helper_child,
        })
    }
    async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        use std::os::fd::AsRawFd;
        loop {
            let mut ready = self.fd.readable().await?;
            let result = ready.try_io(|fd| {
                let count = unsafe {
                    libc::read(fd.get_ref().as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
                };
                if count < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(count as usize)
                }
            });
            match result {
                Ok(Ok(count)) => {
                    #[cfg(target_os = "macos")]
                    {
                        if count < 4 || buf[..4] != (libc::AF_INET as u32).to_be_bytes() {
                            return Ok(0);
                        }
                        buf.copy_within(4..count, 0);
                        return Ok(count - 4);
                    }
                    #[cfg(target_os = "linux")]
                    {
                        return Ok(count);
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => continue,
            }
        }
    }
    async fn write(&self, packet: &[u8]) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        #[cfg(target_os = "macos")]
        let data = {
            let mut v = (libc::AF_INET as u32).to_be_bytes().to_vec();
            v.extend_from_slice(packet);
            v
        };
        #[cfg(target_os = "linux")]
        let data = packet.to_vec();
        loop {
            let mut ready = self.fd.writable().await?;
            let result = ready.try_io(|fd| {
                let count = unsafe {
                    libc::write(fd.get_ref().as_raw_fd(), data.as_ptr().cast(), data.len())
                };
                if count < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(count as usize)
                }
            });
            match result {
                Ok(Ok(count)) if count == data.len() => return Ok(()),
                Ok(Ok(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "partial TUN write",
                    ))
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => continue,
            }
        }
    }
    fn cleanup(&self) {
        #[cfg(target_os = "macos")]
        {
            if self.helper_control.is_none() {
                if self.route_owned {
                    cleanup_owned_route(&self.name, self.cidr);
                }
                let _ = Command::new("/sbin/ifconfig")
                    .args([&self.name, "down"])
                    .output();
            }
        }
        #[cfg(target_os = "linux")]
        {
            let _ = Command::new("/sbin/ip")
                .args(["link", "set", "dev", &self.name, "down"])
                .output();
        }
    }
}
#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Drop for Tun {
    fn drop(&mut self) {
        self.cleanup();
        #[cfg(target_os = "macos")]
        {
            self.helper_control.take();
            if let Some(mut child) = self.helper_child.take() {
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
            }
        }
    }
}

#[cfg(any(test, target_os = "windows"))]
#[path = "virtual_lan_frame.rs"]
mod frame;
#[cfg(target_os = "windows")]
#[path = "virtual_lan_windows.rs"]
mod windows_tun;
#[cfg(target_os = "windows")]
use windows_tun::Tun;

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
struct Tun {
    name: String,
}
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
impl Tun {
    fn open(_: &VirtualLanConfig) -> Result<Self, String> {
        Err("native virtual LAN is not supported on this operating system".into())
    }
    async fn read(&self, _: &mut [u8]) -> io::Result<usize> {
        unreachable!()
    }
    async fn write(&self, _: &[u8]) -> io::Result<()> {
        unreachable!()
    }
    fn cleanup(&self) {}
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn command(program: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run {program}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

#[cfg(target_os = "macos")]
fn configure_interface(name: &str, config: &VirtualLanConfig) -> Result<bool, String> {
    command(
        "/sbin/ifconfig",
        &[
            name,
            "inet",
            &config.virtual_ip.to_string(),
            &config.virtual_ip.to_string(),
            "netmask",
            "255.255.255.0",
            "mtu",
            "1160",
            "up",
        ],
    )?;
    // Point-to-point utun address configuration may install only a host route.
    // Add the overlay /24 explicitly and then verify the kernel's chosen egress.
    let route_added = Command::new("/sbin/route")
        .args([
            "-n",
            "add",
            "-net",
            &config.cidr.network().to_string(),
            "-netmask",
            "255.255.255.0",
            "-interface",
            name,
        ])
        .output()
        .map_err(|e| e.to_string())?;
    let probe = Ipv4Addr::from(
        u32::from(config.cidr.network())
            + if config.virtual_ip.octets()[3] == 1 {
                2
            } else {
                1
            },
    );
    let route = command("/sbin/route", &["-n", "get", &probe.to_string()])?;
    if !route
        .lines()
        .any(|line| line.trim() == format!("interface: {name}"))
    {
        if route_added.status.success() {
            cleanup_owned_route(name, config.cidr);
        }
        return Err(format!("virtual LAN route conflict: {route}"));
    }
    Ok(route_added.status.success())
}

#[cfg(target_os = "macos")]
fn cleanup_owned_route(name: &str, cidr: Ipv4Net) {
    let network = cidr.network().to_string();
    let Ok(route) = command("/sbin/route", &["-n", "get", &network]) else {
        return;
    };
    if !route
        .lines()
        .any(|line| line.trim() == format!("interface: {name}"))
    {
        return;
    }
    let _ = Command::new("/sbin/route")
        .args([
            "-n",
            "delete",
            "-net",
            &network,
            "-netmask",
            "255.255.255.0",
            "-interface",
            name,
        ])
        .output();
}
#[cfg(target_os = "linux")]
fn configure_interface(name: &str, config: &VirtualLanConfig) -> Result<(), String> {
    command(
        "/sbin/ip",
        &[
            "addr",
            "add",
            &format!("{}/24", config.virtual_ip),
            "dev",
            name,
        ],
    )?;
    command(
        "/sbin/ip",
        &["link", "set", "dev", name, "mtu", "1160", "up"],
    )?;
    let probe = Ipv4Addr::from(
        u32::from(config.cidr.network())
            + if config.virtual_ip.octets()[3] == 1 {
                2
            } else {
                1
            },
    );
    let route = command("/sbin/ip", &["route", "get", &probe.to_string()])?;
    if !route.contains(&format!(" dev {name} ")) {
        return Err(format!("virtual LAN route conflict: {route}"));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn open_macos_utun() -> Result<(libc::c_int, String), String> {
    use std::ffi::CStr;
    #[repr(C)]
    struct CtlInfo {
        id: u32,
        name: [libc::c_char; 96],
    }
    #[repr(C)]
    struct SockaddrCtl {
        len: u8,
        family: u8,
        sysaddr: u16,
        id: u32,
        unit: u32,
        reserved: [u32; 5],
    }
    let fd = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        let error = io::Error::last_os_error().to_string();
        unsafe {
            libc::close(fd);
        }
        return Err(error);
    }
    let outcome = (|| {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        let mut info = CtlInfo {
            id: 0,
            name: [0; 96],
        };
        for (target, source) in info.name.iter_mut().zip(b"com.apple.net.utun_control") {
            *target = *source as libc::c_char;
        }
        if unsafe { libc::ioctl(fd, libc::CTLIOCGINFO, &mut info) } < 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        let addr = SockaddrCtl {
            len: std::mem::size_of::<SockaddrCtl>() as u8,
            family: libc::AF_SYSTEM as u8,
            sysaddr: libc::AF_SYS_CONTROL as u16,
            id: info.id,
            unit: 0,
            reserved: [0; 5],
        };
        if unsafe {
            libc::connect(
                fd,
                (&addr as *const SockaddrCtl).cast(),
                std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error().to_string());
        }
        let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
        let mut len = name.len() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SYSPROTO_CONTROL,
                2,
                name.as_mut_ptr().cast(),
                &mut len,
            )
        } < 0
        {
            return Err(io::Error::last_os_error().to_string());
        }
        let name = unsafe { CStr::from_ptr(name.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        if name.is_empty() {
            return Err("kernel returned empty utun name".into());
        }
        Ok(name)
    })();
    match outcome {
        Ok(name) => Ok((fd, name)),
        Err(error) => {
            unsafe {
                libc::close(fd);
            }
            Err(error)
        }
    }
}

#[cfg(target_os = "linux")]
fn open_linux_tun() -> Result<(libc::c_int, String), String> {
    use std::ffi::CString;
    #[repr(C)]
    struct Ifreq {
        name: [u8; 16],
        flags: libc::c_short,
        pad: [u8; 22],
    }
    let path = CString::new("/dev/net/tun").unwrap();
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_NONBLOCK) };
    if fd < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let mut req = Ifreq {
        name: [0; 16],
        flags: 0x0001 | 0x1000,
        pad: [0; 22],
    };
    req.name[..5].copy_from_slice(b"aixnn");
    if unsafe { libc::ioctl(fd, 0x400454ca_u32 as _, &mut req) } < 0 {
        let error = io::Error::last_os_error().to_string();
        unsafe {
            libc::close(fd);
        }
        return Err(error);
    }
    let end = req
        .name
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(req.name.len());
    Ok((fd, String::from_utf8_lossy(&req.name[..end]).into_owned()))
}

/// Entrypoint for the restricted, user-authorized privileged interface helper.
/// It accepts only a private socket and an address from the fixed overlay pool.
#[cfg(target_os = "macos")]
pub fn run_helper(args: &[String]) -> i32 {
    match helper_main(args) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("virtual LAN helper: {error}");
            1
        }
    }
}
#[cfg(target_os = "windows")]
pub fn run_helper(args: &[String]) -> i32 {
    windows_tun::run_helper(args)
}
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn run_helper(_: &[String]) -> i32 {
    1
}

#[cfg(target_os = "macos")]
fn helper_main(args: &[String]) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    if unsafe { libc::geteuid() } != 0 || args.len() != 3 {
        return Err("helper requires administrator authorization and three arguments".into());
    }
    let path = std::path::Path::new(&args[0]);
    let parent = path.parent().ok_or("invalid helper socket path")?;
    let metadata = std::fs::symlink_metadata(parent).map_err(|e| e.to_string())?;
    if !metadata.is_dir()
        || metadata.permissions().mode() & 0o777 != 0o700
        || metadata.uid() == 0
        || path.file_name().and_then(|s| s.to_str()) != Some("control.sock")
        || !parent
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .starts_with("aixnn-vlan-")
        || parent.parent() != Some(std::path::Path::new("/private/tmp"))
    {
        return Err("invalid helper socket directory".into());
    }
    let ip: Ipv4Addr = args[1].parse().map_err(|_| "invalid helper IPv4 address")?;
    let cidr: Ipv4Net = args[2].parse().map_err(|_| "invalid helper CIDR")?;
    validate_overlay_address(ip, cidr)?;
    let config = VirtualLanConfig {
        network_id: String::new(),
        cidr,
        virtual_ip: ip,
        tunnel_url: String::new(),
        access_token: String::new(),
        device_id: String::new(),
        install_proof: String::new(),
        provider: TransportProvider::LegacyWss,
        session_id: String::new(),
    };
    let (fd, name) = open_macos_utun()?;
    struct Guard {
        fd: libc::c_int,
        name: String,
        cidr: Ipv4Net,
        route_owned: bool,
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            if self.route_owned {
                cleanup_owned_route(&self.name, self.cidr);
            }
            let _ = Command::new("/sbin/ifconfig")
                .args([&self.name, "down"])
                .output();
            unsafe {
                libc::close(self.fd);
            }
        }
    }
    let mut guard = Guard {
        fd,
        name,
        cidr,
        route_owned: false,
    };
    guard.route_owned = configure_interface(&guard.name, &config)?;
    let mut stream = UnixStream::connect(path).map_err(|e| e.to_string())?;
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } < 0
        || uid != metadata.uid()
    {
        return Err("helper socket owner mismatch".into());
    }
    send_fd(stream.as_raw_fd(), guard.fd, guard.name.as_bytes())?;
    use std::io::Read;
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn open_macos_privileged(
    config: &VirtualLanConfig,
) -> Result<
    (
        libc::c_int,
        String,
        std::os::unix::net::UnixStream,
        std::process::Child,
    ),
    String,
> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|e| e.to_string())?;
    let dirname = format!(
        "aixnn-vlan-{}",
        random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let directory = std::path::Path::new("/private/tmp").join(dirname);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .map_err(|e| e.to_string())?;
    struct Directory(std::path::PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _directory = Directory(directory.clone());
    let path = directory.join("control.sock");
    let listener = UnixListener::bind(&path).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let shell_quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
    let command_line = [
        executable.to_string_lossy().to_string(),
        "--virtual-lan-helper".into(),
        path.to_string_lossy().to_string(),
        config.virtual_ip.to_string(),
        config.cidr.to_string(),
    ]
    .iter()
    .map(|s| shell_quote(s))
    .collect::<Vec<_>>()
    .join(" ");
    let script = format!(
        "with timeout of 604900 seconds\n do shell script \"{}\" with administrator privileges\nend timeout",
        command_line.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let mut child = Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("administrator authorization failed: {e}"))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                    return Err(format!(
                        "virtual LAN administrator authorization or helper failed: {status}"
                    ));
                }
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    return Err("virtual LAN administrator authorization timed out".into());
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(e.to_string()),
        }
    };
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } < 0 || uid != 0 {
        return Err("virtual LAN helper is not privileged".into());
    }
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let (fd, name) = recv_fd(stream.as_raw_fd())?;
    stream.set_read_timeout(None).map_err(|e| e.to_string())?;
    if !name.starts_with("utun")
        || name.len() > 15
        || !name[4..].chars().all(|c| c.is_ascii_digit())
    {
        unsafe {
            libc::close(fd);
        }
        return Err("helper returned invalid interface name".into());
    }
    Ok((fd, name, stream, child))
}

#[cfg(target_os = "macos")]
fn send_fd(socket: libc::c_int, fd: libc::c_int, name: &[u8]) -> Result<(), String> {
    if name.is_empty() || name.len() > 15 {
        return Err("invalid utun name".into());
    }
    let mut buffer = [0usize; 8];
    let mut iov = libc::iovec {
        iov_base: name.as_ptr() as *mut libc::c_void,
        iov_len: name.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = buffer.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&buffer) as _;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err("SCM_RIGHTS allocation failed".into());
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as _) as _;
        std::ptr::write(libc::CMSG_DATA(cmsg).cast::<libc::c_int>(), fd);
        msg.msg_controllen = (*cmsg).cmsg_len as _;
        if libc::sendmsg(socket, &msg, 0) < 0 {
            return Err(io::Error::last_os_error().to_string());
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn recv_fd(socket: libc::c_int) -> Result<(libc::c_int, String), String> {
    let mut name = [0u8; 16];
    let mut control = [0usize; 8];
    let mut iov = libc::iovec {
        iov_base: name.as_mut_ptr().cast(),
        iov_len: name.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    let n = unsafe { libc::recvmsg(socket, &mut msg, 0) };
    if n <= 0 {
        return Err(format!(
            "helper did not pass utun fd: {}",
            io::Error::last_os_error()
        ));
    }
    if msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
        return Err("helper fd transfer truncated".into());
    }
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if cmsg.is_null()
        || unsafe {
            (*cmsg).cmsg_level != libc::SOL_SOCKET
                || (*cmsg).cmsg_type != libc::SCM_RIGHTS
                || (*cmsg).cmsg_len as usize
                    != libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as _) as usize
        }
    {
        return Err("helper did not pass a valid utun fd".into());
    }
    let fd = unsafe { std::ptr::read(libc::CMSG_DATA(cmsg).cast::<libc::c_int>()) };
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        let error = io::Error::last_os_error().to_string();
        unsafe {
            libc::close(fd);
        }
        return Err(error);
    }
    let name = match std::str::from_utf8(&name[..n as usize]) {
        Ok(name) => name.to_string(),
        Err(error) => {
            unsafe {
                libc::close(fd);
            }
            return Err(error.to_string());
        }
    };
    Ok((fd, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn packet(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        let mut sum = 0u32;
        for word in packet.as_chunks::<2>().0 {
            sum += u16::from_be_bytes([word[0], word[1]]) as u32;
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        packet
    }
    fn config(ip: Ipv4Addr, network_id: &str) -> VirtualLanConfig {
        VirtualLanConfig {
            network_id: network_id.into(),
            cidr: "100.96.1.0/24".parse().unwrap(),
            virtual_ip: ip,
            tunnel_url: "wss://example.invalid".into(),
            access_token: "test".into(),
            device_id: "test".into(),
            install_proof: "test".into(),
            provider: TransportProvider::LegacyWss,
            session_id: String::new(),
        }
    }
    #[test]
    fn windows_native_ipv4_masks_preserve_non_byte_prefixes_and_overlap() {
        for (ip, prefix) in [
            ("172.16.33.7", 20),
            ("198.18.0.1", 30),
            ("192.168.3.7", 23),
            ("192.168.3.129", 25),
            ("192.168.3.7", 31),
            ("192.168.3.7", 32),
        ] {
            let address: Ipv4Addr = ip.parse().unwrap();
            let expected = Ipv4Net::new(address, prefix).unwrap();
            let actual = ipv4_network_from_native_dwords(
                u32::from_ne_bytes(address.octets()),
                u32::from_ne_bytes(expected.netmask().octets()),
            )
            .unwrap();
            assert_eq!(actual, expected);
        }
        assert!(ipv4_network_from_native_dwords(
            u32::from_ne_bytes([172, 16, 33, 7]),
            u32::from_ne_bytes([255, 0, 255, 0])
        )
        .is_err());
        let overlay: Ipv4Net = "100.103.17.0/24".parse().unwrap();
        for cidr in ["100.96.0.0/11", "100.103.17.0/24", "100.103.17.128/25"] {
            let existing: Ipv4Net = cidr.parse().unwrap();
            assert!(existing.contains(&overlay.network()) || overlay.contains(&existing.network()));
        }
        for cidr in ["172.16.32.0/20", "198.18.0.0/30"] {
            let existing: Ipv4Net = cidr.parse().unwrap();
            assert!(
                !(existing.contains(&overlay.network()) || overlay.contains(&existing.network()))
            );
        }
    }

    #[test]
    fn rejects_invalid_ipv4_lengths() {
        let mut packet = packet("100.96.1.2".parse().unwrap(), "100.96.1.3".parse().unwrap());
        assert_eq!(
            packet_addresses(&packet),
            Some(("100.96.1.2".parse().unwrap(), "100.96.1.3".parse().unwrap()))
        );
        packet[2] = 1;
        assert_eq!(packet_addresses(&packet), None);
    }
    #[test]
    fn encrypted_roundtrip_rejects_tamper_replay_and_cross_network() {
        let alice = config("100.96.1.2".parse().unwrap(), "room-a");
        let bob = config("100.96.1.3".parse().unwrap(), "room-a");
        let alice_secret = StaticSecret::from([7u8; 32]);
        let bob_secret = StaticSecret::from([9u8; 32]);
        let mut alice_keys = HashMap::new();
        let mut bob_keys = HashMap::new();
        install_peer(
            &alice,
            &alice_secret,
            Peer {
                device_id: String::new(),
                session_id: String::new(),
                endpoint: None,
                lease_expires_at: None,
                virtual_ip: bob.virtual_ip,
                public_key: BASE64.encode(PublicKey::from(&bob_secret).as_bytes()),
            },
            &mut alice_keys,
        )
        .unwrap();
        install_peer(
            &bob,
            &bob_secret,
            Peer {
                device_id: String::new(),
                session_id: String::new(),
                endpoint: None,
                lease_expires_at: None,
                virtual_ip: alice.virtual_ip,
                public_key: BASE64.encode(PublicKey::from(&alice_secret).as_bytes()),
            },
            &mut bob_keys,
        )
        .unwrap();
        let plain = packet(alice.virtual_ip, bob.virtual_ip);
        let mut count = 0;
        let wire = encrypt_packet(&alice, &plain, &alice_keys, [1, 2, 3, 4], &mut count).unwrap();
        let mut tampered = wire.clone();
        tampered[5] ^= 1;
        assert!(decrypt_packet(&bob, &tampered, &mut bob_keys).is_none());
        assert!(decrypt_packet(&config(bob.virtual_ip, "room-b"), &wire, &mut bob_keys).is_none());
        assert_eq!(decrypt_packet(&bob, &wire, &mut bob_keys), Some(plain));
        assert!(decrypt_packet(&bob, &wire, &mut bob_keys).is_none());
        let mut spoofed = wire.clone();
        spoofed[1] ^= 1;
        assert!(decrypt_packet(&bob, &spoofed, &mut bob_keys).is_none());
        let new_secret = StaticSecret::from([11u8; 32]);
        install_peer(
            &bob,
            &bob_secret,
            Peer {
                device_id: String::new(),
                session_id: String::new(),
                endpoint: None,
                lease_expires_at: None,
                virtual_ip: alice.virtual_ip,
                public_key: BASE64.encode(PublicKey::from(&new_secret).as_bytes()),
            },
            &mut bob_keys,
        )
        .unwrap();
        assert!(decrypt_packet(&bob, &wire, &mut bob_keys).is_none());
    }
    #[tokio::test]
    async fn turn_renewal_uses_metadata_ws_rotates_session_and_preserves_tun_protocol() {
        let (server, relay_task) = crate::turn::mock_relay().await;
        run_turn_renewal_smoke(serde_json::json!({"provider":"cloudflare_turn","ice_servers":[{"urls":[format!("turn:{server}?transport=udp")],"username":"user","credential":"password"}],"expires_at":chrono::Utc::now()+chrono::Duration::seconds(600)})).await;
        relay_task.abort();
    }

    /// Explicitly opt in; credentials remain in the file and are never logged.
    #[tokio::test]
    #[ignore = "requires short-lived real Cloudflare TURN credentials"]
    async fn cf_turn_smoke_virtual_lan() {
        let path =
            std::env::var("AIXNN_CF_TURN_SMOKE_CONFIG").expect("set smoke credential file path");
        let bytes = std::fs::read(path).expect("read smoke credential file");
        let mut response: serde_json::Value =
            serde_json::from_slice(&bytes).expect("valid smoke credential JSON");
        response["provider"] = serde_json::json!("cloudflare_turn");
        run_turn_renewal_smoke(response).await;
    }

    fn icmp_packet(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut bytes = packet(src, dst);
        bytes.extend_from_slice(&[8, 0, 0xf7, 0xff, 0, 0, 0, 0]);
        bytes[2..4].copy_from_slice(&28u16.to_be_bytes());
        bytes[10..12].fill(0);
        let mut sum: u32 = bytes[..20]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|w| u16::from_be_bytes([w[0], w[1]]) as u32)
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        bytes[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        bytes
    }

    async fn run_turn_renewal_smoke(response: serde_json::Value) {
        let parsed = parse_turn_credentials(response.clone())
            .await
            .expect("usable TURN credentials");
        let credentials = || parsed.clone();
        let original = TurnDatagramTransport::allocate(credentials())
            .await
            .unwrap();
        let old_endpoint = original.relay_addr();
        let bob_transport = TurnDatagramTransport::allocate(credentials())
            .await
            .unwrap();
        let mut alice = config("100.96.1.2".parse().unwrap(), "room-a");
        alice.device_id = "alice".into();
        alice.session_id = "session-a".into();
        let mut bob = config("100.96.1.3".parse().unwrap(), "room-a");
        bob.device_id = "bob".into();
        bob.session_id = "session-b".into();
        let mut alice_secret = StaticSecret::from([7u8; 32]);
        let bob_secret = StaticSecret::from([9u8; 32]);
        let mut alice_keys = HashMap::new();
        let mut bob_keys = HashMap::new();
        let make_peer = |cfg: &VirtualLanConfig, public_key: String, endpoint| Peer {
            virtual_ip: cfg.virtual_ip,
            device_id: cfg.device_id.clone(),
            session_id: cfg.session_id.clone(),
            public_key,
            endpoint: Some(endpoint),
            lease_expires_at: Some(chrono::Utc::now() + chrono::Duration::seconds(30)),
        };
        install_peer(
            &alice,
            &alice_secret,
            make_peer(
                &bob,
                BASE64.encode(PublicKey::from(&bob_secret).as_bytes()),
                bob_transport.relay_addr(),
            ),
            &mut alice_keys,
        )
        .unwrap();
        install_peer(
            &bob,
            &bob_secret,
            make_peer(
                &alice,
                BASE64.encode(PublicKey::from(&alice_secret).as_bytes()),
                old_endpoint,
            ),
            &mut bob_keys,
        )
        .unwrap();
        let old_wire = encrypt_packet(
            &bob,
            &icmp_packet(bob.virtual_ip, alice.virtual_ip),
            &bob_keys,
            [4, 3, 2, 1],
            &mut 0,
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bob_endpoint = bob_transport.relay_addr();
        let bob_public_key = BASE64.encode(PublicKey::from(&bob_secret).as_bytes());
        let (advert_tx, advert_rx) = oneshot::channel();
        let control_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let frame = ws.next().await.unwrap().unwrap();
            let Message::Text(text) = frame else {
                panic!("business data entered control WS")
            };
            let advert: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(advert["type"], "reallocate");
            advert_tx.send(advert).unwrap();
            ws.send(Message::Text(serde_json::json!({"type":"reallocated","virtual_ip":"100.96.1.2","cidr":"100.96.1.0/24","session_id":"renewed-session-a","lease_expires_at":chrono::Utc::now()+chrono::Duration::seconds(30),
                "peers":[{"virtual_ip":"100.96.1.3","device_id":"bob","session_id":"session-b","public_key":bob_public_key,"endpoint":bob_endpoint,"lease_expires_at":chrono::Utc::now()+chrono::Duration::seconds(30)}]}).to_string())).await.unwrap();
            while let Some(frame) = ws.next().await {
                if let Ok(Message::Binary(_)) = frame {
                    panic!("business data entered control WS");
                }
            }
        });
        let (mut ws, _) = connect_async(format!("ws://{addr}")).await.unwrap();
        let mut transport = Some(DatagramProvider::CloudflareTurn(original.clone()));
        let mut deadline = Some(tokio::time::Instant::now() + std::time::Duration::from_secs(30));
        let mut nonce = [1, 2, 3, 4];
        let mut counter = 9;
        renew_transport(
            &mut ws,
            &mut alice,
            &mut alice_secret,
            &mut alice_keys,
            &mut transport,
            &mut deadline,
            &mut nonce,
            &mut counter,
            response,
        )
        .await
        .unwrap();
        assert_eq!(alice.session_id, "renewed-session-a");
        assert_eq!(counter, 0);
        assert!(decrypt_packet(&alice, &old_wire, &mut alice_keys).is_none());
        let advert = advert_rx.await.unwrap();
        let endpoint = transport.as_ref().unwrap().relay_addr();
        assert_ne!(endpoint, old_endpoint);
        install_peer(
            &bob,
            &bob_secret,
            make_peer(
                &alice,
                advert["public_key"].as_str().unwrap().into(),
                endpoint,
            ),
            &mut bob_keys,
        )
        .unwrap();
        bob_transport.add_peer(endpoint).await.unwrap();
        let plain = icmp_packet(alice.virtual_ip, bob.virtual_ip);
        let wire = encrypt_packet(&alice, &plain, &alice_keys, nonce, &mut counter).unwrap();
        transport
            .as_ref()
            .unwrap()
            .send_to(bob_endpoint, &wire)
            .await
            .unwrap();
        let (source, received) = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            bob_transport.recv_from(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(source, endpoint);
        assert_eq!(decrypt_packet(&bob, &received, &mut bob_keys), Some(plain));
        // Authenticated ciphertext replay and tampering are rejected even when received over the real relay.
        assert!(decrypt_packet(&bob, &received, &mut bob_keys).is_none());
        let mut tampered = wire.clone();
        *tampered.last_mut().unwrap() ^= 1;
        transport
            .as_ref()
            .unwrap()
            .send_to(bob_endpoint, &tampered)
            .await
            .unwrap();
        let (_, received_tamper) = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            bob_transport.recv_from(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(decrypt_packet(&bob, &received_tamper, &mut bob_keys).is_none());
        let reverse_plain = icmp_packet(bob.virtual_ip, alice.virtual_ip);
        let reverse_wire =
            encrypt_packet(&bob, &reverse_plain, &bob_keys, [9, 8, 7, 6], &mut 0).unwrap();
        bob_transport
            .send_to(endpoint, &reverse_wire)
            .await
            .unwrap();
        let (reverse_source, received_reverse) = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            transport.as_ref().unwrap().recv_from(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(reverse_source, bob_endpoint);
        assert_eq!(
            decrypt_packet(&alice, &received_reverse, &mut alice_keys),
            Some(reverse_plain)
        );
        bob_transport.remove_peer(endpoint).await.unwrap();
        assert!(bob_transport
            .send_to(endpoint, &reverse_wire)
            .await
            .is_err());
        alice_keys.get_mut(&bob.virtual_ip).unwrap().lease_deadline =
            Some(tokio::time::Instant::now());
        assert!(encrypt_packet(
            &alice,
            &icmp_packet(alice.virtual_ip, bob.virtual_ip),
            &alice_keys,
            nonce,
            &mut counter
        )
        .is_none());
        assert!(original.send_to(bob_endpoint, &wire).await.is_err());
        transport.unwrap().shutdown().await;
        bob_transport.shutdown().await.unwrap();
        ws.close(None).await.unwrap();
        control_task.abort();
    }
    #[test]
    fn metadata_refresh_preserves_replay_and_session_change_rotates_keys() {
        let mut alice = config("100.96.1.2".parse().unwrap(), "room-a");
        let mut bob = config("100.96.1.3".parse().unwrap(), "room-a");
        alice.device_id = "alice".into();
        alice.session_id = "session-a".into();
        bob.device_id = "bob".into();
        bob.session_id = "session-b".into();
        let alice_secret = StaticSecret::from([7u8; 32]);
        let bob_secret = StaticSecret::from([9u8; 32]);
        let peer = |config: &VirtualLanConfig, secret: &StaticSecret| Peer {
            virtual_ip: config.virtual_ip,
            public_key: BASE64.encode(PublicKey::from(secret).as_bytes()),
            device_id: config.device_id.clone(),
            session_id: config.session_id.clone(),
            endpoint: Some("1.1.1.1:12345".parse().unwrap()),
            lease_expires_at: Some(chrono::Utc::now() + chrono::Duration::seconds(30)),
        };
        let mut alice_keys = HashMap::new();
        let mut bob_keys = HashMap::new();
        install_peer(
            &alice,
            &alice_secret,
            peer(&bob, &bob_secret),
            &mut alice_keys,
        )
        .unwrap();
        install_peer(
            &bob,
            &bob_secret,
            peer(&alice, &alice_secret),
            &mut bob_keys,
        )
        .unwrap();
        let plain = packet(alice.virtual_ip, bob.virtual_ip);
        let wire = encrypt_packet(&alice, &plain, &alice_keys, [1, 2, 3, 4], &mut 0).unwrap();
        assert_eq!(decrypt_packet(&bob, &wire, &mut bob_keys), Some(plain));
        install_peer(
            &bob,
            &bob_secret,
            peer(&alice, &alice_secret),
            &mut bob_keys,
        )
        .unwrap();
        assert!(decrypt_packet(&bob, &wire, &mut bob_keys).is_none());
        alice.session_id = "new-session-a".into();
        install_peer(
            &bob,
            &bob_secret,
            peer(&alice, &alice_secret),
            &mut bob_keys,
        )
        .unwrap();
        assert!(decrypt_packet(&bob, &wire, &mut bob_keys).is_none());
    }
    #[test]
    fn bounded_monotonic_lease_and_expired_peer_reject_data() {
        assert!(lease_deadline(chrono::Utc::now() - chrono::Duration::seconds(1)).is_err());
        assert!(lease_deadline(chrono::Utc::now() + chrono::Duration::seconds(46)).is_err());
        let deadline = lease_deadline(chrono::Utc::now() + chrono::Duration::seconds(40)).unwrap();
        assert!(deadline - tokio::time::Instant::now() <= std::time::Duration::from_secs(30));
        let alice = config("100.96.1.2".parse().unwrap(), "room-a");
        let mut keys = HashMap::new();
        let ip = "100.96.1.3".parse().unwrap();
        install_peer(
            &alice,
            &StaticSecret::from([7u8; 32]),
            Peer {
                virtual_ip: ip,
                public_key: BASE64
                    .encode(PublicKey::from(&StaticSecret::from([9u8; 32])).as_bytes()),
                device_id: String::new(),
                session_id: String::new(),
                endpoint: None,
                lease_expires_at: None,
            },
            &mut keys,
        )
        .unwrap();
        keys.get_mut(&ip).unwrap().lease_deadline = Some(tokio::time::Instant::now());
        assert!(encrypt_packet(
            &alice,
            &packet(alice.virtual_ip, ip),
            &keys,
            [1, 2, 3, 4],
            &mut 0
        )
        .is_none());
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn helper_rejects_invalid_arguments() {
        assert_ne!(run_helper(&[]), 0);
        assert!(validate_overlay_address(
            "100.95.0.2".parse().unwrap(),
            "100.95.0.0/24".parse().unwrap()
        )
        .is_err());
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn helper_fd_transfer_uses_scm_rights() {
        use std::os::fd::AsRawFd;
        let (left, right) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut pipe = [0; 2];
        assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
        send_fd(left.as_raw_fd(), pipe[0], b"utun42").unwrap();
        let (received, name) = recv_fd(right.as_raw_fd()).unwrap();
        assert_eq!(name, "utun42");
        assert_eq!(unsafe { libc::write(pipe[1], b"x".as_ptr().cast(), 1) }, 1);
        let mut byte = [0u8; 1];
        assert_eq!(
            unsafe { libc::read(received, byte.as_mut_ptr().cast(), 1) },
            1
        );
        assert_eq!(byte, [b'x']);
        unsafe {
            libc::close(received);
            libc::close(pipe[0]);
            libc::close(pipe[1]);
        }
    }
}
