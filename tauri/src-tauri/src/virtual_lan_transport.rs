//! Provider-neutral datagram contract backed by a native TURN allocation.
//! The caller supplies authenticated peer advertisements and encrypted payloads.
use super::*;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};

type Reply = oneshot::Sender<Result<(), TurnError>>;
enum Command {
    Add(SocketAddr, Reply),
    Remove(SocketAddr, Reply),
    Send(SocketAddr, Vec<u8>, Instant, Reply),
    Stop(Reply),
}

pub struct TurnDatagramTransport {
    relay: SocketAddr,
    commands: mpsc::Sender<Command>,
    allowed: Arc<Mutex<HashSet<SocketAddr>>>,
    closing: Arc<AtomicBool>,
    expires_at: Instant,
    incoming: AsyncMutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
}
impl TurnDatagramTransport {
    pub async fn allocate(credentials: TurnCredentials) -> Result<Arc<Self>, TurnError> {
        if credentials.username.is_empty()
            || credentials.credential.is_empty()
            || credentials.username.len() > 512
            || credentials.credential.len() > 512
            || credentials.expires_at <= Instant::now() + MIN_LIFETIME
        {
            return Err(TurnError::InvalidCredentials);
        }
        let bind = if credentials.server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        // The shared allocation uses send_to, which fails with EISCONN on
        // connected UDP sockets on macOS. Keep the socket unconnected and
        // check the TURN server's source address on each receive path.
        let socket = UdpSocket::bind(bind).await.map_err(io_error)?;
        let (realm, nonce, relay) = allocate_transaction(&socket, &credentials).await?;
        let (commands, command_rx) = mpsc::channel(64);
        let (incoming_tx, incoming) = mpsc::channel(256);
        let allowed = Arc::new(Mutex::new(HashSet::new()));
        let expires_at = credentials.expires_at;
        let closing = Arc::new(AtomicBool::new(false));
        tokio::spawn(run(
            socket,
            credentials,
            realm,
            nonce,
            command_rx,
            incoming_tx,
            allowed.clone(),
            closing.clone(),
        ));
        Ok(Arc::new(Self {
            relay,
            commands,
            allowed,
            closing,
            expires_at,
            incoming: AsyncMutex::new(incoming),
        }))
    }
    pub fn relay_addr(&self) -> SocketAddr {
        self.relay
    }
    pub async fn add_peer(&self, peer: SocketAddr) -> Result<(), TurnError> {
        self.command(|reply| Command::Add(peer, reply)).await
    }
    /// TURN has no permission-delete method. Local revocation is immediate;
    /// residual server permission expires, but both send and receive are denied.
    pub async fn remove_peer(&self, peer: SocketAddr) -> Result<(), TurnError> {
        self.allowed.lock().unwrap().remove(&peer);
        self.command(|reply| Command::Remove(peer, reply)).await
    }
    pub async fn send_to(&self, peer: SocketAddr, payload: &[u8]) -> Result<(), TurnError> {
        if payload.len() > 1200 {
            return Err(TurnError::Protocol(
                "TURN payload exceeds 1200 byte MTU".into(),
            ));
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        tokio::time::timeout(
            Duration::from_secs(2),
            self.command(|reply| Command::Send(peer, payload.to_vec(), deadline, reply)),
        )
        .await
        .map_err(|_| TurnError::Protocol("TURN send queue timed out".into()))?
    }
    pub async fn recv_from(&self) -> Result<(SocketAddr, Vec<u8>), TurnError> {
        let mut receiver = self.incoming.lock().await;
        loop {
            let packet = receiver.recv().await.ok_or_else(closed)?;
            if Instant::now() >= self.expires_at
                || self.commands.is_closed()
                || self.closing.load(Ordering::Acquire)
            {
                return Err(closed());
            }
            if self.allowed.lock().unwrap().contains(&packet.0) {
                return Ok(packet);
            }
        }
    }
    pub async fn shutdown(&self) -> Result<(), TurnError> {
        self.closing.store(true, Ordering::Release);
        self.allowed.lock().unwrap().clear();
        tokio::time::timeout(Duration::from_secs(2), self.command(Command::Stop))
            .await
            .map_err(|_| {
                TurnError::Protocol(
                    "TURN shutdown release timed out; local allocation closed".into(),
                )
            })?
    }
    async fn command(&self, build: impl FnOnce(Reply) -> Command) -> Result<(), TurnError> {
        if Instant::now() >= self.expires_at {
            return Err(closed());
        }
        let (tx, rx) = oneshot::channel();
        let command = build(tx);
        if self.closing.load(Ordering::Acquire) && !matches!(&command, Command::Stop(_)) {
            return Err(closed());
        }
        self.commands.send(command).await.map_err(|_| closed())?;
        rx.await.map_err(|_| closed())?
    }
}
fn closed() -> TurnError {
    TurnError::Protocol("TURN allocation closed".into())
}
fn io_error(error: io::Error) -> TurnError {
    TurnError::Io(error.to_string())
}

// Each argument is a distinct actor resource or protocol field.
#[allow(clippy::too_many_arguments)]
async fn run(
    socket: UdpSocket,
    credentials: TurnCredentials,
    realm: String,
    mut nonce: String,
    mut commands: mpsc::Receiver<Command>,
    incoming: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    allowed: Arc<Mutex<HashSet<SocketAddr>>>,
    closing: Arc<AtomicBool>,
) {
    let mut peers = HashSet::new();
    let mut refresh = tokio::time::interval(Duration::from_secs(60));
    refresh.tick().await;
    let mut buffer = vec![0; MAX_DATAGRAM];
    loop {
        if closing.load(Ordering::Acquire) {
            // Local shutdown wins over queued data and maintenance. Attempt a
            // bounded deallocation even if the Stop command has not arrived.
            if let Ok(Some(Command::Stop(reply))) =
                tokio::time::timeout(Duration::from_millis(10), commands.recv()).await
            {
                let result = authenticated(
                    &socket,
                    &credentials,
                    &realm,
                    &mut nonce,
                    REFRESH_REQUEST,
                    None,
                    Some(0),
                    &peers,
                    &incoming,
                )
                .await;
                let _ = reply.send(result);
            }
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(credentials.expires_at)) => break,
            _ = refresh.tick() => {
                let maintained = tokio::time::timeout(Duration::from_secs(10), async {
                authenticated(&socket, &credentials, &realm, &mut nonce, REFRESH_REQUEST,
                    None, Some(DEFAULT_LIFETIME), &peers, &incoming).await?;
                for peer in &peers {
                    if authenticated(&socket, &credentials, &realm, &mut nonce, CREATE_PERMISSION_REQUEST,
                        Some(*peer), None, &peers, &incoming).await.is_err() { return Err(closed()); }
                    if closing.load(Ordering::Acquire) || commands.is_closed() { return Err(closed()); }
                }
                Ok::<(), TurnError>(())
                }).await;
                if !matches!(maintained, Ok(Ok(()))) { break; }
            }
            command = commands.recv() => {
                if Instant::now() >= credentials.expires_at { break; }
                match command {
                    Some(Command::Add(peer, reply)) => {
                        if peers.len() >= 256 && !peers.contains(&peer) {
                            let _ = reply.send(Err(TurnError::Protocol("TURN peer limit reached".into()))); continue;
                        }
                        let result = authenticated(&socket, &credentials, &realm, &mut nonce,
                            CREATE_PERMISSION_REQUEST, Some(peer), None, &peers, &incoming).await;
                        if result.is_ok() && !closing.load(Ordering::Acquire) { peers.insert(peer); allowed.lock().unwrap().insert(peer); }
                        let failed = result.is_err();
                        let _ = reply.send(result);
                        if failed { break; }
                    }
                    Some(Command::Remove(peer, reply)) => { peers.remove(&peer); allowed.lock().unwrap().remove(&peer); let _ = reply.send(Ok(())); }
                    Some(Command::Send(peer, data, deadline, reply)) => {
                        let result = if !reply.is_closed() && Instant::now() < deadline && !closing.load(Ordering::Acquire) && allowed.lock().unwrap().contains(&peer) && peers.contains(&peer) {
                            let tx = TransactionId::new();
                            let mut body = Vec::new();
                            add_attribute(&mut body, XOR_PEER_ADDRESS, &encode_xor_address(peer, tx));
                            add_attribute(&mut body, DATA, &data);
                            let mut packet = header(SEND_INDICATION, body.len() as u16, tx);
                            packet.extend(body);
                            match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline.min(credentials.expires_at)), socket.send_to(&packet, credentials.server)).await {
                                Ok(result) => result.map(|_| ()).map_err(io_error),
                                Err(_) => Err(TurnError::Protocol("TURN queued datagram expired".into())),
                            }
                        } else { Err(TurnError::Protocol("TURN peer not authorized".into())) };
                        let _ = reply.send(result);
                    }
                    Some(Command::Stop(reply)) => {
                        let result = authenticated(&socket, &credentials, &realm, &mut nonce,
                            REFRESH_REQUEST, None, Some(0), &peers, &incoming).await;
                        let _ = reply.send(result); break;
                    }
                    None => break,
                }
            }
            received = socket.recv_from(&mut buffer) => {
                match received {
                    Ok((size, source)) if source == credentials.server => deliver(&buffer[..size], &peers, &incoming),
                    Ok(_) => {},
                    Err(_) => break,
                }
            }
        }
    }
}
fn deliver(
    packet: &[u8],
    peers: &HashSet<SocketAddr>,
    incoming: &mpsc::Sender<(SocketAddr, Vec<u8>)>,
) {
    if !valid_packet(packet) {
        return;
    }
    if let Some((peer, data)) = parse_data_indication(packet) {
        if peers.contains(&peer) && data.len() <= 1200 {
            let _ = incoming.try_send((peer, data.to_vec()));
        }
    }
}
pub(super) fn valid_packet(packet: &[u8]) -> bool {
    packet.len() >= 20
        && packet[4..8] == MAGIC_COOKIE.to_be_bytes()
        && usize::from(u16::from_be_bytes([packet[2], packet[3]])) + 20 == packet.len()
        && packet[0] & 0xc0 == 0
}
fn authenticated_packet(
    credentials: &TurnCredentials,
    realm: &str,
    nonce: &str,
    method: u16,
    peer: Option<SocketAddr>,
    lifetime: Option<u32>,
    tx: TransactionId,
) -> Vec<u8> {
    let mut body = Vec::new();
    add_attribute(&mut body, USERNAME, credentials.username.as_bytes());
    add_attribute(&mut body, REALM, realm.as_bytes());
    add_attribute(&mut body, NONCE, nonce.as_bytes());
    if let Some(peer) = peer {
        add_attribute(&mut body, XOR_PEER_ADDRESS, &encode_xor_address(peer, tx));
    }
    if let Some(lifetime) = lifetime {
        add_attribute(&mut body, LIFETIME, &lifetime.to_be_bytes());
    }
    let mut packet = header(method, (body.len() + 24) as u16, tx);
    packet.extend(body);
    let mut mac = HmacSha1::new_from_slice(&long_term_key(
        &credentials.username,
        realm,
        &credentials.credential,
    ))
    .unwrap();
    mac.update(&packet);
    add_attribute(&mut packet, MESSAGE_INTEGRITY, &mac.finalize().into_bytes());
    packet
}
pub(super) fn verify_integrity(packet: &[u8], key: &[u8]) -> bool {
    let mut offset = 20;
    for (kind, value) in attributes(packet) {
        if kind == MESSAGE_INTEGRITY {
            if value.len() != 20 {
                return false;
            }
            let mut prefix = packet[..offset].to_vec();
            prefix[2..4].copy_from_slice(&((offset + 24 - 20) as u16).to_be_bytes());
            let mut mac = HmacSha1::new_from_slice(key).unwrap();
            mac.update(&prefix);
            return mac.verify_slice(value).is_ok();
        }
        offset += (4 + value.len() + 3) & !3;
    }
    false
}
// Each argument is a distinct actor resource or protocol field.
#[allow(clippy::too_many_arguments)]
async fn authenticated(
    socket: &UdpSocket,
    credentials: &TurnCredentials,
    realm: &str,
    nonce: &mut String,
    method: u16,
    peer: Option<SocketAddr>,
    lifetime: Option<u32>,
    peers: &HashSet<SocketAddr>,
    incoming: &mpsc::Sender<(SocketAddr, Vec<u8>)>,
) -> Result<(), TurnError> {
    for _ in 0..2 {
        if Instant::now() >= credentials.expires_at {
            return Err(closed());
        }
        let tx = TransactionId::new();
        let request = authenticated_packet(credentials, realm, nonce, method, peer, lifetime, tx);
        let mut buffer = vec![0; MAX_DATAGRAM];
        socket
            .send_to(&request, credentials.server)
            .await
            .map_err(io_error)?;
        let deadline = (tokio::time::Instant::now() + TRANSACTION_TIMEOUT)
            .min(tokio::time::Instant::from_std(credentials.expires_at));
        let mut next_retry = tokio::time::Instant::now() + Duration::from_millis(500);
        let response = loop {
            if tokio::time::Instant::now() >= deadline {
                return Err(TurnError::Protocol("TURN transaction timed out".into()));
            }
            let (size, source) = match tokio::time::timeout_at(
                next_retry.min(deadline),
                socket.recv_from(&mut buffer),
            )
            .await
            {
                Ok(result) => result.map_err(io_error)?,
                Err(_) if tokio::time::Instant::now() < deadline => {
                    socket
                        .send_to(&request, credentials.server)
                        .await
                        .map_err(io_error)?;
                    next_retry = deadline;
                    continue;
                }
                Err(_) => return Err(TurnError::Protocol("TURN transaction timed out".into())),
            };
            if source != credentials.server {
                continue;
            }
            let packet = &buffer[..size];
            if !valid_packet(packet) {
                continue;
            }
            if packet[8..20] == tx.0 {
                break packet.to_vec();
            }
            deliver(packet, peers, incoming);
        };
        if !verify_integrity(
            &response,
            &long_term_key(&credentials.username, realm, &credentials.credential),
        ) {
            return Err(TurnError::Protocol(
                "TURN response integrity invalid".into(),
            ));
        }
        if message_kind(&response) == SUCCESS_RESPONSE + method {
            if method == REFRESH_REQUEST && lifetime != Some(0) {
                let granted = find_attribute(&response, LIFETIME)
                    .and_then(|v| <[u8; 4]>::try_from(v).ok())
                    .map(u32::from_be_bytes)
                    .unwrap_or(0);
                if granted < 120 {
                    return Err(TurnError::Protocol(
                        "TURN refresh lifetime too short".into(),
                    ));
                }
            }
            return Ok(());
        }
        if let Some((new_realm, new_nonce, 438)) = parse_error(&response) {
            if (new_realm.is_empty() || new_realm == realm) && !new_nonce.is_empty() {
                *nonce = new_nonce;
                continue;
            }
        }
        return Err(TurnError::Protocol(
            "TURN authenticated request rejected".into(),
        ));
    }
    Err(TurnError::Protocol("TURN stale nonce retry failed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    // Independently calculated MD5("user:aixnn.test:password"), not the client's
    // key derivation. The old raw-string HMAC fails this mock authentication.
    const KEY: [u8; 16] = [
        0x1c, 0x34, 0xd6, 0xe6, 0x55, 0x0e, 0x07, 0x5c, 0x71, 0xd9, 0x38, 0x5c, 0xd8, 0xda, 0x8a,
        0x11,
    ];
    pub(super) fn server_response(
        kind: u16,
        tx: TransactionId,
        mut body: Vec<u8>,
        signed: bool,
    ) -> Vec<u8> {
        let mut response = header(kind, (body.len() + if signed { 24 } else { 0 }) as u16, tx);
        response.append(&mut body);
        if signed {
            let mut mac = HmacSha1::new_from_slice(&KEY).unwrap();
            mac.update(&response);
            add_attribute(
                &mut response,
                MESSAGE_INTEGRITY,
                &mac.finalize().into_bytes(),
            );
        }
        response
    }
    pub(super) fn validate_request(request: &[u8]) {
        assert!(valid_packet(request));
        assert_eq!(find_attribute(request, USERNAME), Some(b"user".as_slice()));
        // Verify independently over bytes before the final integrity TLV.
        assert_eq!(
            &request[request.len() - 24..request.len() - 20],
            &[0, 8, 0, 20]
        );
        let mut mac = HmacSha1::new_from_slice(&KEY).unwrap();
        mac.update(&request[..request.len() - 24]);
        assert!(mac.verify_slice(&request[request.len() - 20..]).is_ok());
    }
    #[tokio::test]
    async fn native_transport_challenge_nonce_data_revocation_and_shutdown() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let foreign = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let relay: SocketAddr = "203.0.113.77:41000".parse().unwrap();
        let peer: SocketAddr = "203.0.113.9:42000".parse().unwrap();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0; MAX_DATAGRAM];
            let mut challenged = false;
            let mut dropped = false;
            let mut stale = false;
            loop {
                let (size, client) = server.recv_from(&mut buffer).await.unwrap();
                let request = &buffer[..size];
                assert!(valid_packet(request));
                if !dropped {
                    dropped = true;
                    continue;
                }
                let tx = TransactionId(request[8..20].try_into().unwrap());
                let mut body = Vec::new();
                let (kind, signed) = match message_kind(request) {
                    ALLOCATE_REQUEST if !challenged => {
                        challenged = true;
                        add_attribute(&mut body, ERROR_CODE, &[0, 0, 4, 1]);
                        add_attribute(&mut body, REALM, b"aixnn.test");
                        add_attribute(&mut body, NONCE, b"initial");
                        (0x0113, false)
                    }
                    ALLOCATE_REQUEST => {
                        validate_request(request);
                        add_attribute(
                            &mut body,
                            XOR_RELAYED_ADDRESS,
                            &encode_xor_address(relay, tx),
                        );
                        add_attribute(&mut body, LIFETIME, &600u32.to_be_bytes());
                        (0x0103, true)
                    }
                    CREATE_PERMISSION_REQUEST if !stale => {
                        validate_request(request);
                        // A matching transaction ID from a different UDP port
                        // must not reach response integrity validation.
                        foreign
                            .send_to(&server_response(0x0108, tx, Vec::new(), false), client)
                            .await
                            .unwrap();
                        stale = true;
                        add_attribute(&mut body, ERROR_CODE, &[0, 0, 4, 38]);
                        add_attribute(&mut body, REALM, b"aixnn.test");
                        add_attribute(&mut body, NONCE, b"replacement");
                        (0x0118, true)
                    }
                    CREATE_PERMISSION_REQUEST => {
                        validate_request(request);
                        assert_eq!(
                            find_attribute(request, NONCE),
                            Some(b"replacement".as_slice())
                        );
                        (0x0108, true)
                    }
                    SEND_INDICATION => {
                        let (_, data) = parse_data_indication(&{
                            let mut copy = request.to_vec();
                            copy[..2].copy_from_slice(&DATA_INDICATION.to_be_bytes());
                            copy
                        })
                        .map(|(p, d)| (p, d.to_vec()))
                        .unwrap();
                        assert_eq!(data, b"encrypted");
                        add_attribute(&mut body, XOR_PEER_ADDRESS, &encode_xor_address(peer, tx));
                        let mut wrong_source = body.clone();
                        add_attribute(&mut wrong_source, DATA, b"wrong source");
                        foreign
                            .send_to(
                                &server_response(DATA_INDICATION, tx, wrong_source, false),
                                client,
                            )
                            .await
                            .unwrap();
                        add_attribute(&mut body, DATA, &data);
                        (DATA_INDICATION, false)
                    }
                    REFRESH_REQUEST => {
                        validate_request(request);
                        assert_eq!(
                            find_attribute(request, LIFETIME),
                            Some(0u32.to_be_bytes().as_slice())
                        );
                        let response = server_response(0x0104, tx, body, true);
                        server.send_to(&response, client).await.unwrap();
                        break;
                    }
                    kind => panic!("unexpected method {kind}"),
                };
                server
                    .send_to(&server_response(kind, tx, body, signed), client)
                    .await
                    .unwrap();
            }
        });
        let transport = TurnDatagramTransport::allocate(TurnCredentials {
            server: address,
            username: "user".into(),
            credential: "password".into(),
            expires_at: Instant::now() + Duration::from_secs(300),
        })
        .await
        .unwrap();
        assert_eq!(transport.relay_addr(), relay);
        assert!(transport.send_to(peer, b"encrypted").await.is_err());
        transport.add_peer(peer).await.unwrap();
        transport.send_to(peer, b"encrypted").await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), transport.recv_from())
                .await
                .unwrap()
                .unwrap(),
            (peer, b"encrypted".to_vec())
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), transport.recv_from())
                .await
                .is_err()
        );
        transport.remove_peer(peer).await.unwrap();
        assert!(transport.send_to(peer, b"encrypted").await.is_err());
        transport.shutdown().await.unwrap();
        assert!(transport.recv_from().await.is_err());
        task.await.unwrap();
    }
    // RFC 5769 section 2.4. Published test data, not generated by this client.
    #[test]
    fn rfc5769_long_term_integrity_vector() {
        let hex = concat!(
            "000100602112a44278ad3433c6ad72c029da412e00060012",
            "e3839ee38388e383aae38383e382afe382b900000015001c",
            "662f2f3439396b39353464364f4c33346f4c39465354767936347341",
            "0014000b6578616d706c652e6f72670000080014",
            "f67024656dd64a3e02b8e0712e85c9a28ca89666"
        );
        let packet: Vec<u8> = hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|bytes| u8::from_str_radix(std::str::from_utf8(bytes).unwrap(), 16).unwrap())
            .collect();
        assert!(valid_packet(&packet));
        let key = long_term_key("マトリックス", "example.org", "TheMatrIX");
        assert!(verify_integrity(&packet, &key));
    }
    #[test]
    fn rfc5769_short_term_vector_with_trailing_fingerprint() {
        let hex = concat!(
            "000100582112a442b7e7a701bc34d686fa87dfae80220010",
            "5354554e207465737420636c69656e74002400046e0001ff",
            "80290008932ff9b151263b36000600096576746a3a68367659202020",
            "000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a2",
            "80280004e57a3bcf"
        );
        let packet: Vec<u8> = hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|bytes| u8::from_str_radix(std::str::from_utf8(bytes).unwrap(), 16).unwrap())
            .collect();
        assert!(valid_packet(&packet));
        assert!(verify_integrity(&packet, b"VOkJxbRl1RmTxUk/WvJxBt"));
    }
    #[test]
    fn tampered_response_fails_integrity() {
        let mut response = server_response(0x0104, TransactionId([7; 12]), Vec::new(), true);
        assert!(verify_integrity(&response, &KEY));
        response[8] ^= 1;
        assert!(!verify_integrity(&response, &KEY));
        assert_eq!(long_term_key("user", "aixnn.test", "password"), KEY);
    }
}

#[cfg(test)]
pub(crate) async fn mock_relay() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    mock_relay_with_delay(Duration::ZERO).await
}
#[cfg(test)]
async fn mock_relay_with_delay(
    permission_delay: Duration,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use std::collections::HashMap;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut clients: HashMap<SocketAddr, (SocketAddr, HashSet<IpAddr>)> = HashMap::new();
        let mut buffer = vec![0; MAX_DATAGRAM];
        let mut next_relay_port = 41000u16;
        loop {
            let (size, client) = socket.recv_from(&mut buffer).await.unwrap();
            let request = &buffer[..size];
            if !valid_packet(request) {
                continue;
            }
            let tx = TransactionId(request[8..20].try_into().unwrap());
            let mut body = Vec::new();
            let (kind, signed) = match message_kind(request) {
                ALLOCATE_REQUEST if find_attribute(request, USERNAME).is_none() => {
                    add_attribute(&mut body, ERROR_CODE, &[0, 0, 4, 1]);
                    add_attribute(&mut body, REALM, b"aixnn.test");
                    add_attribute(&mut body, NONCE, b"relay-nonce");
                    (0x0113, false)
                }
                ALLOCATE_REQUEST => {
                    tests::validate_request(request);
                    let relay: SocketAddr =
                        format!("203.0.113.77:{next_relay_port}").parse().unwrap();
                    next_relay_port += 1;
                    clients.insert(client, (relay, HashSet::new()));
                    add_attribute(
                        &mut body,
                        XOR_RELAYED_ADDRESS,
                        &encode_xor_address(relay, tx),
                    );
                    add_attribute(&mut body, LIFETIME, &600u32.to_be_bytes());
                    (0x0103, true)
                }
                CREATE_PERMISSION_REQUEST => {
                    tokio::time::sleep(permission_delay).await;
                    tests::validate_request(request);
                    let peer =
                        decode_xor_address(find_attribute(request, XOR_PEER_ADDRESS).unwrap(), tx)
                            .unwrap();
                    clients.get_mut(&client).unwrap().1.insert(peer.ip());
                    (0x0108, true)
                }
                SEND_INDICATION => {
                    let destination =
                        decode_xor_address(find_attribute(request, XOR_PEER_ADDRESS).unwrap(), tx)
                            .unwrap();
                    let data = find_attribute(request, DATA).unwrap();
                    let source = clients.get(&client).unwrap();
                    if !source.1.contains(&destination.ip()) {
                        continue;
                    }
                    let source_relay = source.0;
                    if let Some((target, _)) = clients.iter().find(|(_, (relay, permission))| {
                        *relay == destination && permission.contains(&source_relay.ip())
                    }) {
                        add_attribute(
                            &mut body,
                            XOR_PEER_ADDRESS,
                            &encode_xor_address(source_relay, tx),
                        );
                        add_attribute(&mut body, DATA, data);
                        socket
                            .send_to(
                                &tests::server_response(DATA_INDICATION, tx, body, false),
                                *target,
                            )
                            .await
                            .unwrap();
                    }
                    continue;
                }
                REFRESH_REQUEST => {
                    tests::validate_request(request);
                    let lifetime = find_attribute(request, LIFETIME).unwrap();
                    add_attribute(&mut body, LIFETIME, lifetime);
                    if lifetime == 0u32.to_be_bytes() {
                        clients.remove(&client);
                    }
                    (0x0104, true)
                }
                _ => continue,
            };
            socket
                .send_to(&tests::server_response(kind, tx, body, signed), client)
                .await
                .unwrap();
        }
    });
    (address, task)
}

#[cfg(test)]
mod relay_integration_tests {
    use super::*;
    fn credentials(server: SocketAddr) -> TurnCredentials {
        TurnCredentials {
            server,
            username: "user".into(),
            credential: "password".into(),
            expires_at: Instant::now() + Duration::from_secs(300),
        }
    }
    #[tokio::test]
    async fn two_native_allocations_relay_both_directions_and_revoke_queued_packets() {
        let (server, task) = mock_relay().await;
        let a = TurnDatagramTransport::allocate(credentials(server))
            .await
            .unwrap();
        let b = TurnDatagramTransport::allocate(credentials(server))
            .await
            .unwrap();
        a.add_peer(b.relay_addr()).await.unwrap();
        b.add_peer(a.relay_addr()).await.unwrap();
        a.send_to(b.relay_addr(), b"ciphertext A").await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), b.recv_from())
                .await
                .unwrap()
                .unwrap(),
            (a.relay_addr(), b"ciphertext A".to_vec())
        );
        b.send_to(a.relay_addr(), b"ciphertext B").await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), a.recv_from())
                .await
                .unwrap()
                .unwrap(),
            (b.relay_addr(), b"ciphertext B".to_vec())
        );
        a.send_to(b.relay_addr(), b"queued before revoke")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        b.remove_peer(a.relay_addr()).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), b.recv_from())
                .await
                .is_err()
        );
        // TURN permissions are IP scoped and cannot be deleted. The server still
        // forwards this, while native endpoint authorization rejects it.
        a.send_to(b.relay_addr(), b"after revoke").await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), b.recv_from())
                .await
                .is_err()
        );
        a.shutdown().await.unwrap();
        b.shutdown().await.unwrap();
        task.abort();
    }
    #[tokio::test]
    async fn canceled_packet_waiting_behind_slow_permission_is_never_relayed() {
        let (server, task) = mock_relay_with_delay(Duration::from_millis(300)).await;
        let a = TurnDatagramTransport::allocate(credentials(server))
            .await
            .unwrap();
        let b = TurnDatagramTransport::allocate(credentials(server))
            .await
            .unwrap();
        a.add_peer(b.relay_addr()).await.unwrap();
        b.add_peer(a.relay_addr()).await.unwrap();
        let a_for_permission = a.clone();
        let pending = tokio::spawn(async move {
            a_for_permission
                .add_peer("203.0.113.10:42000".parse().unwrap())
                .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(tokio::time::timeout(
            Duration::from_millis(30),
            a.send_to(b.relay_addr(), b"canceled queued ciphertext")
        )
        .await
        .is_err());
        pending.await.unwrap().unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), b.recv_from())
                .await
                .is_err()
        );
        a.send_to(b.relay_addr(), b"live ciphertext").await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), b.recv_from())
                .await
                .unwrap()
                .unwrap()
                .1,
            b"live ciphertext"
        );
        let a_for_permission = a.clone();
        let pending = tokio::spawn(async move {
            a_for_permission
                .add_peer("203.0.113.11:42000".parse().unwrap())
                .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let started = Instant::now();
        let _ = a.shutdown().await;
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(a.send_to(b.relay_addr(), b"after shutdown").await.is_err());
        let _ = pending.await;
        b.shutdown().await.unwrap();
        task.abort();
    }
    #[tokio::test]
    async fn allocation_actor_closes_on_credential_deadline() {
        let (server, task) = mock_relay().await;
        let mut credentials = credentials(server);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (realm, nonce, relay) = allocate_transaction(&socket, &credentials).await.unwrap();
        // Test the actor's real deadline without waiting the production minimum.
        credentials.expires_at = Instant::now() + Duration::from_millis(60);
        let (commands, command_rx) = mpsc::channel(64);
        let (incoming_tx, incoming) = mpsc::channel(256);
        let allowed = Arc::new(Mutex::new(HashSet::new()));
        let expires_at = credentials.expires_at;
        let closing = Arc::new(AtomicBool::new(false));
        tokio::spawn(run(
            socket,
            credentials,
            realm,
            nonce,
            command_rx,
            incoming_tx,
            allowed.clone(),
            closing.clone(),
        ));
        let transport = TurnDatagramTransport {
            relay,
            commands,
            allowed,
            closing,
            expires_at,
            incoming: AsyncMutex::new(incoming),
        };
        assert!(
            tokio::time::timeout(Duration::from_secs(1), transport.recv_from())
                .await
                .unwrap()
                .is_err()
        );
        assert!(transport
            .add_peer("203.0.113.10:42000".parse().unwrap())
            .await
            .is_err());
        assert!(transport
            .send_to("203.0.113.10:42000".parse().unwrap(), b"denied")
            .await
            .is_err());
        task.abort();
    }
}

#[cfg(test)]
mod live_cloudflare_tests {
    use super::*;
    use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};

    /// Opt-in network smoke. Config contains temporary ICE credentials, never
    /// the management token. No provider resources are created here.
    #[tokio::test]
    #[ignore = "requires explicit temporary CF credentials; creates two short-lived allocations"]
    async fn real_cloudflare_native_turn_bidirectional_encrypted_smoke() {
        let path = std::env::var("AIXNN_CF_TURN_SMOKE_CONFIG")
            .expect("AIXNN_CF_TURN_SMOKE_CONFIG must point to a temporary credential file");
        let metadata = std::fs::metadata(&path).expect("temporary credential file unavailable");
        assert!(
            metadata.len() <= 64 * 1024,
            "temporary credential file too large"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                metadata.permissions().mode() & 0o077,
                0,
                "temporary credential file must be private"
            );
        }
        let mut config: serde_json::Value = serde_json::from_slice(
            &std::fs::read(path).expect("temporary credential file unreadable"),
        )
        .expect("temporary credential JSON invalid");
        config["provider"] = serde_json::json!("cloudflare_turn");
        let credentials = crate::virtual_lan::parse_turn_credentials(config)
            .await
            .expect("temporary TURN configuration is not usable");
        let a = tokio::time::timeout(
            Duration::from_secs(15),
            TurnDatagramTransport::allocate(credentials.clone()),
        )
        .await
        .expect("first CF allocation timed out")
        .expect("first CF allocation failed");
        let b_result = tokio::time::timeout(
            Duration::from_secs(15),
            TurnDatagramTransport::allocate(credentials),
        )
        .await;
        let b = match b_result {
            Ok(Ok(allocation)) => allocation,
            _ => {
                let _ = a.shutdown().await;
                panic!("second CF allocation failed or timed out");
            }
        };
        // Ephemeral application key: the provider carries ciphertext only.
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).unwrap();
        let cipher = ChaCha20Poly1305::new_from_slice(&key).unwrap();
        key.fill(0);
        let outcome = tokio::time::timeout(Duration::from_secs(15), async {
            a.add_peer(b.relay_addr())
                .await
                .map_err(|_| "first permission failed")?;
            b.add_peer(a.relay_addr())
                .await
                .map_err(|_| "second permission failed")?;
            for (source, destination, plain) in [
                (&a, &b, b"aixnn CF smoke A to B".as_slice()),
                (&b, &a, b"aixnn CF smoke B to A".as_slice()),
            ] {
                let mut nonce = [0u8; 12];
                getrandom::fill(&mut nonce).unwrap();
                let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce), plain).unwrap();
                source
                    .send_to(destination.relay_addr(), &ciphertext)
                    .await
                    .map_err(|_| "encrypted CF send failed")?;
                let (endpoint, received) =
                    tokio::time::timeout(Duration::from_secs(5), destination.recv_from())
                        .await
                        .map_err(|_| "encrypted CF receive timed out")?
                        .map_err(|_| "encrypted CF receive failed")?;
                if endpoint != source.relay_addr() {
                    return Err("CF returned unexpected peer endpoint");
                }
                let decrypted = cipher
                    .decrypt(Nonce::from_slice(&nonce), received.as_slice())
                    .map_err(|_| "CF ciphertext authentication failed")?;
                if decrypted != plain {
                    return Err("CF ciphertext payload differs");
                }
            }
            a.remove_peer(b.relay_addr())
                .await
                .map_err(|_| "local peer revocation failed")?;
            if a.send_to(b.relay_addr(), &[0u8; 32]).await.is_ok() {
                return Err("revoked CF peer accepted send");
            }
            Ok::<(), &'static str>(())
        })
        .await;
        let a_shutdown = a.shutdown().await;
        let b_shutdown = b.shutdown().await;
        match outcome {
            Ok(Ok(())) => {}
            Ok(Err(stage)) => panic!("CF smoke failed: {stage}"),
            Err(_) => panic!("CF smoke operation deadline exceeded"),
        }
        assert!(a_shutdown.is_ok(), "first CF allocation shutdown failed");
        assert!(b_shutdown.is_ok(), "second CF allocation shutdown failed");
        eprintln!("CF native TURN smoke passed: two allocations, bidirectional authenticated ciphertext, local revocation, bounded shutdown; not physical-device acceptance");
    }
}
