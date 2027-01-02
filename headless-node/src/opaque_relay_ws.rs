//! Bounded WebSocket packet carrier. Payloads remain opaque relay envelopes.
use futures_util::{task::AtomicWaker, SinkExt, StreamExt};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::sync::{mpsc, Notify};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
const MAX_PACKET: usize = 65536;
// Bounded to 256 packets so a single 150-300 KB desktop Media frame burst (~130-250 QUIC packets)
// over high-RTT WSS relays fits without premature queue saturation, while bounding memory.
const QUEUE: usize = 256;
// 15s aligns with `SIGNAL_CONNECT_TIMEOUT` so HTTP CONNECT proxy tunneling + cross-region TLS +
// WebSocket upgrade does not falsely time out at 5s inside proxy-gated VMs (e.g. Muse).
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

pub fn validate_url(value: &str) -> io::Result<()> {
    if value.len() > 2048 {
        return Err(io::Error::other("relay WebSocket URL too long"));
    }
    let request = value
        .into_client_request()
        .map_err(|_| io::Error::other("invalid relay WebSocket URL"))?;
    let uri = request.uri();
    let host = uri.host().unwrap_or_default();
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
        || host == "[::1]";
    if !(uri.scheme_str() == Some("wss") || (uri.scheme_str() == Some("ws") && loopback))
        || host.is_empty()
        || value.contains('@')
        || value.contains('#')
        || uri.query().is_some()
    {
        return Err(io::Error::other(
            "relay WebSocket URL requires wss without credentials, query or fragment",
        ));
    }
    Ok(())
}
// Control-plane metadata for a personal relay carries its public DER leaf in
// the reserved path. Strip the pin before the HTTP upgrade. The TLS name is
// independent of DNS: the signed-in control plane supplies the socket address.
async fn connect_carrier(
    url: &str,
    relay: SocketAddr,
    config: tokio_tungstenite::tungstenite::protocol::WebSocketConfig,
) -> io::Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use tokio_tungstenite::{client_async_tls_with_config, Connector, MaybeTlsStream};
    let parsed = url::Url::parse(url).map_err(io::Error::other)?;
    let Some(pin) = parsed.path().strip_prefix("/v1/relay/ws/pinned/") else {
        return crate::ws_proxy::connect_websocket_with_config(url, Some(config))
            .await
            .map(|(ws, _)| ws)
            .map_err(io::Error::other);
    };
    let host = parsed.host_str().unwrap_or_default();
    let node = host
        .strip_prefix("urelay-")
        .and_then(|s| s.strip_suffix(".tun.aixnn.com"))
        .and_then(|v| uuid::Uuid::parse_str(v).ok());
    if node.is_none()
        || parsed.scheme() != "wss"
        || parsed.port_or_known_default() != Some(relay.port())
    {
        return Err(io::Error::other("invalid personal relay address"));
    }
    let der = rustls::pki_types::CertificateDer::from(
        URL_SAFE_NO_PAD.decode(pin).map_err(io::Error::other)?,
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).map_err(io::Error::other)?;
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(io::Error::other)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let address = format!("wss://{relay}/v1/relay/ws");
    let tcp =
        match crate::ws_proxy::resolve_proxy_for_url(&address, |name| std::env::var(name).ok()) {
            Some(proxy) => {
                crate::ws_proxy::establish_http_connect_tunnel(
                    &proxy,
                    &relay.ip().to_string(),
                    relay.port(),
                )
                .await?
            }
            None => tokio::net::TcpStream::connect(relay).await?,
        };
    let endpoint = format!("wss://{host}:{}/v1/relay/ws", relay.port());
    let (ws, _) = client_async_tls_with_config(
        endpoint,
        tcp,
        Some(config),
        Some(Connector::Rustls(Arc::new(tls))),
    )
    .await
    .map_err(io::Error::other)?;
    let MaybeTlsStream::Rustls(stream) = ws.get_ref() else {
        return Err(io::Error::other("personal relay requires TLS"));
    };
    if stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        != Some(&der)
    {
        return Err(io::Error::other("personal relay certificate mismatch"));
    }
    Ok(ws)
}

#[derive(Debug)]
pub struct WebSocketPacketSocket {
    tx: mpsc::Sender<Vec<u8>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    closed: Arc<std::sync::atomic::AtomicBool>,
    shutdown: Arc<Notify>,
    writable: Arc<AtomicWaker>,
    local: SocketAddr,
    relay: SocketAddr,
}
impl WebSocketPacketSocket {
    pub fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn close(&self) {
        self.closed
            .store(true, std::sync::atomic::Ordering::Release);
        self.shutdown.notify_one();
        self.writable.wake();
    }

    pub async fn connect(url: &str, local: SocketAddr, relay: SocketAddr) -> io::Result<Arc<Self>> {
        validate_url(url)?;
        let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
            max_message_size: Some(MAX_PACKET),
            max_frame_size: Some(MAX_PACKET),
            ..Default::default()
        };
        let ws = tokio::time::timeout(
            CONNECT_TIMEOUT,
            // 经由 ws_proxy 建立中继 WS 连接，兼容 http_proxy/https_proxy 沙箱并携带 User-Agent。
            connect_carrier(url, relay, config),
        )
        .await
        .map_err(|_| {
            io::Error::other(format!(
                "relay WebSocket connect timed out after {}s",
                CONNECT_TIMEOUT.as_secs()
            ))
        })?
        // 保留底层握手/代理错误上下文，避免排障时只看到泛化的连接失败提示。
        .map_err(|e| io::Error::other(format!("relay WebSocket connection failed: {e}")))?;
        let (tx, mut outbound) = mpsc::channel::<Vec<u8>>(QUEUE);
        let (inbound, rx) = mpsc::channel(QUEUE);
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let shutdown = Arc::new(Notify::new());
        let writable = Arc::new(AtomicWaker::new());
        let socket = Arc::new(Self {
            tx,
            rx: Mutex::new(rx),
            closed: closed.clone(),
            shutdown: shutdown.clone(),
            writable: writable.clone(),
            local,
            relay,
        });
        tokio::spawn(async move {
            let (mut sink, mut source) = ws.split();
            loop {
                tokio::select! {
                    _ = shutdown.notified() => {
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), sink.close()).await;
                        break;
                    },
                    packet = outbound.recv() => match packet {
                        Some(packet) => { writable.wake(); if !matches!(tokio::time::timeout(std::time::Duration::from_secs(5), sink.send(Message::Binary(packet))).await, Ok(Ok(()))) { break; } },
                        None => break,
                    },
                    message = source.next() => match message {
                        Some(Ok(Message::Binary(packet))) if packet.len() <= MAX_PACKET => {
                            // Never block the writer behind a saturated incoming queue, and match UDP
                            // datagram semantics by dropping only excess packets during bursts rather
                            // than tearing down the entire WebSocket carrier; QUIC recovers packet loss.
                            match inbound.try_send(packet) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(_)) => {}
                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                            }
                        },
                        Some(Ok(Message::Ping(bytes))) => { if !matches!(tokio::time::timeout(std::time::Duration::from_secs(5), sink.send(Message::Pong(bytes))).await, Ok(Ok(()))) { break; } },
                        Some(Ok(Message::Pong(_))) => {},
                        _ => break,
                    }
                }
            }
            closed.store(true, std::sync::atomic::Ordering::Release);
            writable.wake();
        });
        Ok(socket)
    }
}
#[derive(Debug)]
struct WritePoller(Arc<WebSocketPacketSocket>);
impl UdpPoller for WritePoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.writable.register(cx.waker());
        if self.0.closed.load(std::sync::atomic::Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::other("relay WebSocket closed")));
        }
        if self.0.tx.capacity() > 0 {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}
impl AsyncUdpSocket for WebSocketPacketSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(WritePoller(self))
    }
    fn try_send(&self, packet: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        if packet.contents.len() > MAX_PACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay packet too large",
            ));
        }
        self.tx
            .try_send(packet.contents.to_vec())
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => io::Error::from(io::ErrorKind::WouldBlock),
                mpsc::error::TrySendError::Closed(_) => io::Error::other("relay WebSocket closed"),
            })
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut rx = self
            .rx
            .lock()
            .map_err(|_| io::Error::other("relay receive lock poisoned"))?;
        match rx.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                if bufs.is_empty() || meta.is_empty() || packet.len() > bufs[0].len() {
                    return Poll::Ready(Err(io::Error::other("relay receive buffer too small")));
                }
                bufs[0][..packet.len()].copy_from_slice(&packet);
                meta[0] = quinn::udp::RecvMeta {
                    addr: self.relay,
                    len: packet.len(),
                    stride: packet.len(),
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::other("relay WebSocket closed"))),
            Poll::Pending => Poll::Pending,
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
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

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn bounded_outgoing_queue_backpressures_and_closed_peer_wakes_receiver() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/ws", listener.local_addr().unwrap());
        let (close, closing) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            closing.await.unwrap();
            ws.close(None).await.unwrap();
        });
        let relay = "127.0.0.1:9".parse().unwrap();
        let socket = WebSocketPacketSocket::connect(&url, "127.0.0.1:1".parse().unwrap(), relay)
            .await
            .unwrap();
        let packet = quinn::udp::Transmit {
            destination: relay,
            contents: b"opaque",
            ecn: None,
            segment_size: None,
            src_ip: None,
        };
        for _ in 0..QUEUE {
            socket.try_send(&packet).unwrap();
        }
        assert_eq!(
            socket.try_send(&packet).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let mut poller = socket.clone().create_io_poller();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            futures_util::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)),
        )
        .await
        .unwrap()
        .unwrap();
        close.send(()).unwrap();
        let received = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            futures_util::future::poll_fn(|cx| {
                let mut bytes = [0u8; 64];
                let mut bufs = [IoSliceMut::new(&mut bytes)];
                let mut meta = [quinn::udp::RecvMeta::default()];
                socket.poll_recv(cx, &mut bufs, &mut meta)
            }),
        )
        .await
        .unwrap();
        assert!(received.is_err());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn inbound_burst_drops_excess_without_closing_websocket() {
        use futures_util::SinkExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/ws", listener.local_addr().unwrap());
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            for seq in 0..(QUEUE + 20) {
                ws.send(Message::Binary(format!("pkt-{seq}").into_bytes()))
                    .await
                    .unwrap();
            }
            let _ = done_rx.await;
            let _ = ws.close(None).await;
        });

        let relay = "127.0.0.1:9".parse().unwrap();
        let socket = WebSocketPacketSocket::connect(&url, "127.0.0.1:1".parse().unwrap(), relay)
            .await
            .unwrap();

        // Give the background pump enough time to receive the full burst and overflow inbound.
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        assert!(
            !socket.is_closed(),
            "burst overflow must drop excess datagrams without closing the WebSocket carrier"
        );

        let mut drained = 0;
        for _ in 0..QUEUE {
            let count = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                futures_util::future::poll_fn(|cx| {
                    let mut bytes = [0u8; 64];
                    let mut bufs = [IoSliceMut::new(&mut bytes)];
                    let mut meta = [quinn::udp::RecvMeta::default()];
                    socket.poll_recv(cx, &mut bufs, &mut meta)
                }),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(count, 1);
            drained += 1;
        }
        assert_eq!(drained, QUEUE);
        assert!(!socket.is_closed());
        let _ = done_tx.send(());
        socket.close();
        server.await.unwrap();
    }

    #[test]
    fn websocket_urls_allow_tls_or_loopback_without_secret_bearing_components() {
        for url in [
            "wss://relay.example/v1/relay/ws",
            "ws://127.0.0.1:99/ws",
            "ws://[::1]:99/ws",
        ] {
            assert!(validate_url(url).is_ok(), "{url}");
        }
        for url in [
            "ws://relay.example/ws",
            "https://relay.example/ws",
            "wss://user:secret@relay.example/ws",
            "wss://relay.example/ws?token=secret",
            "wss://relay.example/ws#fragment",
        ] {
            assert!(validate_url(url).is_err(), "{url}");
        }
    }

    #[tokio::test]
    async fn connect_preserves_underlying_error_detail() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let url = format!("ws://{addr}/v1/relay/ws");
        let err = WebSocketPacketSocket::connect(
            &url,
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:9".parse().unwrap(),
        )
        .await
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.starts_with("relay WebSocket connection failed: "),
            "unexpected error: {msg}"
        );
        assert!(
            msg.len() > "relay WebSocket connection failed: ".len(),
            "underlying error detail was dropped: {msg}"
        );
    }
}
