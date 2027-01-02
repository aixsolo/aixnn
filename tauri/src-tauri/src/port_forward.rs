//! A deliberately small CTUN TCP forwarder.
//!
//! This is a configured-destination, single-connection loopback forwarder,
//! not a SOCKS server, public proxy, dynamic forward, or VPN. Every CTUN
//! frame is grant-bound by `CtunConnection`, while this layer enforces an
//! exact destination label, loopback listener, byte ceiling, and cancellation.
use crate::ctun::{CtunConnection, CtunError, CtunFrame, CtunStreamKind, GrantBinding};
use serde::{Deserialize, Serialize};
use std::{future::Future, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};

const MAX_CHUNK: usize = 32 * 1024;
// A byte is up to three decimal digits plus a comma in JSON Vec<u8>.
const MAX_ENCODED_CHUNK: usize = MAX_CHUNK * 4 + 512;
const MAX_TOTAL_BYTES: usize = 1024 * 1024;
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct ForwardDestination {
    /// An immutable configured identifier, not an address supplied by a
    /// browser or a forwarded TCP client.
    pub label: String,
    pub address: SocketAddr,
}
impl ForwardDestination {
    pub fn loopback(
        label: impl Into<String>,
        address: SocketAddr,
    ) -> Result<Self, PortForwardError> {
        let label = label.into();
        if label.is_empty()
            || label.len() > 64
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !address.ip().is_loopback()
        {
            return Err(PortForwardError::DestinationDenied);
        }
        Ok(Self { label, address })
    }
    pub fn private_or_loopback(
        label: impl Into<String>,
        address: SocketAddr,
    ) -> Result<Self, PortForwardError> {
        let label = label.into();
        let private = match address.ip() {
            std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
            std::net::IpAddr::V6(ip) => {
                ip.is_loopback()
                    || (ip.segments()[0] & 0xfe00) == 0xfc00
                    || (ip.segments()[0] & 0xffc0) == 0xfe80
            }
        };
        if label.is_empty()
            || label.len() > 64
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !private
        {
            return Err(PortForwardError::DestinationDenied);
        }
        Ok(Self { label, address })
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ForwardStats {
    pub bytes_to_target: usize,
    pub bytes_to_client: usize,
    pub cancelled: bool,
}
impl ForwardStats {
    /// Suitable for the durable audit chain. It intentionally has no payload,
    /// target address, local client address, or credential material.
    pub fn audit_summary(&self) -> String {
        format!(
            "ctun_tcp_forward; bytes_to_target={}; bytes_to_client={}; cancelled={}",
            self.bytes_to_target, self.bytes_to_client, self.cancelled
        )
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PortForwardError {
    #[error("configured forward destination denied")]
    DestinationDenied,
    #[error("forward frame is malformed")]
    Malformed,
    #[error("forward exceeded its bounded byte allowance")]
    ByteLimit,
    #[error("forward cancelled or peer disconnected")]
    Cancelled,
    #[error("CTUN transport: {0}")]
    Ctun(#[from] CtunError),
    #[error("TCP I/O: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Wire {
    Open { label: String },
    Opened,
    Denied,
    Data { bytes: Vec<u8> },
    Close,
}

fn encode(message: &Wire) -> Result<Vec<u8>, PortForwardError> {
    if matches!(message, Wire::Data { bytes } if bytes.is_empty() || bytes.len() > MAX_CHUNK) {
        return Err(PortForwardError::ByteLimit);
    }
    let bytes = serde_json::to_vec(message).map_err(|_| PortForwardError::Malformed)?;
    if bytes.len() > MAX_ENCODED_CHUNK {
        return Err(PortForwardError::ByteLimit);
    }
    Ok(bytes)
}
fn decode(frame: CtunFrame) -> Result<Wire, PortForwardError> {
    if frame.kind != CtunStreamKind::TcpForward {
        return Err(PortForwardError::Malformed);
    }
    if frame.payload.len() > MAX_ENCODED_CHUNK {
        return Err(PortForwardError::ByteLimit);
    }
    let message: Wire =
        serde_json::from_slice(&frame.payload).map_err(|_| PortForwardError::Malformed)?;
    if matches!(&message, Wire::Data { bytes } if bytes.is_empty() || bytes.len() > MAX_CHUNK) {
        return Err(PortForwardError::ByteLimit);
    }
    Ok(message)
}
async fn send(
    connection: &CtunConnection,
    binding: &GrantBinding,
    message: Wire,
) -> Result<(), PortForwardError> {
    connection
        .send(CtunFrame {
            kind: CtunStreamKind::TcpForward,
            binding: binding.clone(),
            payload: encode(&message)?,
        })
        .await?;
    Ok(())
}

enum ForwardOutcome<T> {
    Completed(Result<T, PortForwardError>),
    Cancelled,
    Disconnected,
}

async fn cancellation(mut cancelled: watch::Receiver<bool>) {
    loop {
        if *cancelled.borrow_and_update() {
            return;
        }
        if cancelled.changed().await.is_err() {
            return;
        }
    }
}

/// Own the *whole* forwarding future, including connect, handshake and
/// write_all/send awaits inside a read branch. Cancelling drops that future
/// and its TCP socket immediately instead of waiting for write readiness.
async fn guard_forward<T>(
    connection: &CtunConnection,
    cancelled: watch::Receiver<bool>,
    forwarding: impl Future<Output = Result<T, PortForwardError>>,
) -> ForwardOutcome<T> {
    let outcome = tokio::select! { biased;
        _ = cancellation(cancelled) => ForwardOutcome::Cancelled,
        result = forwarding => ForwardOutcome::Completed(result),
        _ = connection.closed() => ForwardOutcome::Disconnected,
    };
    if !matches!(outcome, ForwardOutcome::Completed(Ok(_))) {
        connection.close();
    }
    outcome
}

/// Serves one sustained remote TCP connection. The target is selected from an
/// endpoint-owned `ForwardDestination`; a peer can only name its fixed label.
/// Cancellation and peer closure cover the complete operation, including
/// blocked socket/CTUN writes. CTUN also rechecks grant revocation on frames.
pub async fn serve_one(
    connection: CtunConnection,
    destination: ForwardDestination,
    cancelled: watch::Receiver<bool>,
) -> Result<ForwardStats, PortForwardError> {
    let first = match guard_forward(&connection, cancelled.clone(), async {
        connection.recv().await.map_err(PortForwardError::from)
    })
    .await
    {
        ForwardOutcome::Completed(result) => result?,
        _ => return Err(PortForwardError::Cancelled),
    };
    serve_received(connection, first, destination, cancelled).await
}
/// Continue a forward after an endpoint router has received the first exact
/// CTUN frame. The router may inspect only the immutable label before picking
/// an endpoint-owned destination; it never accepts a peer address.
pub async fn serve_received(
    connection: CtunConnection,
    first: CtunFrame,
    destination: ForwardDestination,
    cancelled: watch::Receiver<bool>,
) -> Result<ForwardStats, PortForwardError> {
    let mut stats = ForwardStats::default();
    let outcome = guard_forward(
        &connection,
        cancelled,
        serve_received_inner(&connection, first, destination, &mut stats),
    )
    .await;
    match outcome {
        ForwardOutcome::Completed(result) => result.map(|()| stats),
        ForwardOutcome::Disconnected => {
            stats.cancelled = true;
            Ok(stats)
        }
        ForwardOutcome::Cancelled => Err(PortForwardError::Cancelled),
    }
}

async fn serve_received_inner(
    connection: &CtunConnection,
    first: CtunFrame,
    destination: ForwardDestination,
    stats: &mut ForwardStats,
) -> Result<(), PortForwardError> {
    let binding = first.binding.clone();
    let label = match decode(first)? {
        Wire::Open { label } => label,
        _ => return Err(PortForwardError::Malformed),
    };
    if label != destination.label {
        send(connection, &binding, Wire::Denied).await?;
        return Err(PortForwardError::DestinationDenied);
    }
    let mut target = match timeout(OPEN_TIMEOUT, TcpStream::connect(destination.address)).await {
        Ok(Ok(stream)) => stream,
        _ => {
            send(connection, &binding, Wire::Denied).await?;
            return Err(PortForwardError::DestinationDenied);
        }
    };
    send(connection, &binding, Wire::Opened).await?;
    let mut target_buf = vec![0u8; MAX_CHUNK];
    // Once the configured target half-closes after writing its final bytes,
    // keep CTUN open until the local client acknowledges with Close. CTUN
    // frames use independent QUIC streams and therefore cannot treat a Close
    // frame as ordered after a preceding Data frame.
    let mut target_readable = true;
    // Receiving a CTUN frame consumes a uni-stream before reading its body.
    // Preserve that future when a socket read wins the select.
    let mut pending_frame = Box::pin(connection.recv_bound(&binding));
    loop {
        tokio::select! { biased;
            inbound = &mut pending_frame => {
              pending_frame.set(connection.recv_bound(&binding));
              match inbound {
                Ok(frame) => match decode(frame)? {
                    Wire::Data { bytes } => {
                        stats.bytes_to_target = stats.bytes_to_target.checked_add(bytes.len()).ok_or(PortForwardError::ByteLimit)?;
                        if stats.bytes_to_target + stats.bytes_to_client > MAX_TOTAL_BYTES { return Err(PortForwardError::ByteLimit); }
                        target.write_all(&bytes).await?;
                    }
                    Wire::Close => return Ok(()),
                    _ => return Err(PortForwardError::Malformed),
                },
                Err(_) => {
                    // A peer-side CTUN close (including grant revocation)
                    // terminates the target socket without treating it as a
                    // successful new connection. The metadata result marks
                    // this as a cancelled/aborted forward for audit.
                    stats.cancelled = true;
                    return Ok(());
                }
              }
            },
            read = target.read(&mut target_buf), if target_readable => {
                let count = read?;
                if count == 0 { target_readable = false; continue; }
                stats.bytes_to_client = stats.bytes_to_client.checked_add(count).ok_or(PortForwardError::ByteLimit)?;
                if stats.bytes_to_target + stats.bytes_to_client > MAX_TOTAL_BYTES { return Err(PortForwardError::ByteLimit); }
                send(connection, &binding, Wire::Data { bytes: target_buf[..count].to_vec() }).await?;
            }
        }
    }
}

pub fn open_label(frame: &CtunFrame) -> Result<String, PortForwardError> {
    match decode(frame.clone())? {
        Wire::Open { label } => Ok(label),
        _ => Err(PortForwardError::Malformed),
    }
}

/// Accepts exactly one local TCP client from an already-loopback-bound
/// listener and forwards it to the matching endpoint-owned destination.
/// Limiting this operation to one connection avoids a dispatcher that could
/// accidentally let one local client read another client's CTUN frames.
pub async fn forward_one_local_client(
    connection: CtunConnection,
    binding: GrantBinding,
    listener: TcpListener,
    destination_label: String,
    cancelled: watch::Receiver<bool>,
) -> Result<ForwardStats, PortForwardError> {
    let mut stats = ForwardStats::default();
    let outcome = guard_forward(
        &connection,
        cancelled,
        forward_local_inner(
            &connection,
            binding,
            listener,
            destination_label,
            &mut stats,
        ),
    )
    .await;
    match outcome {
        ForwardOutcome::Completed(result) => result.map(|()| stats),
        _ => Err(PortForwardError::Cancelled),
    }
}

async fn forward_local_inner(
    connection: &CtunConnection,
    binding: GrantBinding,
    listener: TcpListener,
    destination_label: String,
    stats: &mut ForwardStats,
) -> Result<(), PortForwardError> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(PortForwardError::DestinationDenied);
    }
    let (mut client, _) = listener.accept().await?;
    send(
        connection,
        &binding,
        Wire::Open {
            label: destination_label,
        },
    )
    .await?;
    let opened = timeout(OPEN_TIMEOUT, connection.recv())
        .await
        .map_err(|_| PortForwardError::Cancelled)??;
    if opened.binding != binding || !matches!(decode(opened)?, Wire::Opened) {
        return Err(PortForwardError::DestinationDenied);
    }
    let mut client_buf = vec![0u8; MAX_CHUNK];
    let mut pending_frame = Box::pin(connection.recv());
    loop {
        tokio::select! { biased;
            inbound = &mut pending_frame => {
              pending_frame.set(connection.recv());
              match inbound {
                Ok(frame) => {
                    if frame.binding != binding { return Err(PortForwardError::Malformed); }
                    match decode(frame)? {
                        Wire::Data { bytes } => {
                            stats.bytes_to_client = stats.bytes_to_client.checked_add(bytes.len()).ok_or(PortForwardError::ByteLimit)?;
                            if stats.bytes_to_target + stats.bytes_to_client > MAX_TOTAL_BYTES { return Err(PortForwardError::ByteLimit); }
                            client.write_all(&bytes).await?;
                        }
                        Wire::Close => return Ok(()),
                        _ => return Err(PortForwardError::Malformed),
                    }
                }
                Err(_) => return Err(PortForwardError::Cancelled),
              }
            },
            read = client.read(&mut client_buf) => {
                let count = read?;
                if count == 0 { let _ = send(connection, &binding, Wire::Close).await; return Ok(()); }
                stats.bytes_to_target = stats.bytes_to_target.checked_add(count).ok_or(PortForwardError::ByteLimit)?;
                if stats.bytes_to_target + stats.bytes_to_client > MAX_TOTAL_BYTES { return Err(PortForwardError::ByteLimit); }
                send(connection, &binding, Wire::Data { bytes: client_buf[..count].to_vec() }).await?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctun::{
        connect_pinned, pinned_client, CtunEndpoint, GrantAuthorizer, GrantRegistry,
    };
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::Arc,
    };

    fn binding() -> GrantBinding {
        GrantBinding {
            session_grant_id: "session-forward".into(),
            access_grant_id: "access-forward".into(),
            nonce: "0123456789abcdef".into(),
        }
    }
    fn endpoint() -> (CtunEndpoint, CertificateDer<'static>) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = certified.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        (
            CtunEndpoint::bind_pinned_identity(
                cert.clone(),
                key,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            )
            .unwrap(),
            cert,
        )
    }
    #[test]
    fn full_binary_chunk_round_trips_with_json_expansion() {
        let bytes = vec![255; MAX_CHUNK];
        let payload = encode(&Wire::Data {
            bytes: bytes.clone(),
        })
        .unwrap();
        assert!(payload.len() > MAX_CHUNK);
        let decoded = decode(CtunFrame {
            kind: CtunStreamKind::TcpForward,
            binding: binding(),
            payload,
        })
        .unwrap();
        assert!(matches!(decoded, Wire::Data { bytes: actual } if actual == bytes));
    }

    #[test]
    fn binary_chunk_limits_apply_before_and_after_json_encoding() {
        for bytes in [Vec::new(), vec![0; MAX_CHUNK + 1]] {
            let message = Wire::Data { bytes };
            assert!(matches!(encode(&message), Err(PortForwardError::ByteLimit)));
            assert!(matches!(
                decode(CtunFrame {
                    kind: CtunStreamKind::TcpForward,
                    binding: binding(),
                    payload: serde_json::to_vec(&message).unwrap(),
                }),
                Err(PortForwardError::ByteLimit)
            ));
        }
        assert!(matches!(
            decode(CtunFrame {
                kind: CtunStreamKind::TcpForward,
                binding: binding(),
                payload: vec![b' '; MAX_ENCODED_CHUNK + 1],
            }),
            Err(PortForwardError::ByteLimit)
        ));
    }

    #[tokio::test]
    async fn real_quic_sustained_duplex_forward_reaches_configured_loopback_echo() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut stream, _) = echo_listener.accept().await.unwrap();
            let mut buf = vec![0u8; MAX_CHUNK];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(&buf).await.unwrap();
        });
        let (server, cert) = endpoint();
        let addr = server.local_addr().unwrap();
        let registry = Arc::new(GrantRegistry::default());
        registry.allow_scoped(binding(), &[CtunStreamKind::TcpForward]);
        let auth: Arc<dyn GrantAuthorizer> = registry.clone();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let server_task = tokio::spawn(async move {
            let conn = server.accept(auth).await.unwrap();
            serve_one(
                conn,
                ForwardDestination::loopback("echo", echo_addr).unwrap(),
                cancel_rx,
            )
            .await
        });
        let client = pinned_client(cert).unwrap();
        let conn = connect_pinned(&client, addr, registry).await.unwrap();
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local.local_addr().unwrap();
        let client_task = tokio::spawn(forward_one_local_client(
            conn,
            binding(),
            local,
            "echo".into(),
            cancel_tx.subscribe(),
        ));
        let mut app = TcpStream::connect(local_addr).await.unwrap();
        let payload = vec![255u8; MAX_CHUNK];
        app.write_all(&payload).await.unwrap();
        let mut got = vec![0u8; MAX_CHUNK];
        timeout(Duration::from_secs(5), app.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);
        drop(app);
        assert!(client_task.await.unwrap().is_ok());
        let server_result = server_task.await.unwrap();
        assert!(server_result.is_ok(), "server result: {server_result:?}");
        echo.await.unwrap();
        client.close(0_u32.into(), b"done");
    }
    #[tokio::test]
    async fn simultaneous_multiframe_duplex_preserves_partial_ctun_reads() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut stream, _) = echo_listener.accept().await.unwrap();
            let (mut input, mut output) = stream.split();
            let receive = async {
                let mut got = vec![0; MAX_CHUNK * 8];
                input.read_exact(&mut got).await.unwrap();
                assert!(got.iter().all(|byte| *byte == 0xA5));
            };
            let transmit = async {
                for _ in 0..128 {
                    output.write_all(&vec![0x5A; MAX_CHUNK / 16]).await.unwrap();
                    tokio::task::yield_now().await;
                }
            };
            tokio::join!(receive, transmit);
        });
        let (server, cert) = endpoint();
        let addr = server.local_addr().unwrap();
        let registry = Arc::new(GrantRegistry::default());
        registry.allow_scoped(binding(), &[CtunStreamKind::TcpForward]);
        let auth: Arc<dyn GrantAuthorizer> = registry.clone();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let server_task = tokio::spawn(async move {
            let conn = server.accept(auth).await.unwrap();
            serve_one(
                conn,
                ForwardDestination::loopback("echo", echo_addr).unwrap(),
                cancel_rx,
            )
            .await
        });
        let client = pinned_client(cert).unwrap();
        let conn = connect_pinned(&client, addr, registry).await.unwrap();
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local.local_addr().unwrap();
        let client_task = tokio::spawn(forward_one_local_client(
            conn,
            binding(),
            local,
            "echo".into(),
            cancel_tx.subscribe(),
        ));
        let mut app = TcpStream::connect(local_addr).await.unwrap();
        let (mut input, mut output) = app.split();
        let receive = async {
            let mut got = vec![0; MAX_CHUNK * 8];
            input.read_exact(&mut got).await.unwrap();
            assert!(got.iter().all(|byte| *byte == 0x5A));
        };
        let transmit = async {
            for _ in 0..128 {
                output.write_all(&vec![0xA5; MAX_CHUNK / 16]).await.unwrap();
                tokio::task::yield_now().await;
            }
        };
        timeout(Duration::from_secs(10), async {
            tokio::join!(receive, transmit);
        })
        .await
        .unwrap();
        drop(app);
        assert!(client_task.await.unwrap().is_ok());
        let server_result = server_task.await.unwrap();
        assert!(server_result.is_ok(), "server result: {server_result:?}");
        echo.await.unwrap();
        client.close(0_u32.into(), b"done");
    }
    #[tokio::test]
    async fn cancellation_before_local_client_accept_closes_initiating_forward() {
        let (server, cert) = endpoint();
        let address = server.local_addr().unwrap();
        let registry = Arc::new(GrantRegistry::default());
        registry.allow_scoped(binding(), &[CtunStreamKind::TcpForward]);
        let auth: Arc<dyn GrantAuthorizer> = registry.clone();
        let _server = tokio::spawn(async move {
            let _ = server.accept(auth).await;
        });
        let client = pinned_client(cert).unwrap();
        let connection = connect_pinned(&client, address, registry).await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (cancel, receiver) = watch::channel(false);
        let task = tokio::spawn(forward_one_local_client(
            connection,
            binding(),
            listener,
            "echo".into(),
            receiver,
        ));
        let _ = cancel.send(true);
        assert!(matches!(
            task.await.unwrap(),
            Err(PortForwardError::Cancelled)
        ));
        client.close(0_u32.into(), b"done");
    }
    #[test]
    fn destination_must_be_loopback_and_labelled() {
        assert!(ForwardDestination::loopback("ok_1", "127.0.0.1:22".parse().unwrap()).is_ok());
        assert!(
            ForwardDestination::loopback("bad label", "127.0.0.1:22".parse().unwrap()).is_err()
        );
        assert!(ForwardDestination::loopback("no", "192.0.2.1:22".parse().unwrap()).is_err());
    }
    #[tokio::test]
    async fn backpressured_nested_tcp_write_is_cancelled_without_peer_reads() {
        use tokio::net::TcpSocket;
        for disconnect in [false, true] {
            let (server, cert) = endpoint();
            let registry = Arc::new(GrantRegistry::default());
            registry.allow_scoped(binding(), &[CtunStreamKind::TcpForward]);
            let client_endpoint = pinned_client(cert).unwrap();
            let (incoming, outgoing) = tokio::join!(
                server.accept(registry.clone()),
                connect_pinned(&client_endpoint, server.local_addr().unwrap(), registry)
            );
            let peer_connection = incoming.unwrap();
            let connection = outgoing.unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let socket = TcpSocket::new_v4().unwrap();
            socket.set_send_buffer_size(1024).unwrap();
            let mut writer = socket
                .connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (non_reading_peer, _) = listener.accept().await.unwrap();
            let (cancel, cancelled) = watch::channel(false);
            let (entered, reached_write) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                guard_forward(&connection, cancelled, async move {
                    // Exactly the hazardous shape: select has committed to
                    // a branch and then encounters a pending nested write.
                    tokio::select! {
                        _ = std::future::ready(()) => {
                            let _ = entered.send(());
                            writer.write_all(&vec![0x55; 8 * 1024 * 1024]).await?;
                        }
                        _ = std::future::pending::<()>() => unreachable!(),
                    }
                    Ok(())
                })
                .await
            });
            reached_write.await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!task.is_finished(), "write must actually be backpressured");
            if disconnect {
                peer_connection.close();
            } else {
                cancel.send(true).unwrap();
            }
            let result = timeout(Duration::from_millis(750), task)
                .await
                .expect("cancel must interrupt a nested socket write in under one second")
                .unwrap();
            assert!(if disconnect {
                matches!(result, ForwardOutcome::Disconnected)
            } else {
                matches!(result, ForwardOutcome::Cancelled)
            });
            drop(non_reading_peer);
            client_endpoint.close(0_u32.into(), b"test complete");
        }
    }

    #[tokio::test]
    async fn already_cancelled_watch_never_polls_forward_or_initial_receive() {
        let (server, cert) = endpoint();
        let registry = Arc::new(GrantRegistry::default());
        registry.allow_scoped(binding(), &[CtunStreamKind::TcpForward]);
        let client = pinned_client(cert).unwrap();
        let (incoming, outgoing) = tokio::join!(
            server.accept(registry.clone()),
            connect_pinned(&client, server.local_addr().unwrap(), registry)
        );
        let _peer = incoming.unwrap();
        let connection = outgoing.unwrap();
        let (cancel, _) = watch::channel(false);
        cancel.send_replace(true);
        // subscribe() considers the current version seen; changed() alone
        // would wait forever even though cancellation is already true.
        let outcome = guard_forward(&connection, cancel.subscribe(), async {
            panic!("already-cancelled forwarding work must never be polled");
            #[allow(unreachable_code)]
            Ok::<(), PortForwardError>(())
        })
        .await;
        assert!(matches!(outcome, ForwardOutcome::Cancelled));
        let result = serve_one(
            connection,
            ForwardDestination::loopback("none", "127.0.0.1:9".parse().unwrap()).unwrap(),
            cancel.subscribe(),
        )
        .await;
        assert!(matches!(result, Err(PortForwardError::Cancelled)));
        client.close(0_u32.into(), b"test complete");
    }
}
