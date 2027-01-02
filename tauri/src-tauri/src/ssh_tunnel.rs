//! Ordered, grant-bound full-duplex byte stream tunnel for SSH over CTUN.
//!
//! Each `CtunConnection::send` opens an independent QUIC bidirectional stream,
//! which means frames can arrive out of order under packet loss or scheduler
//! preemption. SSH requires a strictly ordered byte stream, so this module
//! attaches monotonic sequence numbers per direction and reassembles frames
//! through a bounded reorder buffer before writing into a `DuplexStream`.

use crate::ctun::{CtunConnection, CtunFrame, CtunStreamKind, GrantBinding};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::watch,
    task::JoinHandle,
    time::timeout,
};

/// Wire prefix identifying native SSH tunnel frames inside `CtunStreamKind::Terminal`.
/// Reusing `Terminal` keeps existing `device.connect` (`ssh`) and `ssh.terminal`
/// capability scopes intact without altering control-plane or capability contracts.
pub const PREFIX: &[u8] = b"AIXSSH1\n";

/// Built-in SSH port targeted by the tunnel handshake.
pub const TARGET_SSH_PORT: u16 = 12222;

const OP_OPEN: u8 = 1;
const OP_OPENED: u8 = 2;
const OP_DATA: u8 = 3;
const OP_EOF: u8 = 4;
const OP_CLOSE: u8 = 5;

const HEADER_LEN: usize = PREFIX.len() + 1 + 8;
const MAX_DATA_CHUNK: usize = 32 * 1024;
const MAX_FRAME_PAYLOAD: usize = 64 * 1024;
const MAX_REORDER_BUFFER: usize = 64;
const DUPLEX_CAPACITY: usize = 256 * 1024;
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const GAP_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone, Debug, Eq, PartialEq)]
struct TunnelFrame {
    op: u8,
    seq: u64,
    payload: Vec<u8>,
}

/// Returns true when `frame` carries an `AIXSSH1` tunnel payload on `Terminal`.
pub fn is_frame(frame: &CtunFrame) -> bool {
    frame.kind == CtunStreamKind::Terminal && frame.payload.starts_with(PREFIX)
}

/// Encodes an immediate close frame for rejecting or tearing down a session.
pub fn encode_close_frame(binding: GrantBinding, reason: &str) -> CtunFrame {
    CtunFrame {
        kind: CtunStreamKind::Terminal,
        binding,
        payload: encode_payload(OP_CLOSE, 1, reason.as_bytes()),
    }
}

fn encode_payload(op: u8, seq: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(PREFIX);
    out.push(op);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_frame(frame: &CtunFrame) -> Result<TunnelFrame, String> {
    if frame.kind != CtunStreamKind::Terminal || !frame.payload.starts_with(PREFIX) {
        return Err("Frame is not an SSH tunnel frame".into());
    }
    if frame.payload.len() < HEADER_LEN {
        return Err("SSH tunnel frame header is truncated".into());
    }
    let op = frame.payload[PREFIX.len()];
    let seq_bytes: [u8; 8] = frame.payload[PREFIX.len() + 1..HEADER_LEN]
        .try_into()
        .map_err(|_| "Invalid SSH tunnel sequence header")?;
    let seq = u64::from_be_bytes(seq_bytes);
    let payload = &frame.payload[HEADER_LEN..];
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err("SSH tunnel frame exceeds maximum payload size".into());
    }

    // Validate per-opcode invariants so malformed frames fail closed before buffering.
    match op {
        OP_OPEN => {
            if seq != 1 || payload.len() != 2 {
                return Err("Invalid SSH tunnel open frame".into());
            }
        }
        OP_OPENED => {
            if seq != 1 || !payload.is_empty() {
                return Err("Invalid SSH tunnel opened acknowledgement".into());
            }
        }
        OP_DATA => {
            if seq < 2 || payload.is_empty() {
                return Err("Invalid SSH tunnel data frame".into());
            }
        }
        OP_EOF => {
            if seq < 2 || !payload.is_empty() {
                return Err("Invalid SSH tunnel EOF frame".into());
            }
        }
        OP_CLOSE => {
            if seq < 1 || payload.len() > 512 {
                return Err("Invalid SSH tunnel close frame".into());
            }
        }
        _ => return Err("Unknown SSH tunnel opcode".into()),
    }

    Ok(TunnelFrame {
        op,
        seq,
        payload: payload.to_vec(),
    })
}

async fn send_tunnel_frame(
    connection: &CtunConnection,
    binding: &GrantBinding,
    op: u8,
    seq: u64,
    payload: &[u8],
) -> Result<(), String> {
    connection
        .send(CtunFrame {
            kind: CtunStreamKind::Terminal,
            binding: binding.clone(),
            payload: encode_payload(op, seq, payload),
        })
        .await
        .map_err(|error| error.to_string())
}

/// Opens a client-side SSH tunnel stream over an already authorized CTUN connection.
///
/// The handshake pins the requested port to `12222` (embedded sshd) and preserves
/// any out-of-order `seq >= 2` frames that race ahead of `OP_OPENED`.
pub async fn open_client_stream(
    connection: CtunConnection,
    binding: GrantBinding,
    port: u16,
) -> Result<DuplexStream, String> {
    if port != TARGET_SSH_PORT {
        return Err(format!("Unsupported SSH tunnel target port {port}"));
    }

    send_tunnel_frame(&connection, &binding, OP_OPEN, 1, &port.to_be_bytes()).await?;

    let mut early_frames = BTreeMap::new();
    let deadline = tokio::time::Instant::now() + OPEN_TIMEOUT;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            let _ = send_tunnel_frame(&connection, &binding, OP_CLOSE, 2, b"open timeout").await;
            return Err("Timed out waiting for remote SSH tunnel acceptance".into());
        }
        let frame = timeout(deadline - now, connection.recv_bound(&binding))
            .await
            .map_err(|_| "Timed out waiting for remote SSH tunnel acceptance".to_owned())?
            .map_err(|error| error.to_string())?;
        let parsed = decode_frame(&frame)?;
        if parsed.op == OP_CLOSE {
            let reason = String::from_utf8_lossy(&parsed.payload).trim().to_owned();
            return Err(if reason.is_empty() {
                "Remote device closed the SSH tunnel".into()
            } else {
                reason
            });
        }
        if parsed.op == OP_OPENED {
            break;
        }
        // Buffer early data/EOF frames that arrived on a separate QUIC stream before OP_OPENED.
        if parsed.seq >= 2 && early_frames.len() < MAX_REORDER_BUFFER {
            early_frames.entry(parsed.seq).or_insert(parsed);
        }
    }

    let (client_duplex, internal_duplex) = tokio::io::duplex(DUPLEX_CAPACITY);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _keep_cancel_alive = cancel_tx;
        run_bidirectional_pump(
            connection,
            binding,
            internal_duplex,
            early_frames,
            || true,
            cancel_rx,
        )
        .await;
    });
    Ok(client_duplex)
}

/// Accepts an incoming `OP_OPEN` frame on the target device and bridges the CTUN
/// session to a `DuplexStream` fed into the embedded SSH server.
pub async fn serve_target_stream<F>(
    connection: CtunConnection,
    first_frame: CtunFrame,
    is_allowed: F,
    cancel: watch::Receiver<bool>,
) -> Result<(DuplexStream, JoinHandle<()>), String>
where
    F: Fn() -> bool + Send + Sync + 'static,
{
    let binding = first_frame.binding.clone();
    let parsed = decode_frame(&first_frame)?;
    if parsed.op != OP_OPEN {
        let _ = send_tunnel_frame(&connection, &binding, OP_CLOSE, 1, b"expected open frame").await;
        return Err("Expected SSH tunnel open frame".into());
    }
    let port = u16::from_be_bytes([parsed.payload[0], parsed.payload[1]]);
    if port != TARGET_SSH_PORT {
        let _ =
            send_tunnel_frame(&connection, &binding, OP_CLOSE, 1, b"unsupported ssh port").await;
        return Err(format!("Unsupported SSH tunnel port {port}"));
    }
    if !is_allowed() || *cancel.borrow() {
        let _ =
            send_tunnel_frame(&connection, &binding, OP_CLOSE, 1, b"SSH permission denied").await;
        return Err("SSH permission denied".into());
    }

    send_tunnel_frame(&connection, &binding, OP_OPENED, 1, &[]).await?;

    let (server_duplex, internal_duplex) = tokio::io::duplex(DUPLEX_CAPACITY);
    let handle = tokio::spawn(run_bidirectional_pump(
        connection,
        binding,
        internal_duplex,
        BTreeMap::new(),
        is_allowed,
        cancel,
    ));
    Ok((server_duplex, handle))
}

async fn wait_for_true(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn run_bidirectional_pump<F>(
    connection: CtunConnection,
    binding: GrantBinding,
    duplex: DuplexStream,
    initial_reorder: BTreeMap<u64, TunnelFrame>,
    is_allowed: F,
    mut cancel: watch::Receiver<bool>,
) where
    F: Fn() -> bool + Send + Sync + 'static,
{
    let (mut duplex_read, mut duplex_write) = tokio::io::split(duplex);
    let (close_tx, mut close_rx) = watch::channel(false);

    let read_conn = connection.clone();
    let read_binding = binding.clone();
    let mut read_cancel = cancel.clone();
    let read_close_tx = close_tx.clone();
    let mut read_close_rx = close_tx.subscribe();
    let reader_task = tokio::spawn(async move {
        let mut expected_seq: u64 = 2;
        let mut reorder = initial_reorder;
        let mut eof_written = false;

        loop {
            // Drain any contiguous frames currently sitting at the head of the reorder map.
            while let Some(next_frame) = reorder.remove(&expected_seq) {
                expected_seq = expected_seq.saturating_add(1);
                match next_frame.op {
                    OP_DATA => {
                        if duplex_write.write_all(&next_frame.payload).await.is_err() {
                            let _ = read_close_tx.send(true);
                            return;
                        }
                    }
                    OP_EOF => {
                        let _ = duplex_write.shutdown().await;
                        eof_written = true;
                    }
                    OP_CLOSE => {
                        let _ = read_close_tx.send(true);
                        return;
                    }
                    _ => {
                        let _ = read_close_tx.send(true);
                        return;
                    }
                }
            }
            let gap_deadline = if eof_written {
                // Once both directions have sent/received EOF, exit without waiting on OP_CLOSE.
                if *read_close_rx.borrow() {
                    return;
                }
                None
            } else {
                (!reorder.is_empty()).then(|| tokio::time::Instant::now() + GAP_TIMEOUT)
            };

            if !is_allowed() || *read_cancel.borrow() {
                let _ = read_close_tx.send(true);
                return;
            }

            let next_incoming = tokio::select! {
                biased;
                _ = wait_for_true(&mut read_cancel) => {
                    let _ = read_close_tx.send(true);
                    return;
                }
                _ = wait_for_true(&mut read_close_rx), if eof_written => {
                    return;
                }
                _ = async {
                    if let Some(deadline) = gap_deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    let _ = read_close_tx.send(true);
                    return;
                }
                frame = read_conn.recv_bound(&read_binding) => frame,
            };

            let frame = match next_incoming {
                Ok(frame) => frame,
                Err(_) => {
                    let _ = read_close_tx.send(true);
                    return;
                }
            };
            if !is_allowed() || *read_cancel.borrow() {
                let _ = read_close_tx.send(true);
                return;
            }
            let parsed = match decode_frame(&frame) {
                Ok(parsed) => parsed,
                Err(_) => {
                    let _ = read_close_tx.send(true);
                    return;
                }
            };
            if parsed.op == OP_CLOSE {
                let _ = read_close_tx.send(true);
                return;
            }
            if parsed.seq < expected_seq {
                // Ignore duplicate or stale sequence numbers.
                continue;
            }
            if reorder.len() >= MAX_REORDER_BUFFER && !reorder.contains_key(&parsed.seq) {
                let _ = read_close_tx.send(true);
                return;
            }
            reorder.entry(parsed.seq).or_insert(parsed);
        }
    });

    let write_conn = connection.clone();
    let write_binding = binding.clone();
    let writer_task = tokio::spawn(async move {
        let mut next_seq: u64 = 2;
        let mut buf = vec![0u8; MAX_DATA_CHUNK];
        loop {
            let read_result = tokio::select! {
                biased;
                _ = wait_for_true(&mut cancel) => break,
                _ = wait_for_true(&mut close_rx) => break,
                res = duplex_read.read(&mut buf) => res,
            };
            match read_result {
                Ok(0) => {
                    let _ = send_tunnel_frame(&write_conn, &write_binding, OP_EOF, next_seq, &[])
                        .await;
                    break;
                }
                Ok(n) => {
                    if send_tunnel_frame(&write_conn, &write_binding, OP_DATA, next_seq, &buf[..n])
                        .await
                        .is_err()
                    {
                        break;
                    }
                    next_seq = next_seq.saturating_add(1);
                }
                Err(_) => {
                    let _ = send_tunnel_frame(
                        &write_conn,
                        &write_binding,
                        OP_CLOSE,
                        next_seq,
                        b"local stream error",
                    )
                    .await;
                    break;
                }
            }
        }
        let _ = close_tx.send(true);
    });

    let _ = tokio::join!(reader_task, writer_task);
    let _ = send_tunnel_frame(&connection, &binding, OP_CLOSE, 1, b"tunnel closed").await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctun::{
        connect_pinned, mutually_pinned_client, pinned_client, CtunEndpoint, GrantRegistry,
    };
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    fn test_binding() -> GrantBinding {
        GrantBinding {
            session_grant_id: "sg-ssh-1".into(),
            access_grant_id: "ag-ssh-1".into(),
            nonce: "0123456789abcdef".into(),
        }
    }

    fn test_cert() -> (
        rustls::pki_types::CertificateDer<'static>,
        rustls::pki_types::PrivatePkcs8KeyDer<'static>,
    ) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .expect("self-signed test cert");
        (
            cert.cert.der().clone(),
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        )
    }

    #[test]
    fn frame_roundtrip_and_invalid_rejected() {
        let binding = test_binding();
        let open = CtunFrame {
            kind: CtunStreamKind::Terminal,
            binding: binding.clone(),
            payload: encode_payload(OP_OPEN, 1, &TARGET_SSH_PORT.to_be_bytes()),
        };
        assert!(is_frame(&open));
        let decoded = decode_frame(&open).expect("valid open frame");
        assert_eq!(decoded.op, OP_OPEN);
        assert_eq!(decoded.seq, 1);

        let wrong_prefix = CtunFrame {
            kind: CtunStreamKind::Terminal,
            binding: binding.clone(),
            payload: b"AIXTERM1\n{}".to_vec(),
        };
        assert!(!is_frame(&wrong_prefix));
        assert!(decode_frame(&wrong_prefix).is_err());

        let bad_data_seq = CtunFrame {
            kind: CtunStreamKind::Terminal,
            binding,
            payload: encode_payload(OP_DATA, 1, b"abc"),
        };
        assert!(decode_frame(&bad_data_seq).is_err());
    }

    #[tokio::test]
    async fn loopback_ctun_ssh_tunnel_transfers_bidirectional_bytes_and_handles_close() {
        crate::tls::initialize();
        let (server_cert, server_key) = test_cert();
        let endpoint = CtunEndpoint::bind_pinned_identity(
            server_cert.clone(),
            server_key,
            "127.0.0.1:0".parse().unwrap(),
        )
        .expect("bind ctun endpoint");
        let addr = endpoint.local_addr().expect("local addr");

        let binding = test_binding();
        let server_registry = Arc::new(GrantRegistry::default());
        server_registry.allow_scoped(binding.clone(), &[CtunStreamKind::Terminal]);
        let client_registry = Arc::new(GrantRegistry::default());
        client_registry.allow_scoped(binding.clone(), &[CtunStreamKind::Terminal]);

        let server_task = tokio::spawn(async move {
            let conn = endpoint.accept(server_registry).await.expect("accept ctun");
            let first = conn.recv().await.expect("first open frame");
            let (_cancel_tx, cancel_rx) = watch::channel(false);
            let (mut server_duplex, pump) =
                serve_target_stream(conn, first, || true, cancel_rx)
                    .await
                    .expect("serve target stream");

            let mut buf = [0u8; 32];
            let n = server_duplex.read(&mut buf).await.expect("read ping");
            assert_eq!(&buf[..n], b"SSH-2.0-client\r\n");
            server_duplex
                .write_all(b"SSH-2.0-aixnn_sshd\r\n")
                .await
                .expect("write banner");
            server_duplex.shutdown().await.expect("shutdown write");
            drop(server_duplex);
            let _ = pump.await;
        });

        let client_endpoint = pinned_client(server_cert).expect("pinned client");
        let client_conn = connect_pinned(&client_endpoint, addr, client_registry)
            .await
            .expect("connect ctun");

        let mut client_duplex = open_client_stream(client_conn, binding, TARGET_SSH_PORT)
            .await
            .expect("open ssh tunnel");
        client_duplex
            .write_all(b"SSH-2.0-client\r\n")
            .await
            .expect("write client banner");
        client_duplex.shutdown().await.expect("shutdown client write");
        let mut resp = Vec::new();
        client_duplex
            .read_to_end(&mut resp)
            .await
            .expect("read server banner");
        assert_eq!(resp, b"SSH-2.0-aixnn_sshd\r\n");
        drop(client_duplex);
        server_task.await.expect("server task");
    }

    #[tokio::test]
    async fn target_rejects_non_12222_port_and_revoked_permission() {
        crate::tls::initialize();
        let (server_cert, server_key) = test_cert();
        let (client_cert, client_key) = test_cert();
        let endpoint = CtunEndpoint::bind_mutually_pinned_identity(
            server_cert.clone(),
            server_key,
            client_cert.clone(),
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            quinn::default_runtime().unwrap(),
        )
        .expect("bind mutually pinned");
        let addr = endpoint.local_addr().unwrap();

        let binding = test_binding();
        let server_registry = Arc::new(GrantRegistry::default());
        server_registry.allow_scoped(binding.clone(), &[CtunStreamKind::Terminal]);
        let client_registry = Arc::new(GrantRegistry::default());
        client_registry.allow_scoped(binding.clone(), &[CtunStreamKind::Terminal]);

        let allowed = Arc::new(AtomicBool::new(false));
        let allowed_server = allowed.clone();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let conn = endpoint.accept(server_registry).await.unwrap();
            let first = conn.recv().await.unwrap();
            let (_cancel_tx, cancel_rx) = watch::channel(false);
            let res = serve_target_stream(
                conn.clone(),
                first,
                move || allowed_server.load(Ordering::Acquire),
                cancel_rx,
            )
            .await;
            assert!(res.is_err());
            let _ = done_rx.await;
        });

        let client_endpoint = mutually_pinned_client(
            server_cert,
            client_cert,
            client_key,
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        )
        .unwrap();
        let client_conn = connect_pinned(&client_endpoint, addr, client_registry)
            .await
            .unwrap();
        assert!(open_client_stream(client_conn.clone(), binding.clone(), 22)
            .await
            .is_err());
        let err = open_client_stream(client_conn, binding, TARGET_SSH_PORT)
            .await
            .expect_err("denied permission must fail");
        assert!(err.contains("denied"), "unexpected error: {err}");
        let _ = done_tx.send(());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn out_of_order_frames_reassemble_in_sequence() {
        crate::tls::initialize();
        let (server_cert, server_key) = test_cert();
        let endpoint = CtunEndpoint::bind_pinned_identity(
            server_cert.clone(),
            server_key,
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let addr = endpoint.local_addr().unwrap();

        let binding = test_binding();
        let server_registry = Arc::new(GrantRegistry::default());
        server_registry.allow_scoped(binding.clone(), &[CtunStreamKind::Terminal]);
        let client_registry = Arc::new(GrantRegistry::default());
        client_registry.allow_scoped(binding.clone(), &[CtunStreamKind::Terminal]);

        let server_task = tokio::spawn(async move {
            let conn = endpoint.accept(server_registry).await.unwrap();
            let first = conn.recv().await.unwrap();
            let (_cancel_tx, cancel_rx) = watch::channel(false);
            let (mut server_duplex, pump) =
                serve_target_stream(conn, first, || true, cancel_rx)
                    .await
                    .unwrap();
            let mut received = Vec::new();
            server_duplex.read_to_end(&mut received).await.unwrap();
            drop(server_duplex);
            let _ = pump.await;
            received
        });

        let client_endpoint = pinned_client(server_cert).unwrap();
        let client_conn = connect_pinned(&client_endpoint, addr, client_registry)
            .await
            .unwrap();
        send_tunnel_frame(
            &client_conn,
            &binding,
            OP_OPEN,
            1,
            &TARGET_SSH_PORT.to_be_bytes(),
        )
        .await
        .unwrap();
        let opened = client_conn.recv_bound(&binding).await.unwrap();
        assert_eq!(decode_frame(&opened).unwrap().op, OP_OPENED);

        // Deliver seq 4 (EOF), seq 3 ("world"), then seq 2 ("hello ") out of order.
        send_tunnel_frame(&client_conn, &binding, OP_EOF, 4, &[])
            .await
            .unwrap();
        send_tunnel_frame(&client_conn, &binding, OP_DATA, 3, b"world")
            .await
            .unwrap();
        send_tunnel_frame(&client_conn, &binding, OP_DATA, 2, b"hello ")
            .await
            .unwrap();

        let received = server_task.await.unwrap();
        assert_eq!(received, b"hello world");
    }
}
