//! Real encrypted loopback transport; fake exporter only, never USB hardware.
use super::*;
use crate::ctun::{connect_pinned, pinned_client, CtunEndpoint, GrantRegistry};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};
async fn pair() -> (
    CtunEndpoint,
    quinn::Endpoint,
    CtunConnection,
    CtunConnection,
    Arc<GrantRegistry>,
    GrantBinding,
) {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = identity.cert.der().clone();
    let server = CtunEndpoint::bind_pinned_identity(
        cert.clone(),
        PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .unwrap();
    let client = pinned_client(cert).unwrap();
    let binding = GrantBinding {
        session_grant_id: "usb-session".into(),
        access_grant_id: "usb-grant".into(),
        nonce: "0123456789abcdef".into(),
    };
    let registry = Arc::new(GrantRegistry::default());
    registry.allow_scoped(
        binding.clone(),
        &[CtunStreamKind::Control, CtunStreamKind::Usb],
    );
    let (target, source) = tokio::join!(
        server.accept(registry.clone()),
        connect_pinned(&client, server.local_addr().unwrap(), registry.clone())
    );
    (
        server,
        client,
        source.unwrap(),
        target.unwrap(),
        registry,
        binding,
    )
}
fn device_record(busid: &str) -> Vec<u8> {
    let mut record = vec![0; DEVICE_BYTES];
    record[256..256 + busid.len()].copy_from_slice(busid.as_bytes());
    record[288..292].copy_from_slice(&1u32.to_be_bytes());
    record[292..296].copy_from_slice(&2u32.to_be_bytes());
    record[296..300].copy_from_slice(&3u32.to_be_bytes());
    record
}
fn expires() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 60
}

const KERNEL_ALIAS: &str = "aixnn-000000000000000000000001";
const STALE_KERNEL_ALIAS: &str = "aixnn-000000000000000000000002";

fn kernel_preface(alias: &str) -> Vec<u8> {
    let mut bytes = common(0x8003).to_vec();
    bytes.resize(IMPORT_REQUEST_BYTES, 0);
    bytes[8..8 + alias.len()].copy_from_slice(alias.as_bytes());
    bytes
}

// These tests exercise the real encrypted CTUN path with an injected native
// socket-owner decision. They do not pretend to execute a Windows USB driver.
fn accept_kernel_peer(local: SocketAddr, peer: SocketAddr) -> Result<bool, String> {
    Ok(local.ip() == Ipv4Addr::LOCALHOST && peer.ip() == Ipv4Addr::LOCALHOST)
}
fn reject_user_peer(_: SocketAddr, _: SocketAddr) -> Result<bool, String> {
    Ok(false)
}
async fn assert_socket_closed(socket: &mut TcpStream) {
    match tokio::time::timeout(Duration::from_secs(3), socket.read(&mut [0; 1]))
        .await
        .expect("USB socket remained open")
    {
        Ok(0) | Err(_) => (),
        Ok(_) => panic!("Closed USB socket unexpectedly delivered payload"),
    }
}

#[tokio::test]
async fn windows_alias_import_rejects_stale_identity_and_revokes_idle_stream() {
    let (server, client, source, target, registry, binding) = pair().await;
    let exporter = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let exporter_address = exporter.local_addr().unwrap();
    let (_target_cancel, target_signal) = watch::channel(false);
    let target_binding = binding.clone();
    let revoke_target = target.clone();
    let target_task = tokio::spawn(async move {
        let first = target.recv().await.unwrap();
        serve_with_exporter(
            target,
            target_binding,
            first,
            UsbPolicy {
                enabled: true,
                allowed_busids: vec!["1-2".into()],
            },
            expires(),
            target_signal,
            exporter_address,
        )
        .await
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_address = listener.local_addr().unwrap();
    let (_cancel, signal) = watch::channel(false);
    let source_task = tokio::spawn(bridge_with_auth(
        source,
        binding.clone(),
        listener,
        "1-2".into(),
        LocalImporter::Kernel {
            alias: KERNEL_ALIAS.into(),
            authorize: accept_kernel_peer,
        },
        expires(),
        signal,
    ));

    // An orphaned driver's earlier generation may reconnect to a reused port.
    // It must not reach the physical exporter or consume the new CTUN grant.
    let mut stale = TcpStream::connect(bridge_address).await.unwrap();
    stale
        .write_all(&kernel_preface(STALE_KERNEL_ALIAS))
        .await
        .unwrap();
    assert_socket_closed(&mut stale).await;
    assert!(!source_task.is_finished());
    assert!(!target_task.is_finished());
    assert!(
        tokio::time::timeout(Duration::from_millis(100), exporter.accept())
            .await
            .is_err(),
        "stale local alias contacted the physical exporter"
    );

    let mut kernel = TcpStream::connect(bridge_address).await.unwrap();
    kernel
        .write_all(&kernel_preface(KERNEL_ALIAS))
        .await
        .unwrap();
    let (mut physical, _) = tokio::time::timeout(Duration::from_secs(3), exporter.accept())
        .await
        .unwrap()
        .unwrap();
    let mut request = [0; IMPORT_REQUEST_BYTES];
    physical.read_exact(&mut request).await.unwrap();
    parse_import_preface(&request, "1-2").unwrap();
    let mut physical_reply = common(3).to_vec();
    physical_reply.extend(device_record("1-2"));
    physical.write_all(&physical_reply).await.unwrap();
    let mut kernel_reply = [0; 8 + DEVICE_BYTES];
    tokio::time::timeout(Duration::from_secs(3), kernel.read_exact(&mut kernel_reply))
        .await
        .unwrap()
        .unwrap();
    check_common(&kernel_reply, 3).unwrap();
    assert_eq!(c_string(&kernel_reply[264..296]).unwrap(), KERNEL_ALIAS);
    // Only the local bus ID changes; the authenticated physical identity and
    // descriptor bytes must not be replaced by the bridge generation ID.
    assert_eq!(&kernel_reply[..264], &physical_reply[..264]);
    assert_eq!(&kernel_reply[296..], &physical_reply[296..]);
    kernel.write_all(b"kernel-to-physical").await.unwrap();
    let mut payload = [0; 18];
    tokio::time::timeout(Duration::from_secs(3), physical.read_exact(&mut payload))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&payload, b"kernel-to-physical");
    physical.write_all(b"physical-to-kernel").await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), kernel.read_exact(&mut payload))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&payload, b"physical-to-kernel");

    // Production revocation both removes authorization and closes the active
    // connection. Neither side should need another USB payload to notice.
    registry.revoke(&binding);
    revoke_target.close();
    assert_socket_closed(&mut kernel).await;
    assert_socket_closed(&mut physical).await;
    assert!(tokio::time::timeout(Duration::from_secs(3), source_task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    assert!(tokio::time::timeout(Duration::from_secs(3), target_task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    client.close(0u32.into(), b"done");
    server.close();
}

#[tokio::test]
async fn windows_non_system_peer_cannot_import_even_with_current_alias() {
    let (server, client, source, target, _, binding) = pair().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_address = listener.local_addr().unwrap();
    let (cancel, signal) = watch::channel(false);
    let source_task = tokio::spawn(bridge_with_auth(
        source,
        binding,
        listener,
        "1-2".into(),
        LocalImporter::Kernel {
            alias: KERNEL_ALIAS.into(),
            authorize: reject_user_peer,
        },
        expires(),
        signal,
    ));
    let mut user = TcpStream::connect(bridge_address).await.unwrap();
    // The same generation string is not a substitute for the OS owner check.
    let _ = user.write_all(&kernel_preface(KERNEL_ALIAS)).await;
    assert_socket_closed(&mut user).await;
    assert!(!source_task.is_finished());
    assert!(
        tokio::time::timeout(Duration::from_millis(100), target.recv())
            .await
            .is_err(),
        "non-SYSTEM socket generated a remote USB request"
    );
    cancel.send(true).unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(3), source_task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    tokio::time::timeout(Duration::from_secs(3), target.closed())
        .await
        .unwrap();
    client.close(0u32.into(), b"done");
    server.close();
}
#[tokio::test]
async fn quic_usb_scope_rejects_terminal_before_any_exporter_io() {
    let (server, client, source, target, registry, binding) = pair().await;
    let permissive = Arc::new(GrantRegistry::default());
    permissive.allow(binding.clone());
    // The server registry is independently scoped even when the peer can write Terminal.
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = identity.cert.der().clone();
    let endpoint = CtunEndpoint::bind_pinned_identity(
        cert.clone(),
        PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let other = pinned_client(cert).unwrap();
    let (a, b) = tokio::join!(
        endpoint.accept(registry),
        connect_pinned(&other, endpoint.local_addr().unwrap(), permissive)
    );
    let a = a.unwrap();
    let b = b.unwrap();
    b.send(CtunFrame {
        kind: CtunStreamKind::Terminal,
        binding,
        payload: vec![1],
    })
    .await
    .unwrap();
    assert!(a.recv().await.is_err());
    a.close();
    b.close();
    source.close();
    target.close();
    client.close(0u32.into(), b"done");
    other.close(0u32.into(), b"done");
    server.close();
    endpoint.close();
}
#[tokio::test]
async fn quic_inventory_filters_busids_and_denies_unapproved_import() {
    let (server, client, source, target, _, binding) = pair().await;
    let exporter = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = exporter.local_addr().unwrap();
    let fake = tokio::spawn(async move {
        let (mut socket, _) = exporter.accept().await.unwrap();
        let mut header = [0; 8];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(header, common(0x8005));
        let mut reply = common(5).to_vec();
        reply.extend(3u32.to_be_bytes());
        for id in ["1-1", "1-2", "1-3"] {
            reply.extend(device_record(id));
        }
        socket.write_all(&reply).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(300), exporter.accept())
                .await
                .is_err(),
            "unapproved bus must never contact exporter"
        );
    });
    let (_cancel, signal) = watch::channel(false);
    let target_binding = binding.clone();
    let task = tokio::spawn(async move {
        let first = target.recv().await.unwrap();
        serve_with_exporter(
            target,
            target_binding,
            first,
            UsbPolicy {
                enabled: true,
                allowed_busids: vec!["1-2".into()],
            },
            expires(),
            signal,
            address,
        )
        .await
    });
    let devices = list(&source, &binding).await.unwrap();
    assert_eq!(
        devices.iter().map(|d| d.busid.as_str()).collect::<Vec<_>>(),
        ["1-2"]
    );
    send(&source, &binding, Wire::Import("1-3".into()))
        .await
        .unwrap();
    assert!(
        matches!(recv(&source, &binding).await, Ok(Wire::Denied) | Err(_)),
        "unapproved import must be denied or closed"
    );
    assert!(task.await.unwrap().is_err());
    fake.await.unwrap();
    client.close(0u32.into(), b"done");
    server.close();
}
#[tokio::test]
async fn quic_usb_moves_two_mib_then_cancellation_closes_both_sockets() {
    let (server, client, source, target, _, binding) = pair().await;
    let exporter = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = exporter.local_addr().unwrap();
    let fake = tokio::spawn(async move {
        let (mut socket, _) = exporter.accept().await.unwrap();
        let mut request = [0; 40];
        socket.read_exact(&mut request).await.unwrap();
        parse_import_preface(&request, "1-2").unwrap();
        let mut reply = common(3).to_vec();
        reply.extend(device_record("1-2"));
        socket.write_all(&reply).await.unwrap();
        let mut buffer = [0; CHUNK];
        let mut transferred = 0;
        loop {
            let n = socket.read(&mut buffer).await.unwrap();
            if n == 0 {
                break;
            }
            transferred += n;
            socket.write_all(&buffer[..n]).await.unwrap();
        }
        assert_eq!(transferred, 2 * 1024 * 1024);
    });
    let (_target_cancel, target_signal) = watch::channel(false);
    let target_binding = binding.clone();
    let target_task = tokio::spawn(async move {
        let first = target.recv().await.unwrap();
        serve_with_exporter(
            target,
            target_binding,
            first,
            UsbPolicy {
                enabled: true,
                allowed_busids: vec!["1-2".into()],
            },
            expires(),
            target_signal,
            address,
        )
        .await
    });
    let helper_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let helper_address = helper_listener.local_addr().unwrap();
    let (cancel, signal) = watch::channel(false);
    let token = [7; 32];
    let source_task = tokio::spawn(bridge(
        source,
        binding,
        helper_listener,
        "1-2".into(),
        token,
        expires(),
        signal,
    ));
    let mut helper = TcpStream::connect(helper_address).await.unwrap();
    helper.write_all(&token).await.unwrap();
    helper
        .write_all(&import_preface("1-2").unwrap())
        .await
        .unwrap();
    let mut reply = [0; 320];
    helper.read_exact(&mut reply).await.unwrap();
    validate_import_reply(&reply, "1-2").unwrap();
    let bytes: Vec<u8> = (0..2 * 1024 * 1024).map(|n| (n % 251) as u8).collect();
    let mut received = vec![0; bytes.len()];
    let (mut read, mut write) = helper.into_split();
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(write.write_all(&bytes), read.read_exact(&mut received)).unwrap();
    })
    .await
    .unwrap();
    assert_eq!(received, bytes);
    cancel.send(true).unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(3), source_task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), read.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    tokio::time::timeout(Duration::from_secs(3), target_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    tokio::time::timeout(Duration::from_secs(3), fake)
        .await
        .unwrap()
        .unwrap();
    client.close(0u32.into(), b"done");
    server.close();
}

#[tokio::test]
async fn target_cancel_interrupts_backpressured_exporter_write() {
    let (server, client, source, target, _, binding) = pair().await;
    let exporter = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = exporter.local_addr().unwrap();
    let (release, released) = tokio::sync::oneshot::channel();
    let fake = tokio::spawn(async move {
        let (mut socket, _) = exporter.accept().await.unwrap();
        let mut request = [0; 40];
        socket.read_exact(&mut request).await.unwrap();
        let mut reply = common(3).to_vec();
        reply.extend(device_record("1-2"));
        socket.write_all(&reply).await.unwrap();
        // The USB/IP consumer deliberately stops reading URBs, filling every
        // bounded TCP/QUIC buffer. The cancellation must interrupt write_all.
        let _ = released.await;
        drop(socket);
    });
    let (target_cancel, target_signal) = watch::channel(false);
    let target_binding = binding.clone();
    let target_task = tokio::spawn(async move {
        let first = target.recv().await.unwrap();
        serve_with_exporter(
            target,
            target_binding,
            first,
            UsbPolicy {
                enabled: true,
                allowed_busids: vec!["1-2".into()],
            },
            expires(),
            target_signal,
            address,
        )
        .await
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let helper_address = listener.local_addr().unwrap();
    let (_cancel, signal) = watch::channel(false);
    let token = [9; 32];
    let source_task = tokio::spawn(bridge(
        source,
        binding,
        listener,
        "1-2".into(),
        token,
        expires(),
        signal,
    ));
    let mut helper = TcpStream::connect(helper_address).await.unwrap();
    helper.write_all(&token).await.unwrap();
    helper
        .write_all(&import_preface("1-2").unwrap())
        .await
        .unwrap();
    let mut reply = [0; 320];
    helper.read_exact(&mut reply).await.unwrap();
    validate_import_reply(&reply, "1-2").unwrap();
    let writer = tokio::spawn(async move {
        let chunk = [4; CHUNK];
        loop {
            if helper.write_all(&chunk).await.is_err() {
                return;
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    target_cancel.send(true).unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(3), target_task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    assert!(tokio::time::timeout(Duration::from_secs(3), source_task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    tokio::time::timeout(Duration::from_secs(3), writer)
        .await
        .unwrap()
        .unwrap();
    release.send(()).unwrap();
    fake.await.unwrap();
    client.close(0u32.into(), b"done");
    server.close();
}

#[tokio::test]
async fn revoking_exact_grant_closes_an_imported_stream() {
    let (server, client, source, target, registry, binding) = pair().await;
    let exporter = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = exporter.local_addr().unwrap();
    let fake = tokio::spawn(async move {
        let (mut socket, _) = exporter.accept().await.unwrap();
        let mut request = [0; 40];
        socket.read_exact(&mut request).await.unwrap();
        let mut reply = common(3).to_vec();
        reply.extend(device_record("1-2"));
        socket.write_all(&reply).await.unwrap();
        let mut bytes = [0; CHUNK];
        loop {
            if socket.read(&mut bytes).await.unwrap() == 0 {
                break;
            }
        }
    });
    let (_target_cancel, target_signal) = watch::channel(false);
    let target_binding = binding.clone();
    let target_task = tokio::spawn(async move {
        let first = target.recv().await.unwrap();
        serve_with_exporter(
            target,
            target_binding,
            first,
            UsbPolicy {
                enabled: true,
                allowed_busids: vec!["1-2".into()],
            },
            expires(),
            target_signal,
            address,
        )
        .await
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let helper_address = listener.local_addr().unwrap();
    let (_cancel, signal) = watch::channel(false);
    let token = [3; 32];
    let source_task = tokio::spawn(bridge(
        source,
        binding.clone(),
        listener,
        "1-2".into(),
        token,
        expires(),
        signal,
    ));
    let mut helper = TcpStream::connect(helper_address).await.unwrap();
    helper.write_all(&token).await.unwrap();
    helper
        .write_all(&import_preface("1-2").unwrap())
        .await
        .unwrap();
    let mut reply = [0; 320];
    helper.read_exact(&mut reply).await.unwrap();
    registry.revoke(&binding);
    helper.write_all(&[1, 2, 3]).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(3), source_task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    assert!(tokio::time::timeout(Duration::from_secs(3), target_task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    tokio::time::timeout(Duration::from_secs(3), fake)
        .await
        .unwrap()
        .unwrap();
    client.close(0u32.into(), b"done");
    server.close();
}

#[tokio::test]
async fn owner_disabled_policy_rejects_list_without_contacting_exporter() {
    let (server, client, source, target, _, binding) = pair().await;
    let exporter = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = exporter.local_addr().unwrap();
    send(&source, &binding, Wire::List).await.unwrap();
    let first = target.recv().await.unwrap();
    let (_cancel, signal) = watch::channel(false);
    assert!(serve_with_exporter(
        target,
        binding,
        first,
        UsbPolicy::default(),
        expires(),
        signal,
        address
    )
    .await
    .is_err());
    assert!(
        tokio::time::timeout(Duration::from_millis(150), exporter.accept())
            .await
            .is_err()
    );
    source.close();
    client.close(0u32.into(), b"done");
    server.close();
}

#[tokio::test]
async fn grant_expiry_closes_idle_import_and_helper_socket() {
    let (server, client, source, target, _, binding) = pair().await;
    let exporter = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = exporter.local_addr().unwrap();
    let fake = tokio::spawn(async move {
        let (mut socket, _) = exporter.accept().await.unwrap();
        let mut request = [0; 40];
        socket.read_exact(&mut request).await.unwrap();
        let mut reply = common(3).to_vec();
        reply.extend(device_record("1-2"));
        socket.write_all(&reply).await.unwrap();
        assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
    });
    let (_target_cancel, target_signal) = watch::channel(false);
    let target_binding = binding.clone();
    let deadline = expires() - 58;
    let target_task = tokio::spawn(async move {
        let first = target.recv().await.unwrap();
        serve_with_exporter(
            target,
            target_binding,
            first,
            UsbPolicy {
                enabled: true,
                allowed_busids: vec!["1-2".into()],
            },
            deadline,
            target_signal,
            address,
        )
        .await
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let helper_address = listener.local_addr().unwrap();
    let (_cancel, signal) = watch::channel(false);
    let token = [5; 32];
    let source_task = tokio::spawn(bridge(
        source,
        binding,
        listener,
        "1-2".into(),
        token,
        expires(),
        signal,
    ));
    let mut helper = TcpStream::connect(helper_address).await.unwrap();
    helper.write_all(&token).await.unwrap();
    helper
        .write_all(&import_preface("1-2").unwrap())
        .await
        .unwrap();
    let mut reply = [0; 320];
    helper.read_exact(&mut reply).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(3), target_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err()
        .contains("expired"));
    assert!(tokio::time::timeout(Duration::from_secs(3), source_task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    assert_eq!(helper.read(&mut [0; 1]).await.unwrap(), 0);
    fake.await.unwrap();
    client.close(0u32.into(), b"done");
    server.close();
}

#[tokio::test]
async fn list_receives_actionable_error_when_policy_disabled_or_exporter_missing() {
    let (server, client, source, target, _, binding) = pair().await;
    let unused_port = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    let (_cancel, signal) = watch::channel(false);
    let target_binding = binding.clone();
    let target_task = tokio::spawn(async move {
        let first = target.recv().await.unwrap();
        serve_with_exporter(
            target,
            target_binding,
            first,
            UsbPolicy::default(),
            expires(),
            signal,
            unused_port,
        )
        .await
    });
    let err = list(&source, &binding).await.unwrap_err();
    assert_eq!(
        err,
        "Remote USB inventory unavailable or not locally approved"
    );
    assert!(target_task.await.unwrap().is_err());
    source.close();
    client.close(0u32.into(), b"done");
    server.close();
}

#[tokio::test]
async fn list_maps_legacy_peer_close_to_actionable_inventory_error() {
    let (server, client, source, target, _, binding) = pair().await;
    let target_task = tokio::spawn(async move {
        let _first = target.recv().await.unwrap();
        target.close();
    });
    let err = list(&source, &binding).await.unwrap_err();
    assert_eq!(
        err,
        "Remote USB inventory unavailable or not locally approved"
    );
    target_task.await.unwrap();
    source.close();
    client.close(0u32.into(), b"done");
    server.close();
}

fn usbip_submit_header(seqnum: u32, direction: u32, ep: u32, tx_len: u32, setup: [u8; 8]) -> [u8; 48] {
    let mut bytes = [0_u8; 48];
    bytes[0..4].copy_from_slice(&1_u32.to_be_bytes());
    bytes[4..8].copy_from_slice(&seqnum.to_be_bytes());
    bytes[12..16].copy_from_slice(&direction.to_be_bytes());
    bytes[16..20].copy_from_slice(&ep.to_be_bytes());
    bytes[24..28].copy_from_slice(&tx_len.to_be_bytes());
    bytes[32..36].copy_from_slice(&0xFFFF_FFFF_u32.to_be_bytes());
    bytes[40..48].copy_from_slice(&setup);
    bytes
}

fn usbip_ret_header(seqnum: u32, actual_length: u32, status: i32) -> [u8; 48] {
    let mut bytes = [0_u8; 48];
    bytes[0..4].copy_from_slice(&3_u32.to_be_bytes());
    bytes[4..8].copy_from_slice(&seqnum.to_be_bytes());
    bytes[20..24].copy_from_slice(&status.to_be_bytes());
    bytes[24..28].copy_from_slice(&actual_length.to_be_bytes());
    bytes[32..36].copy_from_slice(&0xFFFF_FFFF_u32.to_be_bytes());
    bytes
}

#[tokio::test]
async fn ms_os_descriptor_0xee_guard_stalls_without_reaching_exporter_and_transitions_to_bulk() {
    let (server, client, source, target, _, binding) = pair().await;
    let exporter = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = exporter.local_addr().unwrap();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let fake = tokio::spawn(async move {
        let (mut socket, _) = exporter.accept().await.unwrap();
        let mut request = [0; 40];
        socket.read_exact(&mut request).await.unwrap();
        let mut reply = common(3).to_vec();
        reply.extend(device_record("1-2"));
        socket.write_all(&reply).await.unwrap();

        // Expect ONLY seq=3 GET_DESCRIPTOR(DEVICE), NEVER seq=9 (0x03EE)!
        let mut ep0_hdr = [0_u8; 48];
        socket.read_exact(&mut ep0_hdr).await.unwrap();
        assert_eq!(u32::from_be_bytes(ep0_hdr[4..8].try_into().unwrap()), 3);
        assert_ne!(
            &ep0_hdr[40..44],
            &[0x80, 0x06, 0xEE, 0x03],
            "exporter must not receive 0x03EE when guard is active"
        );
        let mut ep0_rep = usbip_ret_header(3, 4, 0).to_vec();
        ep0_rep.extend_from_slice(b"DESC");
        socket.write_all(&ep0_rep).await.unwrap();

        // Next bytes received by exporter must be the Bulk URB (ep=1, seq=11) + payload.
        let mut bulk_hdr = [0_u8; 48];
        socket.read_exact(&mut bulk_hdr).await.unwrap();
        assert_eq!(u32::from_be_bytes(bulk_hdr[4..8].try_into().unwrap()), 11);
        assert_eq!(u32::from_be_bytes(bulk_hdr[16..20].try_into().unwrap()), 1);
        let mut payload = [0_u8; 4];
        socket.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"BULK");
        let mut bulk_rep = usbip_ret_header(11, 4, 0).to_vec();
        bulk_rep.extend_from_slice(b"DONE");
        socket.write_all(&bulk_rep).await.unwrap();
        // 保持模拟导出器连接直到客户端完成 QUIC 流读取，避免 exporter EOF 提前触发 target connection.close()。
        let _ = released.await;
    });

    let (_target_cancel, target_signal) = watch::channel(false);
    let target_binding = binding.clone();
    let target_task = tokio::spawn(async move {
        let first = target.recv().await.unwrap();
        serve_with_exporter_opts(
            target,
            target_binding,
            first,
            UsbPolicy {
                enabled: true,
                allowed_busids: vec!["1-2".into()],
            },
            expires(),
            target_signal,
            address,
            Some(true),
        )
        .await
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let helper_address = listener.local_addr().unwrap();
    let (_cancel, signal) = watch::channel(false);
    let token = [8; 32];
    let source_task = tokio::spawn(bridge(
        source,
        binding,
        listener,
        "1-2".into(),
        token,
        expires(),
        signal,
    ));

    let mut helper = TcpStream::connect(helper_address).await.unwrap();
    helper.write_all(&token).await.unwrap();
    helper
        .write_all(&import_preface("1-2").unwrap())
        .await
        .unwrap();
    let mut import_rep = [0; 320];
    helper.read_exact(&mut import_rep).await.unwrap();

    // 1) Normal EP0 request succeeds via exporter.
    let ep0_dev = usbip_submit_header(3, 1, 0, 18, [0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x12, 0x00]);
    helper.write_all(&ep0_dev).await.unwrap();
    let mut r1 = [0_u8; 52];
    helper.read_exact(&mut r1).await.unwrap();
    assert_eq!(&r1[48..52], b"DESC");

    // 2) EP0 0x03EE is stalled immediately by the guard with -32 (-EPIPE).
    let ep0_0xee = usbip_submit_header(9, 1, 0, 18, [0x80, 0x06, 0xEE, 0x03, 0x00, 0x00, 0x12, 0x00]);
    helper.write_all(&ep0_0xee).await.unwrap();
    let mut r2 = [0_u8; 48];
    helper.read_exact(&mut r2).await.unwrap();
    assert_eq!(u32::from_be_bytes(r2[4..8].try_into().unwrap()), 9);
    assert_eq!(i32::from_be_bytes(r2[20..24].try_into().unwrap()), -32);
    assert_eq!(u32::from_be_bytes(r2[24..28].try_into().unwrap()), 0);
    assert_eq!(i32::from_be_bytes(r2[32..36].try_into().unwrap()), -1);

    // 3) Switching to Bulk ep=1 transitions cleanly into raw passthrough mode.
    let bulk_out = usbip_submit_header(11, 0, 1, 4, [0; 8]);
    helper.write_all(&bulk_out).await.unwrap();
    helper.write_all(b"BULK").await.unwrap();
    let mut r3 = [0_u8; 52];
    helper.read_exact(&mut r3).await.unwrap();
    assert_eq!(&r3[48..52], b"DONE");

    let _ = release.send(());
    drop(helper);
    fake.await.unwrap();
    source_task.await.unwrap().unwrap();
    target_task.await.unwrap().unwrap();
    client.close(0u32.into(), b"done");
    server.close();
}

#[tokio::test]
async fn ms_os_descriptor_0xee_is_forwarded_when_guard_is_disabled() {
    let (server, client, source, target, _, binding) = pair().await;
    let exporter = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = exporter.local_addr().unwrap();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let fake = tokio::spawn(async move {
        let (mut socket, _) = exporter.accept().await.unwrap();
        let mut request = [0; 40];
        socket.read_exact(&mut request).await.unwrap();
        let mut reply = common(3).to_vec();
        reply.extend(device_record("1-2"));
        socket.write_all(&reply).await.unwrap();

        let mut ep0_hdr = [0_u8; 48];
        socket.read_exact(&mut ep0_hdr).await.unwrap();
        assert_eq!(
            &ep0_hdr[40..44],
            &[0x80, 0x06, 0xEE, 0x03],
            "unblocked devices must forward MS OS descriptor probes verbatim"
        );
        let mut rep = usbip_ret_header(9, 4, 0).to_vec();
        rep.extend_from_slice(b"MSFT");
        socket.write_all(&rep).await.unwrap();
        let _ = released.await;
    });

    let (_target_cancel, target_signal) = watch::channel(false);
    let target_binding = binding.clone();
    let target_task = tokio::spawn(async move {
        let first = target.recv().await.unwrap();
        serve_with_exporter_opts(
            target,
            target_binding,
            first,
            UsbPolicy {
                enabled: true,
                allowed_busids: vec!["1-2".into()],
            },
            expires(),
            target_signal,
            address,
            Some(false),
        )
        .await
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let helper_address = listener.local_addr().unwrap();
    let (_cancel, signal) = watch::channel(false);
    let token = [9; 32];
    let source_task = tokio::spawn(bridge(
        source,
        binding,
        listener,
        "1-2".into(),
        token,
        expires(),
        signal,
    ));

    let mut helper = TcpStream::connect(helper_address).await.unwrap();
    helper.write_all(&token).await.unwrap();
    helper
        .write_all(&import_preface("1-2").unwrap())
        .await
        .unwrap();
    let mut import_rep = [0; 320];
    helper.read_exact(&mut import_rep).await.unwrap();

    let ep0_0xee = usbip_submit_header(9, 1, 0, 18, [0x80, 0x06, 0xEE, 0x03, 0x00, 0x00, 0x12, 0x00]);
    helper.write_all(&ep0_0xee).await.unwrap();
    let mut rep = [0_u8; 52];
    helper.read_exact(&mut rep).await.unwrap();
    assert_eq!(&rep[48..52], b"MSFT");

    let _ = release.send(());
    drop(helper);
    fake.await.unwrap();
    source_task.await.unwrap().unwrap();
    target_task.await.unwrap().unwrap();
    client.close(0u32.into(), b"done");
    server.close();
}

#[tokio::test]
async fn import_reports_device_busy_on_short_8byte_status_2_reply() {
    let (server, client, source, target, _, binding) = pair().await;
    let exporter = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = exporter.local_addr().unwrap();
    let fake = tokio::spawn(async move {
        let (mut socket, _) = exporter.accept().await.unwrap();
        let mut request = [0_u8; 40];
        socket.read_exact(&mut request).await.unwrap();
        // 真实 usbipd-win 在 CR_REMOVE_VETOED 时仅返回 8 字节 OP_REP_IMPORT 错误头（status=2）后立即关闭连接。
        socket
            .write_all(&[0x01, 0x11, 0x00, 0x03, 0x00, 0x00, 0x00, 0x02])
            .await
            .unwrap();
    });

    let (_target_cancel, target_signal) = watch::channel(false);
    let target_binding = binding.clone();
    let target_task = tokio::spawn(async move {
        let first = target.recv().await.unwrap();
        serve_with_backend_opts(
            target,
            target_binding,
            first,
            UsbPolicy {
                enabled: true,
                allowed_busids: vec!["1-2".into()],
            },
            expires(),
            target_signal,
            Exporter::Loopback(address),
            None,
            None,
            Some(UsbHostContext {
                session_id: "usb-lock-test-session".into(),
                requester: Some("test-pc".into()),
            }),
        )
        .await
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let helper_address = listener.local_addr().unwrap();
    let (_cancel, signal) = watch::channel(false);
    let token = [6_u8; 32];
    let source_task = tokio::spawn(bridge(
        source,
        binding,
        listener,
        "1-2".into(),
        token,
        expires(),
        signal,
    ));

    let mut helper = TcpStream::connect(helper_address).await.unwrap();
    helper.write_all(&token).await.unwrap();
    helper
        .write_all(&import_preface("1-2").unwrap())
        .await
        .unwrap();
    let src_err = source_task.await.unwrap().unwrap_err();
    assert!(
        src_err.starts_with(USB_ERROR_PREFIX),
        "expected structured USB_ERROR_JSON prefix, got: {src_err}"
    );
    let notice: UsbErrorNotice =
        serde_json::from_str(&src_err[USB_ERROR_PREFIX.len()..]).unwrap();
    assert_eq!(notice.code, "device_locked");
    assert_eq!(notice.busid.as_deref(), Some("1-2"));
    assert!(notice.host_notified);
    assert!(
        crate::connection_activity::snapshot()
            .usb_lock_alerts
            .iter()
            .any(|alert| alert.session_id == "usb-lock-test-session" && alert.busid == "1-2"),
        "host USB lock alert must be recorded for bottom-right overlay confirmation"
    );
    crate::connection_activity::dismiss_usb_lock_alert(None);
    assert_eq!(
        target_task.await.unwrap().unwrap_err(),
        "USB/IP exporter reported device busy or locked by local software"
    );
    fake.await.unwrap();
    client.close(0u32.into(), b"done");
    server.close();
}

/// 构造带真实 VID/PID/接口数量的设备导入记录，用于触发生产环境的自动 BOT 保护分支。
fn mass_storage_device_record(busid: &str) -> Vec<u8> {
    let mut record = device_record(busid);
    record[300..306].copy_from_slice(&[0x14, 0xCD, 0x12, 0x12, 0x01, 0x00]);
    record[311] = 1;
    record
}

/// 构造 31 字节 USB Mass Storage BOT `USBC` 命令块包（CBW）。
fn bot_cbw(tag: u32, dlen: u32, flags: u8, cdb: &[u8]) -> [u8; 31] {
    let mut cbw = [0_u8; 31];
    cbw[0..4].copy_from_slice(b"USBC");
    cbw[4..8].copy_from_slice(&tag.to_le_bytes());
    cbw[8..12].copy_from_slice(&dlen.to_le_bytes());
    cbw[12] = flags;
    cbw[14] = cdb.len() as u8;
    cbw[15..15 + cdb.len()].copy_from_slice(cdb);
    cbw
}

/// 构造 13 字节 USB Mass Storage BOT `USBS` 状态包（CSW）。
fn bot_csw(tag: u32, residue: u32, status: u8) -> [u8; 13] {
    let mut csw = [0_u8; 13];
    csw[0..4].copy_from_slice(b"USBS");
    csw[4..8].copy_from_slice(&tag.to_le_bytes());
    csw[8..12].copy_from_slice(&residue.to_le_bytes());
    csw[12] = status;
    csw
}

#[tokio::test]
async fn bot_guard_caches_string_descriptors_and_defers_uncached_ep0_during_cbw_csw() {
    let (server, client, source, target, _, binding) = pair().await;
    let exporter = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = exporter.local_addr().unwrap();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let (saw_cbw_tx, saw_cbw_rx) = tokio::sync::oneshot::channel::<()>();
    let (proceed_csw_tx, proceed_csw_rx) = tokio::sync::oneshot::channel::<()>();

    // Real 32-byte 14cd:1212 Mass Storage BOT configuration descriptor.
    let bot_cfg: [u8; 32] = [
        0x09, 0x02, 0x20, 0x00, 0x01, 0x01, 0x00, 0x80, 0x32, 0x09, 0x04, 0x00, 0x00, 0x02, 0x08,
        0x06, 0x50, 0x00, 0x07, 0x05, 0x81, 0x02, 0x00, 0x02, 0x00, 0x07, 0x05, 0x02, 0x02, 0x00,
        0x02, 0x00,
    ];
    let lang_desc: [u8; 4] = [0x04, 0x03, 0x09, 0x04];
    let mfg_desc: [u8; 8] = [0x08, 0x03, b'G', 0, b'e', 0, b'n', 0];

    let fake = tokio::spawn(async move {
        let (mut socket, _) = exporter.accept().await.unwrap();
        let mut request = [0_u8; 40];
        socket.read_exact(&mut request).await.unwrap();
        let mut reply = common(3).to_vec();
        reply.extend(mass_storage_device_record("1-2"));
        socket.write_all(&reply).await.unwrap();

        // 1) Initial GET_DESCRIPTOR(CONFIG) activates bot_mode and populates cache.
        let mut hdr = [0_u8; 48];
        socket.read_exact(&mut hdr).await.unwrap();
        assert_eq!(u32::from_be_bytes(hdr[4..8].try_into().unwrap()), 1);
        let mut rep = usbip_ret_header(1, bot_cfg.len() as u32, 0).to_vec();
        rep.extend_from_slice(&bot_cfg);
        socket.write_all(&rep).await.unwrap();

        // 2) Initial GET_DESCRIPTOR(STRING 0) populates cache.
        socket.read_exact(&mut hdr).await.unwrap();
        assert_eq!(u32::from_be_bytes(hdr[4..8].try_into().unwrap()), 2);
        let mut rep = usbip_ret_header(2, lang_desc.len() as u32, 0).to_vec();
        rep.extend_from_slice(&lang_desc);
        socket.write_all(&rep).await.unwrap();

        // 3) READ CAPACITY (10) CBW arrives on ep=2 OUT.
        socket.read_exact(&mut hdr).await.unwrap();
        assert_eq!(u32::from_be_bytes(hdr[4..8].try_into().unwrap()), 10);
        let mut cbw = [0_u8; 31];
        socket.read_exact(&mut cbw).await.unwrap();
        assert_eq!(&cbw[..4], b"USBC");
        socket.write_all(&usbip_ret_header(10, 31, 0)).await.unwrap();
        let _ = saw_cbw_tx.send(());

        // While client sends cached STRING 0 (seq=11) and uncached STRING 1 (seq=12),
        // exporter must NOT receive either EP0 request before CSW completes.
        let _ = proceed_csw_rx.await;

        // 4) Bulk IN data (seq=13) MUST arrive next, never an interleaved EP0 request.
        socket.read_exact(&mut hdr).await.unwrap();
        assert_eq!(
            u32::from_be_bytes(hdr[4..8].try_into().unwrap()),
            13,
            "uncached EP0 request must be deferred until after BOT CSW"
        );
        let mut data_rep = usbip_ret_header(13, 8, 0).to_vec();
        data_rep.extend_from_slice(&[0x07, 0x47, 0xAF, 0xFF, 0x00, 0x00, 0x02, 0x00]);
        socket.write_all(&data_rep).await.unwrap();

        // 5) Bulk IN CSW (seq=14).
        socket.read_exact(&mut hdr).await.unwrap();
        assert_eq!(u32::from_be_bytes(hdr[4..8].try_into().unwrap()), 14);
        let mut csw_rep = usbip_ret_header(14, 13, 0).to_vec();
        csw_rep.extend_from_slice(&bot_csw(0x1667_3A80, 0, 0));
        socket.write_all(&csw_rep).await.unwrap();

        // 6) Only AFTER CSW finishes does the deferred GET_DESCRIPTOR(STRING 1) (seq=12) arrive.
        socket.read_exact(&mut hdr).await.unwrap();
        assert_eq!(u32::from_be_bytes(hdr[4..8].try_into().unwrap()), 12);
        let mut mfg_rep = usbip_ret_header(12, mfg_desc.len() as u32, 0).to_vec();
        mfg_rep.extend_from_slice(&mfg_desc);
        socket.write_all(&mfg_rep).await.unwrap();

        let _ = released.await;
    });

    let (_target_cancel, target_signal) = watch::channel(false);
    let target_binding = binding.clone();
    let target_task = tokio::spawn(async move {
        let first = target.recv().await.unwrap();
        serve_with_exporter(
            target,
            target_binding,
            first,
            UsbPolicy {
                enabled: true,
                allowed_busids: vec!["1-2".into()],
            },
            expires(),
            target_signal,
            address,
        )
        .await
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let helper_address = listener.local_addr().unwrap();
    let (_cancel, signal) = watch::channel(false);
    let token = [9_u8; 32];
    let source_task = tokio::spawn(bridge(
        source,
        binding,
        listener,
        "1-2".into(),
        token,
        expires(),
        signal,
    ));

    let mut helper = TcpStream::connect(helper_address).await.unwrap();
    helper.write_all(&token).await.unwrap();
    helper
        .write_all(&import_preface("1-2").unwrap())
        .await
        .unwrap();
    let mut import_rep = [0_u8; 320];
    helper.read_exact(&mut import_rep).await.unwrap();

    // Prime config descriptor (0x0200) and STRING 0 (0x0300).
    helper
        .write_all(&usbip_submit_header(
            1,
            1,
            0,
            255,
            [0x80, 0x06, 0x00, 0x02, 0x00, 0x00, 0xFF, 0x00],
        ))
        .await
        .unwrap();
    let mut cfg_rep = vec![0_u8; 48 + bot_cfg.len()];
    helper.read_exact(&mut cfg_rep).await.unwrap();
    assert_eq!(&cfg_rep[48..], &bot_cfg);

    helper
        .write_all(&usbip_submit_header(
            2,
            1,
            0,
            255,
            [0x80, 0x06, 0x00, 0x03, 0x00, 0x00, 0xFF, 0x00],
        ))
        .await
        .unwrap();
    let mut lang_rep = vec![0_u8; 48 + lang_desc.len()];
    helper.read_exact(&mut lang_rep).await.unwrap();
    assert_eq!(&lang_rep[48..], &lang_desc);

    // Send READ CAPACITY (10) CBW (seq=10).
    helper
        .write_all(&usbip_submit_header(10, 0, 2, 31, [0; 8]))
        .await
        .unwrap();
    helper
        .write_all(&bot_cbw(0x1667_3A80, 8, 0x80, &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0]))
        .await
        .unwrap();
    let mut cbw_ack = [0_u8; 48];
    helper.read_exact(&mut cbw_ack).await.unwrap();
    assert_eq!(u32::from_be_bytes(cbw_ack[4..8].try_into().unwrap()), 10);
    saw_cbw_rx.await.unwrap();

    // Interleave cached STRING 0 (seq=11) -> answered immediately from local cache.
    helper
        .write_all(&usbip_submit_header(
            11,
            1,
            0,
            255,
            [0x80, 0x06, 0x00, 0x03, 0x00, 0x00, 0xFF, 0x00],
        ))
        .await
        .unwrap();
    let mut cached_rep = vec![0_u8; 48 + lang_desc.len()];
    tokio::time::timeout(Duration::from_secs(2), helper.read_exact(&mut cached_rep))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u32::from_be_bytes(cached_rep[4..8].try_into().unwrap()), 11);
    assert_eq!(&cached_rep[48..], &lang_desc);

    // Interleave uncached STRING 1 (seq=12) -> must be held until CSW completes.
    helper
        .write_all(&usbip_submit_header(
            12,
            1,
            0,
            255,
            [0x80, 0x06, 0x01, 0x03, 0x09, 0x04, 0xFF, 0x00],
        ))
        .await
        .unwrap();
    // Brief yield so any buggy immediate forwarding would reach the exporter before seq=13.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = proceed_csw_tx.send(());

    // Complete Bulk IN Data (seq=13) and CSW (seq=14).
    helper
        .write_all(&usbip_submit_header(13, 1, 1, 8, [0; 8]))
        .await
        .unwrap();
    helper
        .write_all(&usbip_submit_header(14, 1, 1, 512, [0; 8]))
        .await
        .unwrap();

    let mut data_ack = [0_u8; 56];
    helper.read_exact(&mut data_ack).await.unwrap();
    assert_eq!(u32::from_be_bytes(data_ack[4..8].try_into().unwrap()), 13);
    assert_eq!(&data_ack[48..56], &[0x07, 0x47, 0xAF, 0xFF, 0x00, 0x00, 0x02, 0x00]);

    let mut csw_ack = [0_u8; 61];
    helper.read_exact(&mut csw_ack).await.unwrap();
    assert_eq!(u32::from_be_bytes(csw_ack[4..8].try_into().unwrap()), 14);
    assert_eq!(&csw_ack[48..61], &bot_csw(0x1667_3A80, 0, 0));

    // Deferred STRING 1 (seq=12) now completes cleanly after CSW.
    let mut mfg_ack = vec![0_u8; 48 + mfg_desc.len()];
    tokio::time::timeout(Duration::from_secs(2), helper.read_exact(&mut mfg_ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u32::from_be_bytes(mfg_ack[4..8].try_into().unwrap()), 12);
    assert_eq!(&mfg_ack[48..], &mfg_desc);

    let _ = release.send(());
    drop(helper);
    fake.await.unwrap();
    source_task.await.unwrap().unwrap();
    target_task.await.unwrap().unwrap();
    client.close(0u32.into(), b"done");
    server.close();
}

#[tokio::test]
async fn bot_guard_defers_cbw_while_ep0_inflight_and_handles_unlink_and_large_bulk_stream() {
    let (server, client, source, target, _, binding) = pair().await;
    let exporter = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = exporter.local_addr().unwrap();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let (saw_ep0_tx, saw_ep0_rx) = tokio::sync::oneshot::channel::<()>();
    let (reply_ep0_tx, reply_ep0_rx) = tokio::sync::oneshot::channel::<()>();

    let bot_cfg: [u8; 32] = [
        0x09, 0x02, 0x20, 0x00, 0x01, 0x01, 0x00, 0x80, 0x32, 0x09, 0x04, 0x00, 0x00, 0x02, 0x08,
        0x06, 0x50, 0x00, 0x07, 0x05, 0x81, 0x02, 0x00, 0x02, 0x00, 0x07, 0x05, 0x02, 0x02, 0x00,
        0x02, 0x00,
    ];
    let large_payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
    let expected_payload = large_payload.clone();

    let fake = tokio::spawn(async move {
        let (mut socket, _) = exporter.accept().await.unwrap();
        let mut request = [0_u8; 40];
        socket.read_exact(&mut request).await.unwrap();
        let mut reply = common(3).to_vec();
        reply.extend(mass_storage_device_record("1-2"));
        socket.write_all(&reply).await.unwrap();

        // 1) Activate bot_mode via CONFIG descriptor.
        let mut hdr = [0_u8; 48];
        socket.read_exact(&mut hdr).await.unwrap();
        let mut cfg_rep = usbip_ret_header(1, bot_cfg.len() as u32, 0).to_vec();
        cfg_rep.extend_from_slice(&bot_cfg);
        socket.write_all(&cfg_rep).await.unwrap();

        // 2) Receive uncached STRING 2 (seq=20) and pause before replying.
        socket.read_exact(&mut hdr).await.unwrap();
        assert_eq!(u32::from_be_bytes(hdr[4..8].try_into().unwrap()), 20);
        let _ = saw_ep0_tx.send(());
        reply_ep0_rx.await.unwrap();
        let mut s2_rep = usbip_ret_header(20, 4, 0).to_vec();
        s2_rep.extend_from_slice(&[0x04, 0x03, b'O', 0]);
        socket.write_all(&s2_rep).await.unwrap();

        // 3) Only AFTER EP0 completes does deferred CBW (seq=21) reach exporter.
        socket.read_exact(&mut hdr).await.unwrap();
        assert_eq!(u32::from_be_bytes(hdr[4..8].try_into().unwrap()), 21);
        let mut cbw = [0_u8; 31];
        socket.read_exact(&mut cbw).await.unwrap();
        assert_eq!(&cbw[..4], b"USBC");
        socket.write_all(&usbip_ret_header(21, 31, 0)).await.unwrap();

        // seq=22 (deferred EP0) was unlinked locally and must never reach exporter.
        // 4) Large 128 KiB Bulk IN transfer (seq=23) streams intact across CHUNK boundaries.
        socket.read_exact(&mut hdr).await.unwrap();
        assert_eq!(u32::from_be_bytes(hdr[4..8].try_into().unwrap()), 23);
        let mut bulk_rep = usbip_ret_header(23, large_payload.len() as u32, 0).to_vec();
        bulk_rep.extend_from_slice(&large_payload);
        socket.write_all(&bulk_rep).await.unwrap();

        // 5) CSW (seq=25).
        socket.read_exact(&mut hdr).await.unwrap();
        assert_eq!(u32::from_be_bytes(hdr[4..8].try_into().unwrap()), 25);
        let mut csw_rep = usbip_ret_header(25, 13, 0).to_vec();
        csw_rep.extend_from_slice(&bot_csw(0x2233_4455, 0, 0));
        socket.write_all(&csw_rep).await.unwrap();

        let _ = released.await;
    });

    let (_target_cancel, target_signal) = watch::channel(false);
    let target_binding = binding.clone();
    let target_task = tokio::spawn(async move {
        let first = target.recv().await.unwrap();
        serve_with_exporter(
            target,
            target_binding,
            first,
            UsbPolicy {
                enabled: true,
                allowed_busids: vec!["1-2".into()],
            },
            expires(),
            target_signal,
            address,
        )
        .await
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let helper_address = listener.local_addr().unwrap();
    let (_cancel, signal) = watch::channel(false);
    let token = [10_u8; 32];
    let source_task = tokio::spawn(bridge(
        source,
        binding,
        listener,
        "1-2".into(),
        token,
        expires(),
        signal,
    ));

    let mut helper = TcpStream::connect(helper_address).await.unwrap();
    helper.write_all(&token).await.unwrap();
    helper
        .write_all(&import_preface("1-2").unwrap())
        .await
        .unwrap();
    let mut import_rep = [0_u8; 320];
    helper.read_exact(&mut import_rep).await.unwrap();

    // Activate bot_mode.
    helper
        .write_all(&usbip_submit_header(
            1,
            1,
            0,
            255,
            [0x80, 0x06, 0x00, 0x02, 0x00, 0x00, 0xFF, 0x00],
        ))
        .await
        .unwrap();
    let mut cfg_rep = vec![0_u8; 48 + bot_cfg.len()];
    helper.read_exact(&mut cfg_rep).await.unwrap();

    // Send uncached STRING 2 (seq=20) and wait until exporter holds it in flight.
    helper
        .write_all(&usbip_submit_header(
            20,
            1,
            0,
            255,
            [0x80, 0x06, 0x02, 0x03, 0x09, 0x04, 0xFF, 0x00],
        ))
        .await
        .unwrap();
    saw_ep0_rx.await.unwrap();

    // Queue a CBW (seq=21) while EP0 seq=20 is still in flight -> must be deferred.
    helper
        .write_all(&usbip_submit_header(21, 0, 2, 31, [0; 8]))
        .await
        .unwrap();
    helper
        .write_all(&bot_cbw(
            0x2233_4455,
            expected_payload.len() as u32,
            0x80,
            &[0x28, 0, 0, 0, 0, 0, 0, 0x01, 0, 0],
        ))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = reply_ep0_tx.send(());

    let mut s2_ack = [0_u8; 52];
    helper.read_exact(&mut s2_ack).await.unwrap();
    assert_eq!(u32::from_be_bytes(s2_ack[4..8].try_into().unwrap()), 20);

    let mut cbw_ack = [0_u8; 48];
    helper.read_exact(&mut cbw_ack).await.unwrap();
    assert_eq!(u32::from_be_bytes(cbw_ack[4..8].try_into().unwrap()), 21);

    // Queue uncached STRING 3 (seq=22) during active CBW, then immediately UNLINK it (seq=24).
    helper
        .write_all(&usbip_submit_header(
            22,
            1,
            0,
            255,
            [0x80, 0x06, 0x03, 0x03, 0x09, 0x04, 0xFF, 0x00],
        ))
        .await
        .unwrap();
    let mut unlink = [0_u8; 48];
    unlink[0..4].copy_from_slice(&2_u32.to_be_bytes());
    unlink[4..8].copy_from_slice(&24_u32.to_be_bytes());
    unlink[20..24].copy_from_slice(&22_u32.to_be_bytes());
    helper.write_all(&unlink).await.unwrap();

    let mut unlink_ack = [0_u8; 48];
    tokio::time::timeout(Duration::from_secs(2), helper.read_exact(&mut unlink_ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u32::from_be_bytes(unlink_ack[0..4].try_into().unwrap()), 4);
    assert_eq!(u32::from_be_bytes(unlink_ack[4..8].try_into().unwrap()), 24);
    assert_eq!(i32::from_be_bytes(unlink_ack[20..24].try_into().unwrap()), -104);

    // Stream 128 KiB Bulk IN read (seq=23) and CSW (seq=25).
    helper
        .write_all(&usbip_submit_header(23, 1, 1, expected_payload.len() as u32, [0; 8]))
        .await
        .unwrap();
    let mut bulk_ack = vec![0_u8; 48 + expected_payload.len()];
    tokio::time::timeout(Duration::from_secs(5), helper.read_exact(&mut bulk_ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u32::from_be_bytes(bulk_ack[4..8].try_into().unwrap()), 23);
    assert_eq!(&bulk_ack[48..], expected_payload.as_slice());

    helper
        .write_all(&usbip_submit_header(25, 1, 1, 512, [0; 8]))
        .await
        .unwrap();
    let mut csw_ack = [0_u8; 61];
    helper.read_exact(&mut csw_ack).await.unwrap();
    assert_eq!(u32::from_be_bytes(csw_ack[4..8].try_into().unwrap()), 25);
    assert_eq!(&csw_ack[48..61], &bot_csw(0x2233_4455, 0, 0));

    let _ = release.send(());
    drop(helper);
    fake.await.unwrap();
    source_task.await.unwrap().unwrap();
    target_task.await.unwrap().unwrap();
    client.close(0u32.into(), b"done");
    server.close();
}
