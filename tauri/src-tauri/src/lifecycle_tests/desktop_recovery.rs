use super::*;
use crate::ctun::{
    CtunConnection, CtunEndpoint, CtunFrame, CtunStreamKind, GrantBinding, GrantRegistry,
};

async fn desktop_pair() -> (CtunEndpoint, RemoteCtunConnection, CtunConnection) {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = identity.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let server =
        CtunEndpoint::bind_pinned_identity(cert.clone(), key, "127.0.0.1:0".parse().unwrap())
            .unwrap();
    let mut material = endpoint_material();
    material.capability = "device.connect".into();
    material.nonce = "0123456789abcdef".into();
    material.addresses = vec![server.local_addr().unwrap()];
    material.certificate_der = cert.to_vec();
    let binding = GrantBinding {
        session_grant_id: format!("direct:{}", material.direct_session_id),
        access_grant_id: material.access_grant_id.clone(),
        nonce: material.nonce.clone(),
    };
    let registry = Arc::new(GrantRegistry::default());
    registry.allow(binding.clone());
    let (peer, client) = tokio::join!(
        server.accept(registry),
        rendezvous_ctun::connect_discovered_direct(material.clone())
    );
    let (session, connection) = client.unwrap();
    let entry = RemoteCtunConnection {
        owner_window: "desktop".into(),
        connection,
        request_lock: Arc::new(tokio::sync::Mutex::new(())),
        input_lock: Arc::new(tokio::sync::Mutex::new(0)),
        binding,
        capability: material.capability.clone(),
        expires_at: session.expires_at,
        session,
        material,
        turn_credentials: None,
        temporary_credential: None,
        connection_generation: 0,
        forward_hub: Arc::new(tokio::sync::Mutex::new(None)),
    };
    (server, entry, peer.unwrap())
}

#[tokio::test]
async fn rotating_advertisement_preserves_traffic_between_heartbeats() {
    let (_server, entry, peer) = desktop_pair().await;
    let mut next = entry.material.clone();
    next.addresses = vec!["127.0.0.1:4001".parse().unwrap()];
    assert!(endpoint_material_changed(&entry.material, &next));
    let first_id = entry.connection.stable_id();
    for _ in 0..12 {
        let before = entry.connection.peer_progress();
        assert!(!entry.keep_current_path(before));
        peer.send(CtunFrame {
            kind: CtunStreamKind::Media,
            binding: entry.binding.clone(),
            payload: vec![42],
        })
        .await
        .unwrap();
        let received = entry.connection.recv_bound(&entry.binding).await.unwrap();
        assert_eq!(received.payload, vec![42]);
        assert!(entry.request_lock.try_lock().is_ok());
        assert!(entry.keep_current_path(before));
        assert_eq!(entry.connection.stable_id(), first_id);
    }
}

#[tokio::test]
async fn late_device_poll_retries_only_on_repaired_path() {
    let (server, entry, peer) = desktop_pair().await;
    let state = RemoteCtunState::default();
    let material = entry.material.clone();
    let old = entry.connection.clone();
    let rpc = entry.request_lock.clone();
    state.0.lock().unwrap().insert("desktop".into(), entry);
    let poll = remote_device_info("desktop", &state);
    let repair = async {
        let request = peer.recv().await.unwrap();
        assert_eq!(request.payload, b"device-info-v1");
        old.close();
        let registry = Arc::new(GrantRegistry::default());
        registry.allow(request.binding.clone());
        let (receiver, next) = tokio::join!(
            server.accept(registry),
            rendezvous_ctun::connect_discovered_direct(material)
        );
        let new_peer = receiver.unwrap();
        let (session, connection) = next.unwrap();
        let guard = rpc.lock().await;
        {
            let mut entries = state.0.lock().unwrap();
            let entry = entries.get_mut("desktop").unwrap();
            entry.session.revoke();
            entry.connection = connection;
            entry.session = session;
            entry.connection_generation += 1;
        }
        drop(guard);
        let mut retry = new_peer.recv_bound(&request.binding).await.unwrap();
        assert_eq!(retry.payload, b"device-info-v1");
        retry.payload = br#"{"name":"recovered"}"#.to_vec();
        new_peer.send(retry).await.unwrap();
        new_peer
    };
    let (result, _peer) =
        tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(poll, repair) })
            .await
            .unwrap();
    assert_eq!(result.unwrap()["name"], "recovered");
}

#[tokio::test]
async fn explicit_close_or_revocation_ends_recovery() {
    for revoke in [false, true] {
        let (_server, entry, peer) = desktop_pair().await;
        let state = RemoteCtunState::default();
        let old = entry.connection.clone();
        let rpc = entry.request_lock.clone();
        state.0.lock().unwrap().insert("desktop".into(), entry);
        let close = async {
            peer.recv().await.unwrap();
            old.close();
            let _guard = rpc.lock().await;
            let mut entries = state.0.lock().unwrap();
            if revoke {
                entries["desktop"].session.revoke();
            } else {
                entries.remove("desktop");
            }
        };
        let (result, _) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(remote_device_info("desktop", &state), close)
        })
        .await
        .unwrap();
        assert_eq!(
            result.unwrap_err(),
            if revoke {
                "Device connection authorization revoked"
            } else {
                "Connection is closed"
            }
        );
    }
}
