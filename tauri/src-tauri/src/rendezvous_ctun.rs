//! Desktop orchestration at the control-plane/CTUN boundary.
//!
//! Direct QUIC candidates are connected only with the peer certificate received
//! from an authenticated device enrollment record.
use crate::{
    control_plane_client::DirectEndpointMaterial,
    ctun::{
        self, CtunConnection, CtunError, CtunStreamKind, GrantAuthorizer, GrantBinding,
        GrantRegistry,
    },
};
use futures_util::{stream::FuturesUnordered, StreamExt};
use rustls::pki_types::CertificateDer;
use serde::Serialize;
use std::{net::SocketAddr, sync::Arc, time::Duration};

/// Direct LAN/STUN candidates get a short head start before launching the
/// opaque relay in parallel (Happy Eyeballs), avoiding an 8-second stall on
/// unreachable private LAN addresses when peers are on different networks.
const DIRECT_HEAD_START: Duration = Duration::from_millis(250);
const RELAY_UDP_FALLBACK_TIMEOUT: Duration = Duration::from_millis(3500);

#[derive(Debug, thiserror::Error)]
pub enum RendezvousCtunError {
    #[error("direct endpoint material is invalid or expired")]
    InvalidEndpoint,
    #[error(transparent)]
    Ctun(#[from] CtunError),
}

/// Pinned identity is supplied only by a verified device enrollment/control
/// path. It is never inferred from a caller-provided address.
pub struct PinnedPeer {
    pub certificate: CertificateDer<'static>,
    pub address: SocketAddr,
}

#[derive(Clone, Debug, Serialize)]
pub struct PathAttempt {
    pub transport: &'static str,
    pub candidate_index: Option<usize>,
    pub outcome: &'static str,
}

pub struct RendezvousCtunSession {
    pub binding: GrantBinding,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub transport: &'static str,
    pub path_attempts: Vec<PathAttempt>,
    registry: Arc<GrantRegistry>,
    /// 保留发起端中继底层套接字引用，用于支持不断线原地续期 Initiator 中继能力令牌。
    relay_socket: Option<Arc<aixnn_node::opaque_relay::OpaqueRelaySocket>>,
}
impl RendezvousCtunSession {
    pub fn revoke(&self) {
        self.registry.revoke(&self.binding);
        // 撤销会话时同步关闭中继套接字以停止后台保活协程。
        if let Some(socket) = &self.relay_socket {
            socket.close();
        }
    }
    pub fn is_active(&self) -> bool {
        self.registry
            .authorize(&self.binding, CtunStreamKind::Control)
            .is_ok()
            && self.expires_at > chrono::Utc::now()
    }
    /// 返回当前会话是否通过 OpaqueRelay 中继传输。
    pub fn is_relay_backed(&self) -> bool {
        self.relay_socket.is_some()
    }
    /// 返回中继套接字当前健康状态（直连/TURN 会话恒为 true）。
    pub fn is_relay_healthy(&self) -> bool {
        self.relay_socket
            .as_ref()
            .is_none_or(|socket| socket.is_healthy())
    }
    /// 返回当前绑定的中继路由名，用于向控制平面请求该路由的原地续期令牌。
    pub fn active_relay_route(&self) -> Option<String> {
        self.relay_socket
            .as_ref()
            .map(|socket| socket.route().to_owned())
    }
    /// 当中继健康检查失效或 Initiator 令牌剩余寿命 <= 150 秒时返回 true。
    /// 阈值设为 150s（目标端提前于 <= 180s 续期），保证目标端先刷新 relay_assignments 后再由发起端续期。
    pub fn relay_needs_renewal(&self) -> bool {
        self.relay_socket.as_ref().is_some_and(|socket| {
            !socket.is_healthy()
                || socket
                    .token_remaining()
                    .is_some_and(|rem| rem <= Duration::from_secs(150))
        })
    }
    /// 克隆底层中继套接字句柄，使调用方无需跨异步 await 持有外层会话锁。
    pub fn relay_socket(&self) -> Option<Arc<aixnn_node::opaque_relay::OpaqueRelaySocket>> {
        self.relay_socket.clone()
    }
    /// 在不断开现有 QUIC 连接的前提下，原地安装新签名的 Initiator 中继令牌。
    pub async fn renew_relay(&self, registration: &str) -> Result<(), String> {
        let Some(socket) = &self.relay_socket else {
            return Ok(());
        };
        socket
            .register_with_fallback(registration)
            .await
            .map_err(|error| error.to_string())
    }
}

fn stream_scope(capability: &str) -> Option<&'static [CtunStreamKind]> {
    Some(match capability {
        "device.connect" => &[
            CtunStreamKind::TcpForward,
            CtunStreamKind::Usb,
            CtunStreamKind::NetworkProxy,
            CtunStreamKind::Control,
            CtunStreamKind::Terminal,
            CtunStreamKind::Sftp,
            CtunStreamKind::Media,
            CtunStreamKind::DesktopInput,
            CtunStreamKind::Clipboard,
        ],
        "ssh.terminal" => &[CtunStreamKind::Control, CtunStreamKind::Terminal],
        "sftp.read" | "sftp.write" => &[CtunStreamKind::Control, CtunStreamKind::Sftp],
        "port.forward" => &[CtunStreamKind::Control, CtunStreamKind::TcpForward],
        "network.proxy" => &[CtunStreamKind::Control, CtunStreamKind::NetworkProxy],
        "usb.control" => &[CtunStreamKind::Control, CtunStreamKind::Usb],
        "screen.share" => &[CtunStreamKind::Control, CtunStreamKind::Media],
        "desktop.control" => &[
            CtunStreamKind::Control,
            CtunStreamKind::Media,
            CtunStreamKind::DesktopInput,
        ],
        "clipboard.read" | "clipboard.write" => {
            &[CtunStreamKind::Control, CtunStreamKind::Clipboard]
        }
        _ => return None,
    })
}

/// Builds a pinned direct CTUN connection after the control plane consumes the
/// exact single-use session grant. The binding contains only the local direct
/// endpoint identity and the access-grant/nonce semantic tuple.
#[cfg(test)]
async fn connect_direct_pinned(
    material: DirectEndpointMaterial,
    peer: PinnedPeer,
) -> Result<(RendezvousCtunSession, CtunConnection), RendezvousCtunError> {
    if material.expires_at <= chrono::Utc::now() || material.nonce.len() < 16 {
        return Err(RendezvousCtunError::InvalidEndpoint);
    }
    let scope = stream_scope(&material.capability).ok_or(RendezvousCtunError::InvalidEndpoint)?;
    let binding = GrantBinding {
        // The server-issued direct session identity is domain-separated from
        // HTTP bearers and is shared verbatim with the target's WSS offer.
        // A candidate address is routing metadata, not a grant identity.
        session_grant_id: format!("direct:{}", material.direct_session_id),
        access_grant_id: material.access_grant_id,
        nonce: material.nonce,
    };
    let registry = Arc::new(GrantRegistry::default());
    registry.allow_scoped(binding.clone(), scope);
    let client = ctun::pinned_client_for(peer.certificate, peer.address)?;
    let connection = ctun::connect_pinned(&client, peer.address, registry.clone()).await?;
    Ok((
        RendezvousCtunSession {
            binding,
            expires_at: material.expires_at,
            transport: "direct_pinned",
            path_attempts: vec![PathAttempt {
                transport: "direct_pinned",
                candidate_index: Some(0),
                outcome: "connected",
            }],
            registry,
            relay_socket: None,
        },
        connection,
    ))
}

/// Uses only the device-authenticated discovery material returned by the
/// control plane. There is deliberately no Tauri argument for candidates or
/// certificates.
pub(crate) async fn connect_discovered_direct(
    material: DirectEndpointMaterial,
) -> Result<(RendezvousCtunSession, CtunConnection), RendezvousCtunError> {
    connect_discovered_direct_with_progress(material, |_| {}).await
}

/// 建链并按真实协商阶段向外回调进度标识（`dialing_direct` / `negotiating_relay` / `negotiating_relay_wss`），
/// 供前端连接页准确反映当前直连探测、中继竞速与回退状态。
pub(crate) async fn connect_discovered_direct_with_progress<F>(
    material: DirectEndpointMaterial,
    mut on_stage: F,
) -> Result<(RendezvousCtunSession, CtunConnection), RendezvousCtunError>
where
    F: FnMut(&'static str),
{
    on_stage("dialing_direct");
    let Some(relay) = material.relay.clone() else {
        let (result, attempts) = nominate_direct_candidate(material).await;
        return result.map(|(mut session, connection)| {
            session.path_attempts = attempts;
            (session, connection)
        });
    };

    let direct_fut = nominate_direct_candidate(material.clone());
    tokio::pin!(direct_fut);

    let mut direct_failed_attempts = None;

    tokio::select! {
        outcome = &mut direct_fut => {
            if let (Ok((mut session, connection)), attempts) = outcome {
                session.path_attempts = attempts;
                return Ok((session, connection));
            } else {
                direct_failed_attempts = Some(outcome.1);
            }
        }
        _ = tokio::time::sleep(DIRECT_HEAD_START) => {}
    }

    on_stage("negotiating_relay");
    let relay_fut = connect_relay_pinned_with_progress(material, &relay, &mut on_stage);
    tokio::pin!(relay_fut);

    if let Some(mut attempts) = direct_failed_attempts {
        return match relay_fut.await {
            Ok((mut session, connection)) => {
                attempts.append(&mut session.path_attempts);
                session.path_attempts = attempts;
                Ok((session, connection))
            }
            Err(relay_error) => Err(relay_error),
        };
    }

    // Both direct and relay paths are in flight; nominate whichever completes first.
    tokio::select! {
        direct_outcome = &mut direct_fut => {
            match direct_outcome {
                (Ok((mut session, connection)), attempts) => {
                    session.path_attempts = attempts;
                    Ok((session, connection))
                }
                (Err(_direct_error), mut attempts) => {
                    match relay_fut.await {
                        Ok((mut session, connection)) => {
                            attempts.append(&mut session.path_attempts);
                            session.path_attempts = attempts;
                            Ok((session, connection))
                        }
                        Err(relay_error) => Err(relay_error),
                    }
                }
            }
        }
        relay_outcome = &mut relay_fut => {
            match relay_outcome {
                Ok((mut session, connection)) => {
                    let mut attempts = vec![PathAttempt {
                        transport: "direct_pinned",
                        candidate_index: None,
                        outcome: "superseded_by_relay",
                    }];
                    attempts.append(&mut session.path_attempts);
                    session.path_attempts = attempts;
                    Ok((session, connection))
                }
                Err(relay_error) => {
                    match direct_fut.await {
                        (Ok((mut session, connection)), attempts) => {
                            session.path_attempts = attempts;
                            Ok((session, connection))
                        }
                        (Err(_direct_error), _attempts) => Err(relay_error),
                    }
                }
            }
        }
    }
}

/// Performs the candidate-pair checks as concurrent pinned QUIC handshakes.
/// The first successful pair is the nomination; dropping the remaining
/// futures cancels their handshakes before they can become session paths.
async fn nominate_direct_candidate(
    material: DirectEndpointMaterial,
) -> (
    Result<(RendezvousCtunSession, CtunConnection), RendezvousCtunError>,
    Vec<PathAttempt>,
) {
    if material.expires_at <= chrono::Utc::now() || material.nonce.len() < 16 {
        return (Err(RendezvousCtunError::InvalidEndpoint), Vec::new());
    }
    let scope = match stream_scope(&material.capability) {
        Some(scope) => scope,
        None => return (Err(RendezvousCtunError::InvalidEndpoint), Vec::new()),
    };
    let binding = GrantBinding {
        session_grant_id: format!("direct:{}", material.direct_session_id),
        access_grant_id: material.access_grant_id.clone(),
        nonce: material.nonce.clone(),
    };
    let registry = Arc::new(GrantRegistry::default());
    registry.allow_scoped(binding.clone(), scope);
    let mut candidates = material
        .addresses
        .iter()
        .copied()
        .enumerate()
        .collect::<Vec<_>>();
    candidates.sort_by_key(|(_, address)| std::cmp::Reverse(candidate_priority(*address)));
    let mut checks = FuturesUnordered::new();
    let mut attempts = Vec::new();
    for (candidate_index, address) in candidates {
        let certificate = CertificateDer::from(material.certificate_der.clone());
        let client = match ctun::pinned_client_for(certificate, address) {
            Ok(client) => client,
            Err(error) => {
                attempts.push(PathAttempt {
                    transport: "direct_pinned",
                    candidate_index: Some(candidate_index),
                    outcome: "invalid_client",
                });
                return (Err(error.into()), attempts);
            }
        };
        let registry = registry.clone();
        checks.push(async move {
            let result = ctun::connect_pinned(&client, address, registry).await;
            (candidate_index, result)
        });
    }
    let mut last_error = None;
    while let Some((candidate_index, result)) = checks.next().await {
        match result {
            Ok(connection) => {
                attempts.push(PathAttempt {
                    transport: "direct_pinned",
                    candidate_index: Some(candidate_index),
                    outcome: "nominated",
                });
                return (
                    Ok((
                        RendezvousCtunSession {
                            binding,
                            expires_at: material.expires_at,
                            transport: "direct_pinned",
                            path_attempts: attempts.clone(),
                            registry,
                            relay_socket: None,
                        },
                        connection,
                    )),
                    attempts,
                );
            }
            Err(error) => {
                attempts.push(PathAttempt {
                    transport: "direct_pinned",
                    candidate_index: Some(candidate_index),
                    outcome: direct_attempt_outcome(&error),
                });
                last_error = Some(error.into());
            }
        }
    }
    (
        Err(last_error.unwrap_or(RendezvousCtunError::InvalidEndpoint)),
        attempts,
    )
}

fn direct_attempt_outcome(error: &CtunError) -> &'static str {
    match error {
        CtunError::ConnectTimeout => "timeout",
        CtunError::GrantDenied => "grant_denied",
        CtunError::Certificate(_) => "certificate_error",
        _ => "failed",
    }
}

fn candidate_priority(address: SocketAddr) -> u32 {
    match address.ip() {
        std::net::IpAddr::V4(ip) if ip.is_loopback() => 400,
        std::net::IpAddr::V6(ip) if ip.is_loopback() => 390,
        std::net::IpAddr::V4(ip) if ip.is_private() => 300,
        std::net::IpAddr::V6(ip) if (ip.segments()[0] & 0xfe00) == 0xfc00 => 290,
        std::net::IpAddr::V4(ip) if ip.is_link_local() => 200,
        std::net::IpAddr::V6(ip) if (ip.segments()[0] & 0xffc0) == 0xfe80 => 190,
        _ => 100,
    }
}

async fn connect_relay_pinned_with_progress<F>(
    material: DirectEndpointMaterial,
    relay: &crate::control_plane_client::RelayEndpointMaterial,
    on_stage: &mut F,
) -> Result<(RendezvousCtunSession, CtunConnection), RendezvousCtunError>
where
    F: FnMut(&'static str),
{
    if material.expires_at <= chrono::Utc::now() || material.nonce.len() < 16 {
        return Err(RendezvousCtunError::InvalidEndpoint);
    }
    let scope = stream_scope(&material.capability).ok_or(RendezvousCtunError::InvalidEndpoint)?;
    let binding = GrantBinding {
        session_grant_id: format!("direct:{}", material.direct_session_id),
        access_grant_id: material.access_grant_id,
        nonce: material.nonce,
    };
    let registry = Arc::new(GrantRegistry::default());
    registry.allow_scoped(binding.clone(), scope);
    let (client, relay_socket) = ctun::pinned_client_via_relay(
        CertificateDer::from(material.certificate_der),
        relay.address,
        &relay.route,
        &relay.registration,
        relay.websocket_url.as_deref(),
    )
    .await?;
    if relay_socket.uses_websocket() {
        on_stage("negotiating_relay_wss");
    }
    let udp_timeout = if !relay_socket.uses_websocket() && relay.websocket_url.is_some() {
        RELAY_UDP_FALLBACK_TIMEOUT
    } else {
        Duration::from_secs(8)
    };
    let connection = match ctun::connect_pinned_with_timeout(
        &client,
        relay.address,
        registry.clone(),
        udp_timeout,
    )
    .await
    {
        Ok(connection) => connection,
        Err(error)
            if !relay_socket.uses_websocket()
                && relay.websocket_url.is_some()
                && matches!(
                    error,
                    ctun::CtunError::ConnectTimeout
                        | ctun::CtunError::Transport(
                            quinn::ConnectionError::TimedOut | quinn::ConnectionError::Reset
                        )
                ) =>
        {
            on_stage("negotiating_relay_wss");
            relay_socket
                .register_websocket(&relay.registration)
                .await
                .map_err(|e| ctun::CtunError::Certificate(e.to_string()))?;
            ctun::connect_pinned(&client, relay.address, registry.clone()).await?
        }
        Err(error) => return Err(error.into()),
    };
    let transport = if relay_socket.uses_websocket() {
        "opaque_quic_relay_wss"
    } else {
        "opaque_quic_relay_udp"
    };
    Ok((
        RendezvousCtunSession {
            binding,
            expires_at: material.expires_at,
            transport,
            path_attempts: {
                let mut attempts = Vec::new();
                if relay_socket.uses_websocket() {
                    attempts.push(PathAttempt {
                        transport: "opaque_quic_relay_udp",
                        candidate_index: None,
                        outcome: "failed",
                    });
                }
                attempts.push(PathAttempt {
                    transport,
                    candidate_index: None,
                    outcome: "connected",
                });
                attempts
            },
            registry,
            relay_socket: Some(relay_socket),
        },
        connection,
    ))
}

/// Connects through a control-plane-advertised TURN relay candidate. The
/// caller supplies credentials obtained from the native-only TURN handle;
/// neither credentials nor the relay address cross the WebView boundary.
pub(crate) async fn connect_turn_pinned(
    material: DirectEndpointMaterial,
    credentials: crate::turn::TurnCredentials,
) -> Result<(RendezvousCtunSession, CtunConnection), RendezvousCtunError> {
    let peer_relay = material
        .turn_candidate
        .ok_or(RendezvousCtunError::InvalidEndpoint)?;
    if material.expires_at <= chrono::Utc::now() || material.nonce.len() < 16 {
        return Err(RendezvousCtunError::InvalidEndpoint);
    }
    let scope = stream_scope(&material.capability).ok_or(RendezvousCtunError::InvalidEndpoint)?;
    let binding = GrantBinding {
        session_grant_id: format!("direct:{}", material.direct_session_id),
        access_grant_id: material.access_grant_id,
        nonce: material.nonce,
    };
    let registry = Arc::new(GrantRegistry::default());
    registry.allow_scoped(binding.clone(), scope);
    let client = ctun::pinned_client_via_turn(
        CertificateDer::from(material.certificate_der),
        credentials,
        &[peer_relay],
    )
    .await?;
    let connection = ctun::connect_pinned(&client.0, peer_relay, registry.clone()).await?;
    Ok((
        RendezvousCtunSession {
            binding,
            expires_at: material.expires_at,
            transport: "turn_quic",
            path_attempts: vec![PathAttempt {
                transport: "turn_quic",
                candidate_index: None,
                outcome: "connected",
            }],
            registry,
            relay_socket: None,
        },
        connection,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctun::{CtunEndpoint, CtunFrame};
    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::PrivatePkcs8KeyDer;

    #[test]
    fn rejects_incomplete_or_unsupported_remote_capabilities() {
        for capability in ["usb.view", "debug.execute"] {
            assert!(stream_scope(capability).is_none(), "{capability}");
        }
        for capability in ["screen.share", "desktop.control", "usb.control"] {
            assert!(stream_scope(capability).is_some(), "{capability}");
        }
    }

    #[test]
    fn candidate_priority_prefers_authenticated_local_paths() {
        let loopback: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let private: SocketAddr = "10.0.0.1:1".parse().unwrap();
        let public: SocketAddr = "203.0.113.1:1".parse().unwrap();
        assert!(candidate_priority(loopback) > candidate_priority(private));
        assert!(candidate_priority(private) > candidate_priority(public));
    }

    #[test]
    fn direct_attempt_outcome_preserves_security_relevant_failure_class() {
        assert_eq!(
            direct_attempt_outcome(&CtunError::ConnectTimeout),
            "timeout"
        );
        assert_eq!(
            direct_attempt_outcome(&CtunError::Certificate("pin".into())),
            "certificate_error"
        );
        assert_eq!(
            direct_attempt_outcome(&CtunError::GrantDenied),
            "grant_denied"
        );
    }

    #[tokio::test]
    async fn two_endpoints_require_pinned_identity_and_exact_binding() {
        let certified = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = CertificateDer::from(certified.cert.der().to_vec());
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let server =
            CtunEndpoint::bind_pinned_identity(cert.clone(), key, "127.0.0.1:0".parse().unwrap())
                .unwrap();
        let server_addr = server.local_addr().unwrap();
        let direct_session_id = "11111111-1111-1111-1111-111111111111";
        let expected = GrantBinding {
            session_grant_id: format!("direct:{direct_session_id}"),
            access_grant_id: "grant-1".into(),
            nonce: "0123456789abcdef".into(),
        };
        let remote = Arc::new(GrantRegistry::default());
        remote.allow_scoped(
            expected.clone(),
            &[CtunStreamKind::Control, CtunStreamKind::Terminal],
        );
        let accept = tokio::spawn(async move { server.accept(remote).await.unwrap() });
        let (session, client) = connect_direct_pinned(
            DirectEndpointMaterial {
                credential_scope: None,
                credential_kind: None,
                direct_session_id: direct_session_id.into(),
                device_id: "AX-test-device".into(),
                addresses: vec![server_addr],
                relay: None,
                active_relay_registration: None,
                turn_candidate: None,
                certificate_der: cert.as_ref().to_vec(),
                access_grant_id: "grant-1".into(),
                nonce: "0123456789abcdef".into(),
                capability: "ssh.terminal".into(),
                expires_at: chrono::Utc::now() + chrono::Duration::minutes(1),
            },
            PinnedPeer {
                certificate: cert,
                address: server_addr,
            },
        )
        .await
        .unwrap();
        let remote = accept.await.unwrap();
        client
            .send(CtunFrame {
                kind: CtunStreamKind::Terminal,
                binding: session.binding.clone(),
                payload: b"hello".to_vec(),
            })
            .await
            .unwrap();
        assert_eq!(remote.recv().await.unwrap().payload, b"hello");
        session.revoke();
        assert!(client
            .send(CtunFrame {
                kind: CtunStreamKind::Terminal,
                binding: expected,
                payload: b"no replay".to_vec()
            })
            .await
            .is_err());
    }

    #[tokio::test]
    async fn happy_eyeballs_nominates_relay_without_waiting_for_unreachable_direct_timeout() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        use sha2::{Digest, Sha256};

        // Minimal in-memory UDP opaque relay forwarding between Initiator and Target.
        let relay_udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_udp.local_addr().unwrap();
        let route = "happy-eyeballs-route";
        let route_hash: [u8; 32] = Sha256::digest(route.as_bytes()).into();
        let relay_loop_sock = relay_udp.clone();
        let relay_task = tokio::spawn(async move {
            let mut initiator: Option<SocketAddr> = None;
            let mut target: Option<SocketAddr> = None;
            let mut buf = [0u8; 65535];
            while let Ok((len, src)) = relay_loop_sock.recv_from(&mut buf).await {
                let pkt = &buf[..len];
                if pkt.len() >= 13 && &pkt[..8] == b"AIXRLY02" {
                    let role = pkt[10];
                    if role == 1 {
                        initiator = Some(src);
                    } else if role == 2 {
                        target = Some(src);
                    }
                    let mut ack = Vec::with_capacity(41);
                    ack.extend_from_slice(b"AIXACK02");
                    ack.extend_from_slice(&route_hash);
                    ack.push(role);
                    let _ = relay_loop_sock.send_to(&ack, src).await;
                } else if pkt.len() > 40 && &pkt[..8] == b"AIXDAT02" {
                    let dst = if Some(src) == initiator {
                        target
                    } else if Some(src) == target {
                        initiator
                    } else {
                        None
                    };
                    if let Some(dst) = dst {
                        let _ = relay_loop_sock.send_to(pkt, dst).await;
                    }
                }
            }
        });

        let certified = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = CertificateDer::from(certified.cert.der().to_vec());
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let server =
            CtunEndpoint::bind_pinned_identity_via_relay(cert.clone(), key, relay_addr, route)
                .unwrap();
        let token = URL_SAFE_NO_PAD.encode([0u8; 40]);
        server.register_relay(&token).await.unwrap();

        let direct_session_id = "22222222-2222-2222-2222-222222222222";
        let expected = GrantBinding {
            session_grant_id: format!("direct:{direct_session_id}"),
            access_grant_id: "grant-he".into(),
            nonce: "0123456789abcdef".into(),
        };
        let remote_grants = Arc::new(GrantRegistry::default());
        remote_grants.allow_scoped(
            expected,
            &[CtunStreamKind::Control, CtunStreamKind::Terminal],
        );
        let accept = tokio::spawn(async move {
            let conn = server.accept(remote_grants).await.unwrap();
            (server, conn)
        });

        // Bind a local UDP socket that never replies so the direct candidate
        // genuinely stalls instead of getting an immediate ICMP port unreachable.
        let silent_direct = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent_direct.local_addr().unwrap();

        let started = std::time::Instant::now();
        let (session, client_conn) = connect_discovered_direct(DirectEndpointMaterial {
            credential_scope: None,
            credential_kind: None,
            direct_session_id: direct_session_id.into(),
            device_id: "AX-relay-device".into(),
            addresses: vec![silent_addr],
            relay: Some(crate::control_plane_client::RelayEndpointMaterial {
                address: relay_addr,
                route: route.into(),
                registration: token,
                websocket_url: None,
            }),
            active_relay_registration: None,
            turn_candidate: None,
            certificate_der: cert.as_ref().to_vec(),
            access_grant_id: "grant-he".into(),
            nonce: "0123456789abcdef".into(),
            capability: "ssh.terminal".into(),
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(1),
        })
        .await
        .unwrap();

        // Must complete in ~250-500ms via Happy Eyeballs instead of waiting 8s!
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "took {:?}, expected Happy Eyeballs relay nomination < 3s",
            started.elapsed()
        );
        assert_eq!(session.transport, "opaque_quic_relay_udp");
        assert!(session.is_relay_backed());
        assert_eq!(session.active_relay_route().as_deref(), Some(route));
        let (server, server_conn) = accept.await.unwrap();
        client_conn.close();
        server_conn.close();
        server.close();
        relay_task.abort();
    }
}
