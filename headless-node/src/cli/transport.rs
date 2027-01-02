//! Client-side CTUN connector for `aixnn-cli`.
//!
//! Uses Happy Eyeballs over direct LAN/STUN UDP candidates first, then falls back
//! to managed opaque relay UDP and WebSocket relay, strictly pinning the target's
//! reported TLS certificate DER.

use crate::{
    cli::api::EndpointWire,
    ctun::{self, CtunConnection, GrantAuthorizer, GrantBinding, GrantRegistry},
    opaque_relay::OpaqueRelaySocket,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use futures_util::{stream::FuturesUnordered, StreamExt};
use rustls::pki_types::CertificateDer;
use std::{net::SocketAddr, sync::Arc, time::Duration};

const DIRECT_HEAD_START: Duration = Duration::from_millis(250);
const RELAY_UDP_FALLBACK_TIMEOUT: Duration = Duration::from_millis(3500);

pub struct ConnectedSession {
    pub connection: CtunConnection,
    pub binding: GrantBinding,
    pub registry: Arc<GrantRegistry>,
    pub transport_name: &'static str,
    pub _relay_socket: Option<Arc<OpaqueRelaySocket>>,
}

impl ConnectedSession {
    pub fn close(self) {
        self.registry.revoke(&self.binding);
        self.connection.close();
        if let Some(relay_sock) = self._relay_socket {
            relay_sock.close();
        }
    }
}

fn candidate_priority(addr: SocketAddr) -> u32 {
    match addr.ip() {
        std::net::IpAddr::V4(ip) if ip.is_loopback() => 400,
        std::net::IpAddr::V6(ip) if ip.is_loopback() => 390,
        std::net::IpAddr::V4(ip) if ip.is_private() => 300,
        std::net::IpAddr::V6(ip) if (ip.segments()[0] & 0xfe00) == 0xfc00 => 290,
        std::net::IpAddr::V4(ip) if ip.is_link_local() => 200,
        std::net::IpAddr::V6(ip) if (ip.segments()[0] & 0xffc0) == 0xfe80 => 190,
        _ => 100,
    }
}

/// Decodes a peer's `certificate_der_b64` field. Control plane, Tauri desktop,
/// and CLI >= 0.2.73 emit `URL_SAFE_NO_PAD`, while older CLI servers emitted `STANDARD`.
fn decode_target_certificate_der(encoded: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .or_else(|_| STANDARD.decode(encoded))
        .map_err(|_| "Target certificate encoding is invalid".to_owned())
}

pub async fn connect_endpoint(
    wire: &EndpointWire,
    nonce: &str,
) -> Result<ConnectedSession, String> {
    let cert_bytes = decode_target_certificate_der(&wire.certificate_der_b64)?;
    let cert = CertificateDer::from(cert_bytes);

    let binding = GrantBinding {
        session_grant_id: format!("direct:{}", wire.direct_session_id),
        access_grant_id: wire.access_grant_id.clone(),
        nonce: nonce.to_owned(),
    };
    binding.validate_shape().map_err(|e| e.to_string())?;

    let registry = Arc::new(GrantRegistry::default());
    registry.allow(binding.clone());
    let authorizer: Arc<dyn GrantAuthorizer> = registry.clone();

    let mut direct_addrs: Vec<SocketAddr> = Vec::new();
    for raw in &wire.candidates {
        if let Ok(addr) = raw.parse::<SocketAddr>() {
            if !direct_addrs.contains(&addr) {
                direct_addrs.push(addr);
            }
        }
    }
    if let Some(single) = wire.candidate.as_deref() {
        if let Ok(addr) = single.parse::<SocketAddr>() {
            if !direct_addrs.contains(&addr) {
                direct_addrs.push(addr);
            }
        }
    }
    direct_addrs.sort_by(|a, b| candidate_priority(*b).cmp(&candidate_priority(*a)));

    let relay_info = match (
        wire.relay_candidate.as_deref(),
        wire.relay_route.as_deref(),
        wire.relay_registration.as_deref(),
    ) {
        (Some(cand), Some(route), Some(reg)) => Some((
            cand.parse::<SocketAddr>()
                .map_err(|_| "Invalid relay socket address")?,
            route.to_owned(),
            reg.to_owned(),
            wire.relay_websocket_url.clone(),
        )),
        _ => None,
    };

    if direct_addrs.is_empty() && relay_info.is_none() {
        return Err("Target device did not advertise any reachable endpoint candidate".into());
    }

    let mut attempts: FuturesUnordered<
        std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<ConnectedSession, String>> + Send>,
        >,
    > = FuturesUnordered::new();

    for addr in direct_addrs {
        let cert = cert.clone();
        let binding = binding.clone();
        let registry = registry.clone();
        let authorizer = authorizer.clone();
        attempts.push(Box::pin(async move {
            let client = ctun::pinned_client(cert).map_err(|e| e.to_string())?;
            let conn = ctun::connect_pinned(&client, addr, authorizer)
                .await
                .map_err(|e| e.to_string())?;
            Ok(ConnectedSession {
                connection: conn,
                binding,
                registry,
                transport_name: "direct",
                _relay_socket: None,
            })
        }));
    }

    if let Some((relay_addr, route, registration, ws_url)) = relay_info {
        let cert_udp = cert.clone();
        let binding_udp = binding.clone();
        let registry_udp = registry.clone();
        let authorizer_udp = authorizer.clone();
        let route_udp = route.clone();
        let reg_udp = registration.clone();
        let ws_udp = ws_url.clone();
        let has_direct = !attempts.is_empty();
        attempts.push(Box::pin(async move {
            if has_direct {
                tokio::time::sleep(DIRECT_HEAD_START).await;
            }
            let (client, relay_sock) = ctun::pinned_client_via_relay(
                cert_udp,
                relay_addr,
                &route_udp,
                &reg_udp,
                ws_udp.as_deref(),
            )
            .await
            .map_err(|e| e.to_string())?;
            let timeout = if !relay_sock.uses_websocket() && ws_udp.is_some() {
                RELAY_UDP_FALLBACK_TIMEOUT
            } else {
                Duration::from_secs(8)
            };
            // Match desktop Happy-Eyeballs behavior: if UDP relay times out or resets
            // behind strict firewalls, fall back to the WebSocket relay carrier.
            let conn = match ctun::connect_pinned_with_timeout(
                &client,
                relay_addr,
                authorizer_udp.clone(),
                timeout,
            )
            .await
            {
                Ok(conn) => conn,
                Err(error)
                    if !relay_sock.uses_websocket()
                        && ws_udp.is_some()
                        && matches!(
                            error,
                            ctun::CtunError::ConnectTimeout
                                | ctun::CtunError::Transport(
                                    quinn::ConnectionError::TimedOut
                                        | quinn::ConnectionError::Reset
                                )
                        ) =>
                {
                    relay_sock
                        .register_websocket(&reg_udp)
                        .await
                        .map_err(|e| e.to_string())?;
                    ctun::connect_pinned(&client, relay_addr, authorizer_udp)
                        .await
                        .map_err(|e| e.to_string())?
                }
                Err(error) => return Err(error.to_string()),
            };
            Ok(ConnectedSession {
                connection: conn,
                binding: binding_udp,
                registry: registry_udp,
                transport_name: if relay_sock.uses_websocket() {
                    "relay-ws"
                } else {
                    "relay-udp"
                },
                _relay_socket: Some(relay_sock),
            })
        }));
    }

    let mut last_error = String::from("Unable to connect to target device");
    while let Some(outcome) = attempts.next().await {
        match outcome {
            Ok(connected) => return Ok(connected),
            Err(err) => last_error = err,
        }
    }
    Err(last_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_target_certificate_der_accepts_url_safe_and_standard_base64() {
        let sample = [0xfb_u8, 0xff, 0xfe, 0x01, 0x02];
        let url_safe = URL_SAFE_NO_PAD.encode(sample);
        let standard = STANDARD.encode(sample);
        assert_ne!(url_safe, standard);
        assert_eq!(decode_target_certificate_der(&url_safe).unwrap(), sample);
        assert_eq!(decode_target_certificate_der(&standard).unwrap(), sample);
        assert!(decode_target_certificate_der("***invalid***").is_err());
    }
}
