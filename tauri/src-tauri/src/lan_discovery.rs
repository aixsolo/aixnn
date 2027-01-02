//! Metadata-only LAN discovery for Aixnn direct endpoints.
//!
//! mDNS is deliberately an unauthenticated directory mechanism. Records are
//! useful for finding a device and its possible routes, but never authorize a
//! session. Callers must still obtain a control-plane grant and verify the
//! endpoint certificate through the native discovery path.

use mdns_sd::{ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

const SERVICE_TYPE: &str = "_aixnn._udp.local.";
const PROTOCOL_VERSION: &str = "1";
const MAX_PEERS: usize = 128;
const MAX_NAME_BYTES: usize = 160;

/// Resolved mDNS material retained inside the native process during discovery.
/// This type intentionally does not derive `Serialize`, so endpoint addresses
/// and certificate pins cannot cross the webview boundary by accident.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NativeLanPeer {
    device_id: String,
    display_name: String,
    platform: String,
    certificate_fingerprint: String,
    candidates: Vec<String>,
}

/// Browser-safe LAN discovery metadata. The webview only needs enough data to
/// choose a device; native code keeps the candidate addresses and pin.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct BrowserLanPeer {
    pub device_id: String,
    pub display_name: String,
    pub platform: String,
    pub candidate_count: usize,
}

impl NativeLanPeer {
    pub(crate) fn browser_metadata(&self) -> BrowserLanPeer {
        BrowserLanPeer {
            device_id: self.device_id.clone(),
            display_name: self.display_name.clone(),
            platform: self.platform.clone(),
            candidate_count: self.candidates.len(),
        }
    }
}

pub struct LanPublisher {
    daemon: ServiceDaemon,
    fullname: String,
}

impl LanPublisher {
    pub fn start(
        device_id: &str,
        display_name: &str,
        platform: &str,
        certificate_fingerprint: &str,
        candidates: &[String],
    ) -> Result<Self, String> {
        let addresses = candidates
            .iter()
            .filter_map(|candidate| candidate.parse::<SocketAddr>().ok())
            .map(|candidate| candidate.ip())
            .filter(is_advertisable_address)
            .collect::<BTreeSet<_>>();
        let port = candidates
            .iter()
            .filter_map(|candidate| candidate.parse::<SocketAddr>().ok())
            .map(|candidate| candidate.port())
            .find(|port| *port != 0)
            .ok_or_else(|| "LAN discovery has no valid endpoint port".to_owned())?;
        if addresses.is_empty() {
            return Err("LAN discovery has no private or loopback address".to_owned());
        }
        let daemon = ServiceDaemon::new().map_err(|error| error.to_string())?;
        let instance = safe_label(device_id, "aixnn-device");
        let hostname = format!("{instance}.local.");
        let properties = HashMap::from([
            ("v".to_owned(), PROTOCOL_VERSION.to_owned()),
            ("id".to_owned(), safe_value(device_id)),
            ("name".to_owned(), safe_value(display_name)),
            ("os".to_owned(), safe_value(platform)),
            (
                "fp".to_owned(),
                certificate_fingerprint.to_ascii_lowercase(),
            ),
        ]);
        let service = ServiceInfo::new(
            SERVICE_TYPE,
            &instance,
            &hostname,
            addresses.into_iter().collect::<Vec<_>>().as_slice(),
            port,
            properties,
        )
        .map_err(|error| error.to_string())?;
        let fullname = service.get_fullname().to_owned();
        daemon
            .register(service)
            .map_err(|error| error.to_string())?;
        Ok(Self { daemon, fullname })
    }
}

impl Drop for LanPublisher {
    fn drop(&mut self) {
        let _ = self.daemon.unregister(&self.fullname);
        let _ = self.daemon.shutdown();
    }
}

pub(crate) fn browse(duration: Duration) -> Result<Vec<NativeLanPeer>, String> {
    let daemon = ServiceDaemon::new().map_err(|error| error.to_string())?;
    let receiver = daemon
        .browse(SERVICE_TYPE)
        .map_err(|error| error.to_string())?;
    let deadline = Instant::now() + duration;
    let mut peers = BTreeMap::<String, NativeLanPeer>::new();
    // Only resolved records observed from this real mDNS browse are accepted;
    // there is deliberately no simulated or fallback discovery result.
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        match receiver.recv_timeout(remaining) {
            Ok(ServiceEvent::ServiceResolved(service)) => {
                if let Some(peer) = peer_from_service(&service) {
                    peers
                        .entry(peer.device_id.clone())
                        .and_modify(|current| merge_peer(current, &peer))
                        .or_insert(peer);
                    if peers.len() >= MAX_PEERS {
                        break;
                    }
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let _ = daemon.stop_browse(SERVICE_TYPE);
    let _ = daemon.shutdown();
    Ok(peers.into_values().collect())
}

fn peer_from_service(service: &ResolvedService) -> Option<NativeLanPeer> {
    let properties = service
        .get_properties()
        .iter()
        .map(|property| (property.key().to_owned(), property.val_str().to_owned()))
        .collect::<BTreeMap<_, _>>();
    if properties.get("v")? != PROTOCOL_VERSION {
        return None;
    }
    let device_id = properties.get("id")?.to_owned();
    let fingerprint = properties.get("fp")?.to_ascii_lowercase();
    if !valid_device_id(&device_id)
        || fingerprint.len() != 64
        || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    let port = service.get_port();
    if port == 0 {
        return None;
    }
    let candidates = service
        .get_addresses()
        .iter()
        .map(|address| address.to_ip_addr())
        .filter(is_advertisable_address)
        .map(|address| SocketAddr::new(address, port).to_string())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    (!candidates.is_empty()).then(|| NativeLanPeer {
        device_id,
        display_name: bounded_text(properties.get("name").map(String::as_str).unwrap_or("")),
        platform: bounded_text(properties.get("os").map(String::as_str).unwrap_or("")),
        certificate_fingerprint: fingerprint,
        candidates,
    })
}

fn merge_peer(current: &mut NativeLanPeer, incoming: &NativeLanPeer) {
    current.candidates = current
        .candidates
        .iter()
        .chain(incoming.candidates.iter())
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
}

fn is_advertisable_address(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_loopback() || address.is_private() || address.is_link_local()
        }
        IpAddr::V6(address) => address.is_loopback() || (address.segments()[0] & 0xfe00) == 0xfc00,
    }
}

// Enforce canonical 12-digit numeric device IDs across LAN discovery.
fn valid_device_id(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn safe_label(value: &str, fallback: &str) -> String {
    let label = value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
        .take(48)
        .collect::<String>();
    if label.is_empty() {
        fallback.to_owned()
    } else {
        label
    }
}

fn safe_value(value: &str) -> String {
    bounded_text(value)
        .chars()
        .filter(|character| !character.is_control())
        .collect()
}

fn bounded_text(value: &str) -> String {
    value.chars().take(MAX_NAME_BYTES).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_filters_public_and_invalid_device_addresses() {
        assert!(is_advertisable_address(&"127.0.0.1".parse().unwrap()));
        assert!(is_advertisable_address(&"192.168.1.20".parse().unwrap()));
        assert!(!is_advertisable_address(&"8.8.8.8".parse().unwrap()));
        assert!(is_advertisable_address(&"fd00::1".parse().unwrap()));
        assert!(!is_advertisable_address(&"fe80::1".parse().unwrap()));
        assert!(valid_device_id("000123456789"));
        assert!(valid_device_id("123456789012"));
        for id in [
            "AX-123456",
            "123456",
            "123456789",
            "12345",
            "1234567890",
            "1234567890123",
            "12345678901a",
            "１２３４５６７８９０１２",
            "123 456 7890",
        ] {
            assert!(!valid_device_id(id));
        }
        assert!(!valid_device_id("not-a-device"));
    }

    #[test]
    fn browser_metadata_omits_native_candidates_and_certificate_pin() {
        let peer = NativeLanPeer {
            device_id: "AX-123456".into(),
            display_name: "Test device".into(),
            platform: "macos".into(),
            certificate_fingerprint:
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            candidates: vec!["192.168.1.25:4433".into(), "127.0.0.1:4433".into()],
        };
        let metadata = peer.browser_metadata();
        assert_eq!(metadata.candidate_count, 2);
        let serialized = serde_json::to_value(metadata).unwrap();
        let object = serialized.as_object().unwrap();
        assert_eq!(
            object.get("device_id").and_then(|value| value.as_str()),
            Some("AX-123456")
        );
        assert_eq!(
            object
                .get("candidate_count")
                .and_then(|value| value.as_u64()),
            Some(2)
        );
        assert!(!object.contains_key("candidates"));
        assert!(!object.contains_key("certificate_fingerprint"));
        let serialized = serialized.to_string();
        assert!(!serialized.contains("192.168.1.25:4433"));
        assert!(!serialized.contains(&peer.certificate_fingerprint));
    }

    #[test]
    fn browser_metadata_is_only_a_projection_of_real_mdns_material() {
        let peer = NativeLanPeer {
            device_id: "AX-abcdef".into(),
            display_name: "Observed device".into(),
            platform: "linux".into(),
            certificate_fingerprint:
                "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd".into(),
            candidates: vec!["10.0.0.8:4433".into()],
        };
        let metadata = peer.browser_metadata();
        assert_eq!(metadata.device_id, peer.device_id);
        assert_eq!(metadata.display_name, peer.display_name);
        assert_eq!(metadata.platform, peer.platform);
        assert_eq!(metadata.candidate_count, peer.candidates.len());
        assert_eq!(SERVICE_TYPE, "_aixnn._udp.local.");
    }
}
