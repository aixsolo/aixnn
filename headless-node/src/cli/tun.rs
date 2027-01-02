//! Enrollment is explicit. A restarted service must never undo a device removal.
use super::{api::CliApiClient, server::ensure_registered_and_claimed, state::CliStateStore};
use crate::virtual_lan::{
    parse_turn_credentials, TransportProvider, VirtualLanConfig, VirtualLanRuntime,
};
use reqwest::Method;
use serde::Deserialize;
use serde_json::json;
use std::{net::Ipv4Addr, num::NonZeroU16, os::unix::fs::PermissionsExt, time::Duration};
use uuid::Uuid;

#[derive(Deserialize)]
struct Lan {
    id: Uuid,
    membership_status: String,
    cidr: ipnet::Ipv4Net,
}
#[derive(Deserialize)]
struct Peer {
    device_id: String,
    account_id: String,
    virtual_ip: Ipv4Addr,
}

fn options(args: &[String]) -> Result<(bool, Uuid, Option<NonZeroU16>), String> {
    let (join, id, port) = match args {
        [cmd, id] if cmd == "join" || cmd == "run" => (cmd == "join", id, None),
        [cmd, id, flag, port] if cmd == "run" && flag == "--orca-port" => (
            false,
            id,
            Some(port.parse().map_err(|_| "Invalid Orca port")?),
        ),
        _ => return Err("Usage: tun join <uuid> | tun run <uuid> [--orca-port <port>]".into()),
    };
    Ok((
        join,
        Uuid::parse_str(id).map_err(|_| "Invalid virtual LAN ID")?,
        port,
    ))
}

pub async fn run(store: CliStateStore, args: &[String]) -> Result<(), String> {
    let (join, id, port) = options(args)?;
    let session = store
        .load_session()?
        .filter(|s| s.is_valid())
        .ok_or("Sign in again to use TUN")?;
    let api = CliApiClient::new(&session.base_url, Some(session.access_token.clone()))?;
    let networks: Vec<Lan> = api
        .authed_json(Method::GET, "v1/virtual-lans", None)
        .await?;
    let lan = networks
        .into_iter()
        .find(|n| n.id == id && n.membership_status == "accepted")
        .ok_or("Virtual LAN expired or membership missing")?;
    let path = format!("v1/virtual-lans/{id}");
    if join {
        let mut device =
            store.load_or_create_device(&session.base_url, Some(&session.account_id), None)?;
        ensure_registered_and_claimed(&api, &store, &mut device, &session.account_id).await?;
        let peer: Peer = api
            .authed_json(
                Method::POST,
                &format!("{path}/devices"),
                Some(json!({"device_id":device.device_id})),
            )
            .await?;
        println!(
            "TUN {} joined {} at {}",
            peer.device_id, id, peer.virtual_ip
        );
        return Ok(());
    }
    let device = store
        .load_device()?
        .filter(|d| d.base_url == session.base_url)
        .ok_or("Run tun join first")?;
    let peers: Vec<Peer> = api
        .authed_json(Method::GET, &format!("{path}/peers"), None)
        .await?;
    let peer = peers
        .into_iter()
        .find(|p| p.device_id == device.device_id && p.account_id == session.account_id)
        .ok_or("Device is not a member of this virtual LAN")?;
    let (endpoint, provider) = match std::env::var("AIXNN_VIRTUAL_LAN_PROVIDER").as_deref() {
        Ok("legacy_wss") => ("tunnel", TransportProvider::LegacyWss),
        Ok("cloudflare_turn") | Err(_) => {
            let body = json!({
                "device_id": device.device_id,
                "install_proof": device.install_proof,
                "access_token": session.access_token
            });
            let response = api
                .authed_json(
                    Method::POST,
                    &format!("{path}/turn-credentials"),
                    Some(body),
                )
                .await?;
            (
                "control",
                TransportProvider::CloudflareTurn(parse_turn_credentials(response).await?),
            )
        }
        _ => return Err("Invalid virtual LAN provider".into()),
    };
    let mut url = api
        .base_url()
        .join(&format!("{path}/{endpoint}"))
        .map_err(|e| e.to_string())?;
    let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    url.set_scheme(scheme)
        .map_err(|_| "Invalid tunnel scheme")?;
    let runtime = VirtualLanRuntime::start(VirtualLanConfig {
        network_id: id.to_string(),
        cidr: lan.cidr,
        virtual_ip: peer.virtual_ip,
        tunnel_url: url.to_string(),
        access_token: session.access_token.clone(),
        device_id: device.device_id.clone(),
        install_proof: device.install_proof.clone(),
        provider,
        session_id: String::new(),
    })
    .await?;
    println!(
        "TUN {} on {}",
        peer.virtual_ip, runtime.status.interface_name
    );
    // The relay serves HTTPS. Publish only non-secret routing metadata while
    // the TUN interface is up. systemd removes RuntimeDirectory on crashes.
    let route = if let Some(port) = port {
        #[derive(Deserialize)]
        struct Relay {
            id: Uuid,
            address: std::net::SocketAddr,
            certificate: Option<String>,
        }
        let relay: Option<Relay> = api
            .authed_json(Method::GET, "v1/personal-relay", None)
            .await?;
        let relay = relay.ok_or("Install your personal relay on this server first")?;
        let certificate = relay.certificate.ok_or("Personal relay not enrolled")?;
        let host = format!("urelay-{}.tun.aixnn.com", relay.id);
        let listen = relay.address.port();
        if port.get() == listen {
            return Err("Local Orca port conflicts with relay listener".into());
        }
        let dir = std::path::Path::new("/run/aixnn-tun");
        let path = dir.join("orca.json");
        let tmp = dir.join("orca.tmp");
        let data = json!({"host":host,"certificate":certificate,"port":port,"ip":peer.virtual_ip,"cidr":lan.cidr});
        std::fs::write(&tmp, data.to_string())
            .and_then(|_| std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)))
            .and_then(|_| std::fs::rename(tmp, &path))
            .map_err(|e| format!("Cannot publish Orca route: {e}"))?;
        println!("Orca https://{host}:{listen}/ws/orca -> 127.0.0.1:{port}");
        Some(path)
    } else {
        None
    };
    while !runtime.is_finished() {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    if let Some(path) = route {
        let _ = std::fs::remove_file(path);
    }
    runtime.stop().await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_options() {
        let id = Uuid::new_v4().to_string();
        let parse =
            |cmd: &str, p: &str| options(&[cmd.into(), id.clone(), "--orca-port".into(), p.into()]);
        assert_eq!(parse("run", "3000").unwrap().2.unwrap().get(), 3000);
        for p in ["0", "65536", "localhost:80", "80 --other"] {
            assert!(parse("run", p).is_err());
        }
        assert!(parse("join", "80").is_err());
        assert!(options(&["run".into(), "../other".into()]).is_err());
    }
}
