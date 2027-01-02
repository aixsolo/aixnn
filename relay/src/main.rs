#[allow(dead_code)]
mod opaque_relay;
mod ssh_gateway;
mod updater;
mod tls;
mod orca;
mod orca_host;
#[path = "../../backend/src/orca_bridge.rs"]
mod orca_bridge;

use axum::{
    extract::{ws::WebSocketUpgrade, ConnectInfo, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::{env, net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::sync::watch;
use uuid::Uuid;

#[derive(Clone, Debug)]
struct Config {
    udp_bind: SocketAddr,
    ws_bind: Option<SocketAddr>,
    registration_key: [u8; 32],
    ws_max_per_source: usize,
    ssh_gateway: Option<ssh_gateway::RelaySshConfig>,
}

fn parse_optional_control_plane_domain(control_plane_url: &str) -> Result<String, &'static str> {
    let parsed = reqwest::Url::parse(control_plane_url.trim())
        .map_err(|_| "AIXNN_CONTROL_PLANE_URL must be a valid http/https URL")?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err("AIXNN_CONTROL_PLANE_URL must use http or https");
    }
    let host = parsed
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .ok_or("AIXNN_CONTROL_PLANE_URL must include a hostname")?;
    Ok(host)
}

impl Config {
    fn from_values(value: &impl Fn(&str) -> Option<String>) -> Result<Self, &'static str> {
        let udp_bind = match value("AIXNN_OPAQUE_RELAY_BIND") {
            None => "0.0.0.0:19443"
                .parse()
                .expect("default UDP relay address is valid"),
            Some(raw) if raw.trim().is_empty() => {
                return Err("AIXNN_OPAQUE_RELAY_BIND must be a valid socket address")
            }
            Some(raw) => raw
                .trim()
                .parse()
                .map_err(|_| "AIXNN_OPAQUE_RELAY_BIND must be a valid socket address")?,
        };

        let ws_bind = match value("AIXNN_OPAQUE_RELAY_WS_BIND") {
            None => Some(
                "0.0.0.0:18082"
                    .parse()
                    .expect("default WS relay address is valid"),
            ),
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("disabled") {
                    None
                } else {
                    Some(
                        trimmed
                            .parse()
                            .map_err(|_| "AIXNN_OPAQUE_RELAY_WS_BIND must be a valid socket address")?,
                    )
                }
            }
        };

        let encoded_key = value("AIXNN_OPAQUE_RELAY_REGISTRATION_KEY")
            .map(|raw| raw.trim().to_owned())
            .filter(|raw| !raw.is_empty())
            .ok_or("AIXNN_OPAQUE_RELAY_REGISTRATION_KEY is required")?;
        let decoded_key = URL_SAFE_NO_PAD
            .decode(encoded_key)
            .map_err(|_| "AIXNN_OPAQUE_RELAY_REGISTRATION_KEY must be URL-safe unpadded Base64")?;
        let registration_key: [u8; 32] = decoded_key
            .try_into()
            .map_err(|_| "AIXNN_OPAQUE_RELAY_REGISTRATION_KEY must decode to 32 bytes")?;

        let ws_max_per_source = match value("AIXNN_OPAQUE_RELAY_WS_MAX_PER_SOURCE") {
            None => 16,
            Some(raw) => raw
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|limit| (1..=256).contains(limit))
                .ok_or("AIXNN_OPAQUE_RELAY_WS_MAX_PER_SOURCE must be between 1 and 256")?,
        };

        // 仅当显式配置控制面地址时才开启边缘 MagicDNS SSH/WebSSH 卸载模式；保持纯粹 Relay 部署零破坏兼容。
        let ssh_gateway = match value("AIXNN_CONTROL_PLANE_URL")
            .map(|raw| raw.trim().to_owned())
            .filter(|raw| !raw.is_empty())
        {
            None => None,
            Some(control_plane_url) => {
                let default_domain = parse_optional_control_plane_domain(&control_plane_url)?;
                let key_ref = value("AIXNN_RELAY_KEY_REF")
                    .map(|raw| raw.trim().to_owned())
                    .filter(|raw| ssh_gateway::valid_key_ref(raw))
                    .ok_or(
                        "AIXNN_RELAY_KEY_REF is required when AIXNN_CONTROL_PLANE_URL is configured",
                    )?;
                let node_id = match value("AIXNN_RELAY_NODE_ID")
                    .map(|raw| raw.trim().to_owned())
                    .filter(|raw| !raw.is_empty())
                {
                    None => None,
                    Some(raw) => Some(
                        Uuid::parse_str(&raw)
                            .map_err(|_| "AIXNN_RELAY_NODE_ID must be a valid UUID")?,
                    ),
                };
                let ssh_bind = match value("AIXNN_SSH_GATEWAY_BIND") {
                    None => Some(
                        "0.0.0.0:2222"
                            .parse()
                            .expect("default SSH gateway bind address is valid"),
                    ),
                    Some(raw) => {
                        let trimmed = raw.trim();
                        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("disabled") {
                            None
                        } else {
                            Some(trimmed.parse().map_err(|_| {
                                "AIXNN_SSH_GATEWAY_BIND must be a valid socket address"
                            })?)
                        }
                    }
                };
                let override_seed = match value("AIXNN_SSH_GATEWAY_HOST_KEY_SEED")
                    .map(|raw| raw.trim().to_owned())
                    .filter(|raw| !raw.is_empty())
                {
                    None => None,
                    Some(encoded) => {
                        let decoded = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| {
                            "AIXNN_SSH_GATEWAY_HOST_KEY_SEED must be URL-safe unpadded Base64"
                        })?;
                        let seed: [u8; 32] = decoded.try_into().map_err(|_| {
                            "AIXNN_SSH_GATEWAY_HOST_KEY_SEED must decode to 32 bytes"
                        })?;
                        Some(seed)
                    }
                };
                let host_key_seed = ssh_gateway::derive_host_key_seed(&registration_key, override_seed);
                let allowed_webssh_domain = value("AIXNN_WEBSSH_ALLOWED_DOMAIN")
                    .map(|raw| raw.trim().trim_end_matches('.').to_ascii_lowercase())
                    .filter(|raw| !raw.is_empty())
                    .unwrap_or(default_domain);
                let state_dir = value("AIXNN_RELAY_STATE_DIR")
                    .map(|raw| raw.trim().to_owned())
                    .filter(|raw| !raw.is_empty())
                    .map(PathBuf::from)
                    .filter(|path| path.is_dir());
                let updater_pubkey_b64 = value("AIXNN_RELAY_UPDATER_PUBKEY")
                    .map(|raw| raw.trim().to_owned())
                    .filter(|raw| !raw.is_empty())
                    .unwrap_or_else(|| updater::DEFAULT_UPDATER_PUBKEY_B64.to_owned());
                Some(ssh_gateway::RelaySshConfig {
                    control_plane_url: control_plane_url.trim_end_matches('/').to_owned(),
                    key_ref,
                    node_id,
                    registration_key,
                    ssh_bind,
                    host_key_seed,
                    allowed_webssh_domain,
                    state_dir,
                    updater_pubkey_b64,
                })
            }
        };

        Ok(Self {
            udp_bind,
            ws_bind,
            registration_key,
            ws_max_per_source,
            ssh_gateway,
        })
    }
}

enum CliMode {
    Run,
    CheckConfig,
    Version,
}

fn parse_cli_mode() -> Result<CliMode, &'static str> {
    match env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => Ok(CliMode::Run),
        [argument] if argument == "--check-config" => Ok(CliMode::CheckConfig),
        [argument] if argument == "--version" || argument == "-V" => Ok(CliMode::Version),
        _ => Err("usage: aixnn-opaque-relay [--check-config | --version | --orca-token | --orca-host [local-port]]"),
    }
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn opaque_relay_websocket(
    State(relay): State<opaque_relay::WebSocketRelay>,
    ConnectInfo(source): ConnectInfo<SocketAddr>,
    upgrade: WebSocketUpgrade,
) -> Response {
    let Some(permit) = relay.admit(source.ip()) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    upgrade
        .max_frame_size(64 * 1024)
        .max_message_size(64 * 1024)
        .on_upgrade(move |socket| relay.serve(socket, permit))
}

fn router(ws_relay: opaque_relay::WebSocketRelay, ssh_state: Option<ssh_gateway::RelaySshState>) -> Router {
    let base = Router::new()
        .route("/healthz", get(health))
        .route("/v1/relay/ws", get(opaque_relay_websocket))
        .with_state(ws_relay);
    if let Some(ssh) = ssh_state {
        let ssh_routes = Router::new()
            .route("/v1/mdns-ssh/agent-ws", get(ssh_gateway::agent_ws))
            .route("/v1/mdns-ssh/ws", get(ssh_gateway::browser_ws))
            .with_state(ssh);
        base.merge(ssh_routes)
    } else {
        base
    }
}

async fn shutdown_signal(mut update_restart_rx: watch::Receiver<bool>) -> bool {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    let update_restart = async move {
        while !*update_restart_rx.borrow() {
            if update_restart_rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    };

    tokio::select! {
        _ = ctrl_c => false,
        _ = terminate => false,
        _ = update_restart => true,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if env::args().nth(1).as_deref() == Some("--supports-personal-tls") {
        println!("personal-tls-orca-v3");
        return Ok(());
    }
    if env::args().nth(1).as_deref() == Some("--orca-host") {
        return orca_host::run(env::args().nth(2)).await.map_err(|e| e.to_string().into());
    }
    if env::args().nth(1).as_deref() == Some("--orca-token") {
        let config = Config::from_values(&|key| env::var(key).ok())?;
        // Default generated Orca pairing tokens to non-expiring; revoke explicitly.
        println!(
            "{}",
            orca_bridge::ticket(&config.registration_key, orca_bridge::NO_EXPIRY)
        );
        return Ok(());
    }
    let mode = parse_cli_mode()?;
    if matches!(mode, CliMode::Version) {
        println!("aixnn-opaque-relay {}", updater::RELAY_VERSION);
        return Ok(());
    }
    let config = Config::from_values(&|key| env::var(key).ok())?;
    let tls = tls::from_environment()?;
    if matches!(mode, CliMode::CheckConfig) {
        println!("opaque relay configuration valid");
        return Ok(());
    }

    let relay = opaque_relay::OpaqueRelay::bind(config.udp_bind, config.registration_key).await?;
    let local_udp = relay.local_addr()?;
    let ws_relay = relay
        .websocket_relay()?
        .with_source_limit(config.ws_max_per_source);
    relay.spawn();
    println!(
        "AIXNN opaque QUIC UDP relay v{} listening on {local_udp}",
        updater::RELAY_VERSION
    );

    let (ssh_state, update_restart_rx) = match config.ssh_gateway {
        Some(ssh_cfg) => {
            let (state, restart_rx) = ssh_gateway::RelaySshState::new(ssh_cfg)?;
            ssh_gateway::spawn_revocation_listener(state.clone());
            if let Some(ssh_bind) = state.config.ssh_bind {
                let ssh_listener = tokio::net::TcpListener::bind(ssh_bind).await?;
                let local_ssh = ssh_listener.local_addr()?;
                println!(
                    "AIXNN Relay MagicDNS SSH gateway listening on {local_ssh} (control_plane={})",
                    state.config.control_plane_url
                );
                let gw_state = state.clone();
                tokio::spawn(async move {
                    ssh_gateway::run_ssh_gateway(ssh_listener, gw_state).await;
                });
            }
            (Some(state), restart_rx)
        }
        None => {
            let (_tx, rx) = watch::channel(false);
            (None, rx)
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let restart_for_update = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let restart_flag = restart_for_update.clone();
    tokio::spawn(async move {
        let is_update = shutdown_signal(update_restart_rx).await;
        if is_update {
            restart_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let _ = shutdown_tx.send(true);
    });
    let wait_shutdown = move || {
        let mut rx = shutdown_rx.clone();
        async move {
            while !*rx.borrow() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
        }
    };

    if let Some(ws_bind) = config.ws_bind {
        let listener = tokio::net::TcpListener::bind(ws_bind).await?;
        let local_ws = listener.local_addr()?;
        println!(
            "AIXNN opaque relay WebSocket bridge listening on {local_ws} (max_per_source={})",
            config.ws_max_per_source
        );
        let app = router(ws_relay, ssh_state);
        let hub = orca_bridge::Hub::new(config.registration_key);
        if let (Some(revocations_url), Some(header_file)) = (
            env::var("AIXNN_PERSONAL_REVOCATIONS_URL")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty()),
            env::var("AIXNN_PERSONAL_HEARTBEAT_HEADER_FILE")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty()),
        ) {
            spawn_orca_revocation_poller(hub.clone(), revocations_url, PathBuf::from(header_file));
        }
        let app = match (env::var_os("AIXNN_ORCA_ROUTE"), &tls) {
            (Some(path), Some((_, certificate))) => app
                .merge(orca::routes(path.into(), certificate.clone()))
                .layer(axum::middleware::from_fn_with_state(hub, orca_bridge::intercept)),
            _ => app.route("/ws/orca", get(orca_bridge::endpoint).layer(axum::Extension(hub))),
        };
        if let Some((acceptor, _)) = tls {
            tokio::select! {
                result = tls::serve(listener, app, acceptor) => result?,
                _ = wait_shutdown() => {}
            }
        } else {
            axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
                .with_graceful_shutdown(wait_shutdown())
                .await?;
        }
    } else {
        println!("AIXNN opaque relay WebSocket bridge disabled");
        wait_shutdown().await;
    }

    if restart_for_update.load(std::sync::atomic::Ordering::SeqCst) {
        std::process::exit(updater::SELF_UPDATE_RESTART_EXIT_CODE);
    }

    Ok(())
}

fn parse_bearer_header_file(contents: &str) -> Option<String> {
    for line in contents.lines() {
        let trimmed = line.trim();
        let Some((name, value)) = trimmed.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("authorization") {
            let mut parts = value.split_whitespace();
            if let (Some(scheme), Some(token), None) = (parts.next(), parts.next(), parts.next()) {
                if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
                    return Some(token.to_owned());
                }
            }
        }
    }
    None
}

fn apply_revocation_payload(hub: &orca_bridge::Hub, body: &serde_json::Value) -> bool {
    let Some(ids) = body.get("revoked_orca_ids").and_then(|v| v.as_array()) else {
        return false;
    };
    let parsed: Vec<Uuid> = ids
        .iter()
        .filter_map(|v| v.as_str())
        .filter_map(|s| Uuid::parse_str(s).ok())
        .collect();
    hub.sync_revocations(parsed);
    true
}

/// Periodically pull manually revoked Orca link UUIDs from the control plane so
/// standalone personal relays reject revoked permanent links within seconds.
fn spawn_orca_revocation_poller(hub: orca_bridge::Hub, url: String, header_file: PathBuf) {
    tokio::spawn(async move {
        let Ok(client) = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
        else {
            return;
        };
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            ticker.tick().await;
            let Ok(raw_header) = tokio::fs::read_to_string(&header_file).await else {
                continue;
            };
            let Some(token) = parse_bearer_header_file(&raw_header) else {
                continue;
            };
            let Ok(resp) = client.get(&url).bearer_auth(&token).send().await else {
                continue;
            };
            if !resp.status().is_success() {
                continue;
            }
            if let Ok(payload) = resp.json::<serde_json::Value>().await {
                let _ = apply_revocation_payload(&hub, &payload);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use futures_util::{SinkExt, StreamExt};
    use std::collections::HashMap;
    use tokio_tungstenite::{connect_async, tungstenite::Message};

    fn env_lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key| map.get(key).cloned()
    }

    #[test]
    fn config_validates_key_and_bounds() {
        let valid_key = URL_SAFE_NO_PAD.encode([42u8; 32]);

        let cfg = Config::from_values(&env_lookup(&[(
            "AIXNN_OPAQUE_RELAY_REGISTRATION_KEY",
            &valid_key,
        )]))
        .unwrap();
        assert_eq!(cfg.udp_bind, "0.0.0.0:19443".parse::<SocketAddr>().unwrap());
        assert_eq!(
            cfg.ws_bind,
            Some("0.0.0.0:18082".parse::<SocketAddr>().unwrap())
        );
        assert_eq!(cfg.ws_max_per_source, 16);
        assert_eq!(cfg.registration_key, [42u8; 32]);

        assert!(Config::from_values(&env_lookup(&[])).is_err());
        assert!(Config::from_values(&env_lookup(&[(
            "AIXNN_OPAQUE_RELAY_REGISTRATION_KEY",
            "not-valid-base64!",
        )]))
        .is_err());
        assert!(Config::from_values(&env_lookup(&[(
            "AIXNN_OPAQUE_RELAY_REGISTRATION_KEY",
            &URL_SAFE_NO_PAD.encode([1u8; 16]),
        )]))
        .is_err());
        assert!(Config::from_values(&env_lookup(&[
            ("AIXNN_OPAQUE_RELAY_REGISTRATION_KEY", &valid_key),
            ("AIXNN_OPAQUE_RELAY_WS_MAX_PER_SOURCE", "0"),
        ]))
        .is_err());
        assert!(Config::from_values(&env_lookup(&[
            ("AIXNN_OPAQUE_RELAY_REGISTRATION_KEY", &valid_key),
            ("AIXNN_OPAQUE_RELAY_WS_MAX_PER_SOURCE", "257"),
        ]))
        .is_err());
        assert!(Config::from_values(&env_lookup(&[
            ("AIXNN_OPAQUE_RELAY_REGISTRATION_KEY", &valid_key),
            ("AIXNN_OPAQUE_RELAY_WS_BIND", "disabled"),
            ("AIXNN_OPAQUE_RELAY_WS_MAX_PER_SOURCE", "256"),
        ]))
        .unwrap()
        .ws_bind
        .is_none());
    }

    #[tokio::test]
    async fn health_and_websocket_upgrade_ack_valid_v2_registration() {
        let key = [17u8; 32];
        let relay = opaque_relay::OpaqueRelay::bind("127.0.0.1:0".parse().unwrap(), key)
            .await
            .unwrap();
        let ws_relay = relay.websocket_relay().unwrap().with_source_limit(64);
        relay.spawn();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                router(ws_relay, None).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        // Verify /healthz returns 200 OK over raw HTTP/1.1.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(response.ends_with("ok"));

        // Verify /v1/relay/ws upgrades and returns an AIXACK02 frame for a signed v2 token.
        let route = "standalone-ws-smoke";
        let token = opaque_relay::registration_token(
            &key,
            route,
            opaque_relay::Role::Initiator,
            Utc::now() + chrono::Duration::minutes(5),
        )
        .unwrap();
        let token = URL_SAFE_NO_PAD.decode(token).unwrap();
        let mut packet = Vec::new();
        packet.extend_from_slice(b"AIXRLY02");
        packet.extend_from_slice(&(route.len() as u16).to_be_bytes());
        packet.push(opaque_relay::Role::Initiator as u8);
        packet.extend_from_slice(&(token.len() as u16).to_be_bytes());
        packet.extend_from_slice(route.as_bytes());
        packet.extend_from_slice(&token);

        let ws_url = format!("ws://{addr}/v1/relay/ws");
        let (mut ws, _) = connect_async(&ws_url).await.unwrap();
        ws.send(Message::Binary(packet)).await.unwrap();
        let ack = ws.next().await.unwrap().unwrap().into_data();
        assert_eq!(ack.len(), 8 + 32 + 1);
        assert_eq!(&ack[..8], b"AIXACK02");
        assert_eq!(ack[40], opaque_relay::Role::Initiator as u8);

        server.abort();
    }

    #[test]
    fn config_parses_optional_ssh_gateway_mode() {
        let valid_key = URL_SAFE_NO_PAD.encode([42u8; 32]);
        assert!(Config::from_values(&env_lookup(&[(
            "AIXNN_OPAQUE_RELAY_REGISTRATION_KEY",
            &valid_key,
        )]))
        .unwrap()
        .ssh_gateway
        .is_none());

        // 配置控制面地址但缺少 key_ref 时报错。
        assert!(Config::from_values(&env_lookup(&[
            ("AIXNN_OPAQUE_RELAY_REGISTRATION_KEY", &valid_key),
            ("AIXNN_CONTROL_PLANE_URL", "https://aixnn.com"),
        ]))
        .is_err());

        let with_ssh = Config::from_values(&env_lookup(&[
            ("AIXNN_OPAQUE_RELAY_REGISTRATION_KEY", &valid_key),
            ("AIXNN_CONTROL_PLANE_URL", "https://aixnn.com/"),
            ("AIXNN_RELAY_KEY_REF", "tokyo-edge"),
        ]))
        .unwrap();
        let ssh_cfg = with_ssh.ssh_gateway.unwrap();
        assert_eq!(ssh_cfg.control_plane_url, "https://aixnn.com");
        assert_eq!(ssh_cfg.key_ref, "tokyo-edge");
        assert_eq!(ssh_cfg.allowed_webssh_domain, "aixnn.com");
        assert_eq!(
            ssh_cfg.ssh_bind,
            Some("0.0.0.0:2222".parse::<SocketAddr>().unwrap())
        );
    }

    #[test]
    fn revocation_sync_parses_bearer_file_and_updates_hub() {
        let token = parse_bearer_header_file("Authorization: Bearer abc_123\n").unwrap();
        assert_eq!(token, "abc_123");
        assert!(parse_bearer_header_file("invalid").is_none());

        let hub = orca_bridge::Hub::new([9u8; 32]);
        let id = Uuid::new_v4();
        let payload = serde_json::json!({ "revoked_orca_ids": [id.to_string(), "bad-uuid"] });
        assert!(apply_revocation_payload(&hub, &payload));
        assert!(hub.is_revoked(id.as_bytes()));
    }
}
