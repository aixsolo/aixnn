//! Adapter for a stock Orca host, whose advertised pairing URL does not cause
//! an outbound connection. The native runtime still handles pairing and E2EE.
use futures_util::{SinkExt, StreamExt};
use rustls::{
    self,
    pki_types::{pem::PemObject, CertificateDer},
};
use std::{env, sync::Arc, time::Duration};
use tokio::{
    net::TcpStream,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    client_async_tls_with_config, connect_async,
    tungstenite::{client::IntoClientRequest, protocol::WebSocketConfig, Message},
    Connector, MaybeTlsStream, WebSocketStream,
};
use url::Url;

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub async fn connect_host(
    input: &str,
    port: u16,
    ready: Option<tokio::sync::oneshot::Sender<()>>,
    certificate: Option<std::path::PathBuf>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut ready = ready;
    let url = Url::parse(input.trim()).map_err(|_| "Invalid Orca link")?;
    if url.scheme() != "wss"
        || url.path() != "/ws/orca"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !url
            .query_pairs()
            .any(|(k, v)| k == "token" && v.starts_with("orc1_"))
    {
        return Err("Expected a wss:// relay pairing link with /ws/orca?token=…".into());
    }
    let host = url.host_str().ok_or("Missing hostname")?;
    let target = env::var("AIXNN_ORCA_RELAY_IP")
        .ok()
        .map(|ip| ip.parse::<std::net::IpAddr>())
        .transpose()?;
    let tls = if let Some(path) =
        certificate.or_else(|| env::var_os("AIXNN_ORCA_CERT").map(Into::into))
    {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_file(path)?)?;
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Some(Connector::Rustls(Arc::new(config)))
    } else {
        None
    };
    let mut active = JoinSet::new();
    let upstream = format!("ws://127.0.0.1:{port}/ws");
    loop {
        while active.try_join_next().is_some() {}
        if active.len() >= 128 {
            active.join_next().await;
            continue;
        }
        let connect = async {
            let port = url.port_or_known_default().unwrap_or(443);
            let tcp = match target {
                Some(ip) => TcpStream::connect((ip, port)).await,
                None => TcpStream::connect((host, port)).await,
            }
            .map_err(|_| false)?;
            let cfg = WebSocketConfig {
                max_message_size: Some(8 * 1024 * 1024 + 64),
                max_frame_size: Some(8 * 1024 * 1024 + 64),
                ..Default::default()
            };
            let mut request = url.as_str().into_client_request().map_err(|_| false)?;
            request
                .headers_mut()
                .insert("x-orca-host", "1".parse().unwrap());
            client_async_tls_with_config(request, tcp, Some(cfg), tls.clone())
                .await
                .map(|(ws, _)| ws)
                .map_err(|error| {
                    matches!(error,
                        tokio_tungstenite::tungstenite::Error::Http(res) if res.status() == 401
                    )
                })
        };
        let mut remote = match timeout(Duration::from_secs(15), connect).await {
            Ok(Ok(ws)) => ws,
            Ok(Err(true)) => return Err("Pairing link expired or invalid".into()),
            _ => {
                eprintln!("Orca relay unavailable. Check DNS, TLS trust and port. Retrying.");
                sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Some(sender) = ready.take() {
            let _ = sender.send(());
        }
        // A client initiates Orca's hello. Allocate one local connection per
        // hello, then immediately replenish the waiting outbound connection.
        // Send WebSocket pings periodically so Cloudflare Proxy does not drop idle sockets.
        let mut keepalive = tokio::time::interval(Duration::from_secs(30));
        keepalive.tick().await;
        loop {
            tokio::select! {
                _ = keepalive.tick() => {
                    if !matches!(
                        timeout(Duration::from_secs(15), remote.send(Message::Ping(Vec::new()))).await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                }
                next = remote.next() => match next {
                    Some(Ok(msg @ (Message::Text(_) | Message::Binary(_)))) => {
                        active.spawn(bridge(remote, upstream.clone(), msg));
                        break;
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                    _ => {
                        sleep(Duration::from_millis(500)).await;
                        break;
                    }
                }
            }
        }
    }
}

async fn bridge(mut remote: Socket, upstream: String, hello: Message) {
    let Ok(Ok((mut local, _))) = timeout(Duration::from_secs(5), connect_async(upstream)).await
    else {
        eprintln!("Local Orca runtime unavailable. Check its listener port.");
        return;
    };
    if local.send(hello).await.is_err() {
        return;
    }
    let mut keepalive = tokio::time::interval(Duration::from_secs(30));
    keepalive.tick().await;
    loop {
        let (msg, dest) = tokio::select! {
            _ = keepalive.tick() => {
                if !matches!(
                    timeout(Duration::from_secs(15), remote.send(Message::Ping(Vec::new()))).await,
                    Ok(Ok(()))
                ) {
                    break;
                }
                continue;
            }
            msg=local.next()=>(msg,&mut remote),
            msg=remote.next()=>(msg,&mut local),
        };
        match msg {
            Some(Ok(data @ (Message::Text(_) | Message::Binary(_)))) => {
                if !matches!(
                    timeout(Duration::from_secs(30), dest.send(data)).await,
                    Ok(Ok(()))
                ) {
                    break;
                }
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            _ => break,
        }
    }
}
