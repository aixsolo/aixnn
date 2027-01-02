//! TUN publishes one route for the lifetime of its systemd runtime directory.
//! Only the personal relay owns a TLS listener and the private key.
use axum::{
    body::Body,
    extract::{ConnectInfo, Request},
    http::{header, StatusCode, Uri},
    response::Response,
    routing::any,
    Extension, Router,
};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::{
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU16,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};

#[derive(Clone)]
pub struct Destination(pub SocketAddr, pub String);

#[derive(Clone)]
struct Config {
    path: PathBuf,
    certificate: String,
    limit: Arc<Semaphore>,
}

#[derive(Deserialize)]
struct Route {
    host: String,
    certificate: String,
    ip: Ipv4Addr,
    cidr: ipnet::Ipv4Net,
    port: NonZeroU16,
}

pub fn routes(path: PathBuf, certificate: String) -> Router {
    Router::new()
        .route("/ws/orca", any(proxy))
        .route("/ws/orca/", any(proxy))
        .route("/ws/orca/*tail", any(proxy))
        .layer(Extension(Config {
            path,
            certificate,
            limit: Arc::new(Semaphore::new(128)),
        }))
}

async fn proxy(
    Extension(config): Extension<Config>,
    Extension(Destination(local, sni)): Extension<Destination>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut req: Request,
) -> Result<Response, StatusCode> {
    let denied = StatusCode::NOT_FOUND;
    let bad = StatusCode::BAD_GATEWAY;
    let permit = config
        .limit
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let data = tokio::fs::read(config.path).await.map_err(|_| denied)?;
    let route: Route = serde_json::from_slice(&data).map_err(|_| denied)?;
    let SocketAddr::V4(source) = peer else {
        return Err(denied);
    };
    // Production virtual LANs are /24s from 100.96.0.0/11. Allow a
    // loopback fixture only when both ends of the connection are local.
    let overlay = matches!(route.ip.octets(), [100, 96..=127, _, _]);
    let loopback = local.ip().is_loopback() && source.ip().is_loopback();
    if !(overlay || loopback)
        || route.cidr.prefix_len() != 24
        || local.ip() != route.ip
        || !route.cidr.contains(source.ip())
        || !route.cidr.contains(&route.ip)
        || route.host != sni
        || route.certificate != config.certificate
        || route.port.get() == local.port()
    {
        return Err(denied);
    }
    let suffix = req.uri().path().strip_prefix("/ws/orca").ok_or(denied)?;
    let path = if suffix.is_empty() { "/" } else { suffix };
    let target = match req.uri().query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_owned(),
    };
    *req.uri_mut() = target.parse::<Uri>().map_err(|_| StatusCode::BAD_REQUEST)?;
    let websocket = req
        .headers()
        .get(header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    let client = websocket.then(|| hyper::upgrade::on(&mut req));
    for key in [
        "forwarded",
        "x-forwarded-for",
        "x-real-ip",
        "proxy-authorization",
        "proxy-connection",
    ] {
        req.headers_mut().remove(key);
    }
    req.headers_mut()
        .insert("x-forwarded-prefix", "/ws/orca".parse().unwrap());
    req.headers_mut()
        .insert("x-forwarded-proto", "https".parse().unwrap());
    if !websocket {
        req.headers_mut().remove(header::UPGRADE);
        req.headers_mut()
            .insert(header::CONNECTION, "close".parse().unwrap());
    }
    let upstream = timeout(
        Duration::from_secs(5),
        TcpStream::connect((Ipv4Addr::LOCALHOST, route.port.get())),
    )
    .await
    .map_err(|_| bad)?
    .map_err(|_| bad)?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(upstream))
        .await
        .map_err(|_| bad)?;
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    let mut res = timeout(Duration::from_secs(30), sender.send_request(req))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| bad)?;
    if res.status() == StatusCode::SWITCHING_PROTOCOLS {
        let client = client.ok_or(bad)?;
        let server = hyper::upgrade::on(&mut res);
        tokio::spawn(async move {
            let _permit = permit;
            if let Ok((a, b)) = tokio::try_join!(client, server) {
                let _ =
                    tokio::io::copy_bidirectional(&mut TokioIo::new(a), &mut TokioIo::new(b)).await;
            }
        });
    }
    Ok(res.map(Body::new))
}
