//! HTTP and TLS share the gateway port. Only a local peer can use plaintext.
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use std::{io::Write, net::IpAddr, path::Path, sync::Arc, time::Duration};
use tokio::{net::TcpListener, time::timeout};
use tokio_rustls::TlsAcceptor;
use tower_service::Service;

pub(super) fn local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}

pub(crate) fn identity(
    root: &Path,
    device: &str,
    server: &str,
) -> Result<TlsAcceptor, Box<dyn std::error::Error>> {
    crate::tls::initialize();
    let dir = root.join("ai-share");
    std::fs::create_dir_all(&dir)?;
    let cert = dir.join("gateway.crt");
    let key = dir.join("gateway.key");
    // Operators can supply a trusted certificate chain and private key here.
    let (cert, key) = if cert.exists() || key.exists() {
        (cert, key)
    } else {
        let mut names = vec!["localhost".to_owned(), "127.0.0.1".to_owned()];
        if let Some(domain) = reqwest::Url::parse(server)
            .ok()
            .and_then(|u| u.domain().map(str::to_owned))
        {
            names.push(format!(
                "{}.{}",
                device.to_ascii_lowercase().replace('_', "-"),
                domain
            ));
        }
        let mut ips: Vec<_> = super::detect_local_public_ips()
            .into_iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .map(|ip| ip.to_string())
            .collect();
        ips.sort();
        names.extend(ips);
        let id = format!("{:x}", Sha256::digest(names.join(",").as_bytes()));
        let dir = dir.join("tls").join(&id[..16]);
        std::fs::create_dir_all(&dir)?;
        let cert = dir.join("gateway.crt");
        let key = dir.join("gateway.key");
        if !key.exists() && !cert.exists() {
            let pair = rcgen::generate_simple_self_signed(names)?;
            let mut options = std::fs::OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            options
                .open(&key)?
                .write_all(pair.signing_key.serialize_pem().as_bytes())?;
            options.open(&cert)?.write_all(pair.cert.pem().as_bytes())?;
        }
        (cert, key)
    };
    let chain = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, PrivateKeyDer::from_pem_file(key)?)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

pub(super) async fn run(listener: TcpListener, app: axum::Router, tls: Option<TlsAcceptor>) {
    let limit = Arc::new(tokio::sync::Semaphore::new(256));
    loop {
        let Ok((tcp, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let app = app.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut first = [0];
            if !matches!(
                timeout(Duration::from_secs(8), tcp.peek(&mut first)).await,
                Ok(Ok(1))
            ) {
                return;
            }
            if first[0] == 22 {
                if let Some(acceptor) = tls {
                    if let Ok(Ok(io)) = timeout(Duration::from_secs(8), acceptor.accept(tcp)).await
                    {
                        serve(io, app).await;
                    }
                }
            } else if local(peer.ip()) {
                serve(tcp, app).await;
            }
        });
    }
}

async fn serve<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static>(
    io: T,
    app: axum::Router,
) {
    let service = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
        let mut router = app.clone();
        async move { router.call(req.map(axum::body::Body::new)).await }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(15))
        .serve_connection(hyper_util::rt::TokioIo::new(io), service)
        .with_upgrades()
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn gateway_https_and_local_http_share_one_port() {
        for ip in ["192.168.0.1", "127.0.0.1", "fd00::1", "::1"] {
            assert!(local(ip.parse().unwrap()));
        }
        for ip in ["203.0.113.8", "::ffff:203.0.113.8", "2001:db8::1"] {
            assert!(!local(ip.parse().unwrap()));
        }
        let root = std::env::temp_dir().join(format!("aixnn-https-{}", std::process::id()));
        let acceptor = identity(&root, "device1", "https://aixnn.com").unwrap();
        let dir = std::fs::read_dir(root.join("ai-share/tls"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let cert = reqwest::Certificate::from_pem(&std::fs::read(dir.join("gateway.crt")).unwrap())
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().route("/", axum::routing::get(|| async { "ok" }));
        let handle = tokio::spawn(run(listener, app, Some(acceptor)));
        let client = reqwest::Client::builder()
            .no_proxy()
            .resolve("device1.aixnn.com", addr)
            .tls_certs_merge([cert])
            .build()
            .unwrap();
        for url in [
            format!("https://device1.aixnn.com:{}", addr.port()),
            format!("http://{addr}"),
        ] {
            assert_eq!(
                client.get(url).send().await.unwrap().text().await.unwrap(),
                "ok"
            );
        }
        handle.abort();
        std::fs::remove_dir_all(root).unwrap();
    }
}
