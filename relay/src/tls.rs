//! Personal nodes terminate WSS locally. Managed nodes can still use nginx.
use axum::{extract::ConnectInfo, Extension, Router};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use std::{env, io, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};
use tokio_rustls::{
    rustls::{
        self,
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    },
    TlsAcceptor,
};

pub fn from_environment() -> Result<Option<(TlsAcceptor, String)>, Box<dyn std::error::Error>> {
    let Some(dir) = env::var_os("AIXNN_RELAY_TLS_DIR") else {
        return Ok(None);
    };
    let dir = std::path::PathBuf::from(dir);
    let cert = CertificateDer::from_pem_file(dir.join("relay.crt"))?;
    let key = PrivateKeyDer::from_pem_file(dir.join("relay.key"))?;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let pin = URL_SAFE_NO_PAD.encode(cert.as_ref());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)?;
    Ok(Some((TlsAcceptor::from(Arc::new(config)), pin)))
}

pub async fn serve(listener: TcpListener, app: Router, tls: TlsAcceptor) -> io::Result<()> {
    let pending = Arc::new(Semaphore::new(128));
    loop {
        let (socket, peer) = listener.accept().await?;
        let Ok(permit) = pending.clone().try_acquire_owned() else {
            continue;
        };
        let tls = tls.clone();
        let app = app.clone();
        let local = socket.local_addr()?;
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(stream)) = timeout(Duration::from_secs(10), tls.accept(socket)).await else {
                return;
            };
            let sni = stream
                .get_ref()
                .1
                .server_name()
                .unwrap_or_default()
                .to_owned();
            let service = TowerToHyperService::new(
                app.layer(Extension(ConnectInfo(peer)))
                    .layer(Extension(crate::orca::Destination(local, sni))),
            );
            // Bound idle headers without terminating long-running SSE responses.
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(15))
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await;
        });
    }
}
