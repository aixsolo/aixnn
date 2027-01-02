//! Local integration smoke test. Build the standalone relay first and pass
//! its absolute path as AIXNN_TEST_RELAY_BIN. No account or external IP needed.
use aixnn_node::opaque_relay::{OpaqueRelaySocket, RelayRole};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use std::{
    net::TcpListener,
    process::{Child, Command},
    time::Duration,
};

struct Relay(Child);
impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
#[ignore = "requires AIXNN_TEST_RELAY_BIN and OpenSSL 1.1.1+"]
async fn pinned_self_signed_wss_registration() {
    let temp = tempfile::tempdir().unwrap();
    let host = format!("urelay-{}.tun.aixnn.com", uuid::Uuid::new_v4());
    let cert = || {
        assert!(Command::new("openssl")
            .current_dir(temp.path())
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "1",
                "-subj",
                &format!("/CN={host}"),
                "-addext",
                &format!("subjectAltName=DNS:{host}"),
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "extendedKeyUsage=serverAuth",
                "-keyout",
                "relay.key",
                "-out",
                "relay.crt"
            ])
            .status()
            .unwrap()
            .success());
        let der = Command::new("openssl")
            .current_dir(temp.path())
            .args(["x509", "-in", "relay.crt", "-outform", "DER"])
            .output()
            .unwrap();
        assert!(der.status.success());
        URL_SAFE_NO_PAD.encode(der.stdout)
    };
    let wrong = cert();
    let correct = cert();
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let key = [37u8; 32];
    let _guard = Relay(
        Command::new(std::env::var("AIXNN_TEST_RELAY_BIN").unwrap())
            .env_clear()
            .env("AIXNN_OPAQUE_RELAY_BIND", addr.to_string())
            .env("AIXNN_OPAQUE_RELAY_WS_BIND", addr.to_string())
            .env(
                "AIXNN_OPAQUE_RELAY_REGISTRATION_KEY",
                URL_SAFE_NO_PAD.encode(key),
            )
            .env("AIXNN_RELAY_TLS_DIR", temp.path())
            .env("AIXNN_ORCA_ROUTE", temp.path().join("orca.json"))
            .spawn()
            .unwrap(),
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while tokio::net::TcpStream::connect(addr).await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let route = "personal-wss-smoke-test";
    let expiry = (chrono::Utc::now().timestamp() as u64 + 120).to_be_bytes();
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
    mac.update(b"aixnn-opaque-relay-registration-v2\0");
    mac.update(&expiry);
    mac.update(&[RelayRole::Target as u8]);
    mac.update(route.as_bytes());
    let registration =
        URL_SAFE_NO_PAD.encode([&expiry[..], &mac.finalize().into_bytes()[..]].concat());
    for (pin, expected) in [(&wrong, false), (&correct, true)] {
        let (socket, _) = OpaqueRelaySocket::bind(addr, route, RelayRole::Target, None).unwrap();
        socket
            .set_websocket_url(&format!(
                "wss://{host}:{}/v1/relay/ws/pinned/{pin}",
                addr.port()
            ))
            .unwrap();
        // Drive the receive loop like Quinn's EndpointDriver to process the ACK.
        let recv_socket = socket.clone();
        let reader = tokio::spawn(async move {
            use quinn::AsyncUdpSocket;
            let mut payload = [0u8; 2048];
            let mut bufs = [std::io::IoSliceMut::new(&mut payload)];
            let mut metadata = [quinn::udp::RecvMeta::default()];
            std::future::poll_fn(|cx| recv_socket.poll_recv(cx, &mut bufs, &mut metadata)).await
        });
        let result = socket.register_websocket(&registration).await;
        reader.abort();
        assert_eq!(result.is_ok(), expected, "{result:?}");
        socket.close();
    }
    // Exercise the same TLS socket with a loopback stand-in for a TUN IP.
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::{
        client_async_tls_with_config,
        tungstenite::{Error, Message},
        Connector,
    };
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(URL_SAFE_NO_PAD.decode(&correct).unwrap().into())
        .unwrap();
    let tls = std::sync::Arc::new(
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth(),
    );
    let connect = || {
        let tls = tls.clone();
        let url = format!("wss://{host}:{}/ws/orca?test=1", addr.port());
        async move {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            client_async_tls_with_config(url, tcp, None, Some(Connector::Rustls(tls))).await
        }
    };
    let file = temp.path().join("orca.json");
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let publish = |ip: &str, pin: &str| {
        let route = serde_json::json!({"ip":ip,"host":host,"certificate":pin,"cidr":"127.0.0.0/24","port":upstream.local_addr().unwrap().port()});
        std::fs::write(&file, route.to_string()).unwrap();
    };
    for (ip, pin) in [("127.0.0.2", &correct), ("127.0.0.1", &wrong)] {
        publish(ip, pin);
        assert!(matches!(connect().await,Err(Error::Http(res)) if res.status()==404));
    }
    publish("127.0.0.1", &correct);
    let echo = tokio::spawn(async move {
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
        let (socket, _) = upstream.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_hdr_async(socket, |req: &Request, res: Response| {
            assert_eq!(req.uri(), "/?test=1");
            assert_eq!(req.headers()["x-forwarded-prefix"], "/ws/orca");
            Ok(res)
        })
        .await
        .unwrap();
        let message = ws.next().await.unwrap().unwrap();
        ws.send(message).await.unwrap();
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut ws, _) = connect().await.unwrap();
        let msg = Message::Text("test".into());
        ws.send(msg.clone()).await.unwrap();
        assert_eq!(ws.next().await.unwrap().unwrap(), msg);
        echo.await.unwrap();
    })
    .await
    .unwrap();
    std::fs::remove_file(file).unwrap();
    assert!(matches!(connect().await,Err(Error::Http(res)) if res.status()==404));
}
