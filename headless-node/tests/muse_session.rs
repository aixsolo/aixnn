//! Exercise the actual detached CLI in a private workspace behind a local CONNECT proxy.
#![cfg(all(unix, feature = "cli"))]

use aixnn_node::cli::state::{CliStateStore, DaemonHealth, DeviceIdentity, SavedSession};
use axum::{
    http::{StatusCode, Uri},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    process::Command,
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
};
use tokio_tungstenite::tungstenite::Message;

struct Session(CliStateStore);

impl Session {
    fn cli(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_aixnn-cli"));
        cmd.env_clear()
            .env("HOME", self.0.dir())
            .env("HOSTNAME", "htch-runtime")
            .arg("--state-dir")
            .arg(self.0.dir());
        cmd
    }

    fn command(&self) -> Command {
        let mut cmd = self.cli();
        cmd.arg("daemon");
        cmd
    }

    async fn health(&self, check: impl Fn(&DaemonHealth) -> bool) -> DaemonHealth {
        let result = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if let Some(h) = self.0.load_health().unwrap().filter(&check) {
                    return h;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await;
        result.unwrap_or_else(|_| panic!("session.log: {}", self.log()))
    }

    fn log(&self) -> String {
        fs::read_to_string(self.0.dir().join("session.log")).unwrap_or_default()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Stop only this fixture's supervisor, even after an assertion failure.
        let _ = fs::remove_file(self.0.dir().join("session.enabled"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn muse_session_reconnects_then_supervises_child_and_honors_stop() {
    let temp = tempfile::tempdir().unwrap();
    let session = Session(CliStateStore::open(temp.path().join("workspace")).unwrap());
    let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = api.local_addr().unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("http://user:fake-secret@{}", proxy.local_addr().unwrap());
    let base_url = format!("http://{addr}/");
    session
        .0
        .save_session(&SavedSession {
            account_id: "owner".into(),
            access_token: "fixture".into(),
            email: None,
            scope: None,
            expires_at: Utc::now() + ChronoDuration::hours(2),
            base_url: base_url.clone(),
        })
        .unwrap();
    session
        .0
        .save_device(&DeviceIdentity {
            device_id: "123456789012".into(),
            display_name: "sandbox".into(),
            base_url,
            install_proof: "a".repeat(64),
            owner_account_id: Some("owner".into()),
            registered: true,
            claimed: true,
        })
        .unwrap();

    let dials = Arc::new(AtomicUsize::new(0));
    let close = Arc::new(Notify::new());
    let attempts = dials.clone();
    let disconnect = close.clone();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = proxy.accept().await {
            let attempts = attempts.clone();
            let disconnect = disconnect.clone();
            tokio::spawn(async move {
                let mut byte = [0];
                if tcp.peek(&mut byte).await.unwrap() == 0 {
                    return;
                }
                if byte[0] != b'C' {
                    let mut upstream = TcpStream::connect(addr).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut upstream).await;
                    return;
                }
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(tcp.read_u8().await.unwrap());
                }
                assert!(head.starts_with(b"CONNECT "));
                let relay = head.starts_with(b"CONNECT 127.0.0.1:12345 ");
                let dial = if relay {
                    0
                } else {
                    attempts.fetch_add(1, SeqCst) + 1
                };
                if dial == 2 {
                    tcp.write_all(b"HTTP/1.1 407 fake-secret\r\n\r\n")
                        .await
                        .unwrap();
                    return;
                }
                tcp.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                if relay {
                    while let Some(Ok(Message::Binary(packet))) = ws.next().await {
                        assert!(packet.starts_with(b"AIXRLY02"));
                        let len = u16::from_be_bytes([packet[8], packet[9]]) as usize;
                        let mut ack = b"AIXACK02".to_vec();
                        ack.extend(Sha256::digest(&packet[13..13 + len]));
                        ack.push(packet[10]);
                        ws.send(Message::Binary(ack)).await.unwrap();
                    }
                    return;
                }
                assert!(ws
                    .next()
                    .await
                    .unwrap()
                    .unwrap()
                    .to_text()
                    .unwrap()
                    .contains("123456789012"));
                ws.send(Message::Text(r#"{"type":"authenticated"}"#.into()))
                    .await
                    .unwrap();
                loop {
                    tokio::select! {
                        _ = disconnect.notified() => {
                            if dial != 1 {
                                let _ = ws.close(None).await;
                            } // First connection drops TCP without a WebSocket Close.
                            break;
                        }
                        incoming = ws.next() => match incoming {
                            Some(Ok(Message::Ping(_))) => { let _ = ws.flush().await; }
                            _ => break,
                        }
                    }
                }
            });
        }
    });

    let first = Arc::new(AtomicUsize::new(0));
    let publications = Arc::new(AtomicUsize::new(0));
    let requests = publications.clone();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = upstream.local_addr().unwrap();
    // One request per TCP connection. Drop two actual endpoint POSTs before
    // any HTTP status line, reproducing reqwest's "error sending request".
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = api.accept().await {
            let requests = requests.clone();
            tokio::spawn(async move {
                let mut line = Vec::new();
                while !line.ends_with(b"\r\n") {
                    let Ok(byte) = socket.read_u8().await else {
                        return;
                    };
                    line.push(byte);
                }
                if line.starts_with(b"POST ")
                    && line.ends_with(b"/endpoint HTTP/1.1\r\n")
                    && matches!(requests.fetch_add(1, SeqCst), 1 | 2)
                {
                    return;
                }
                let mut to_api = TcpStream::connect(backend).await.unwrap();
                to_api.write_all(&line).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut socket, &mut to_api).await;
            });
        }
    });
    let connections = dials.clone();
    let app = Router::new().fallback(move |uri: Uri| {
        let first = first.clone();
        let dials = dials.clone();
        async move {
            let value = match uri.path() {
                "/v1/auth/me" if first.fetch_add(1, SeqCst) == 0 => {
                    return Err(StatusCode::SERVICE_UNAVAILABLE)
                }
                "/v1/auth/me" => json!({"account_id":"owner","email":"test@example.invalid",
                    "password_configured":true,"expires_at":"2099-01-01T00:00:00Z"}),
                "/v1/devices/mine" => json!([]),
                p if p.ends_with("/relay-assignment") && dials.load(SeqCst) == 3 => {
                    return Err(StatusCode::SERVICE_UNAVAILABLE)
                }
                p if p.ends_with("/relay-assignment") => json!({
                    "mode":"managed", "relay_candidate":"127.0.0.1:12345",
                    "relay_websocket_url":"ws://127.0.0.1:12345/relay",
                    "relay_registration": URL_SAFE_NO_PAD.encode([0;40])
                }),
                p if p.ends_with("/endpoint") => {
                    json!({"relay_registration": URL_SAFE_NO_PAD.encode([0;40])})
                }
                p if p.ends_with("/ssh-tokens") => json!({
                    "token_info":{"id":"33cd8e32-c807-44fe-abc0-cdacbceb0450","token_prefix":"abcdef",
                        "label":"SSH","allow_native_ssh":true,"allow_web_ssh":false,
                        "expires_at":Utc::now()+ChronoDuration::hours(1)},
                    "token":"abcdef1234567890abcdef1234567890","magic_dns_host":"client.invalid",
                    "ssh_command":"ignored","direct_ssh_host":"127.0.0.1","direct_ssh_port":2222,"web_url":""
                }),
                p if p.ends_with("/presence") => json!({}),
                _ => return Err(StatusCode::NOT_FOUND),
            };
            Ok(([("connection", "close")], Json(value)))
        }
    });
    tokio::spawn(async move { axum::serve(upstream, app).await.unwrap() });

    let start = if cfg!(target_os = "linux") {
        "install"
    } else {
        "session"
    };
    let mut launcher = session
        .command()
        .env("http_proxy", &proxy_url)
        .arg(start)
        .spawn()
        .unwrap();
    let bootstrap = session.health(|h| h.consecutive_failures == 1).await;
    let online = session.health(|h| h.signaling_connected).await;
    assert!(online.relay_configured && online.relay_ok);
    assert_eq!(bootstrap.pid, online.pid);
    assert!(launcher.wait().unwrap().success());
    tokio::time::timeout(Duration::from_secs(60), async {
        while publications.load(SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    for failures in 1..=2 {
        let h = session.health(|h| h.consecutive_failures == failures).await;
        assert_eq!(h.pid, online.pid);
        assert_eq!(h.last_publish_ok_epoch, online.last_publish_ok_epoch);
        assert!(h
            .last_error
            .as_deref()
            .unwrap()
            .contains("Publish endpoint failed: error sending request"));
        assert!(h.signaling_connected && !h.is_online());
    }
    let renewed = session.health(DaemonHealth::is_online).await;
    assert_eq!(renewed.pid, online.pid);
    assert_eq!(renewed.consecutive_failures, 0);
    assert!(renewed.relay_ok && renewed.last_error.is_none());
    assert!(renewed.last_publish_ok_epoch > online.last_publish_ok_epoch);
    assert_eq!(connections.load(SeqCst), 1);
    assert!(session.log().contains("starting endpoint renewal retry 2"));
    let online = renewed;
    close.notify_one();
    for failures in 1..=3 {
        let h = session.health(|h| h.consecutive_failures == failures).await;
        assert_eq!(h.pid, online.pid);
        assert!(!h.signaling_connected);
        assert_eq!(h.last_publish_ok_epoch, online.last_publish_ok_epoch);
        if failures == 1 {
            assert!(h.last_error.as_ref().unwrap().contains("stream error"));
        }
        if failures == 2 {
            assert!(h.last_error.unwrap().contains("407"));
        }
    }
    let restored = session.health(|h| h.signaling_connected).await;
    assert!(restored.relay_configured && restored.relay_ok);
    assert_eq!(restored.pid, online.pid);
    assert_eq!(restored.consecutive_failures, 0);
    assert!(restored.last_error.is_none());
    assert!(restored.last_publish_ok_epoch > online.last_publish_ok_epoch);
    assert!(session
        .command()
        .env("http_proxy", &proxy_url)
        .arg("session")
        .status()
        .unwrap()
        .success());
    let watchdog = aixnn_node::cli::daemon::session_watchdog_pid(&session.0).unwrap();
    assert_ne!(watchdog, restored.pid);
    for n in 1..=3 {
        assert!(session
            .log()
            .contains(&format!("starting signaling retry {n}")));
    }
    // Reproduce the reported gap: a group signal arrives during the first backoff.
    close.notify_one();
    session
        .health(|h| !h.signaling_connected && h.consecutive_failures == 1)
        .await;
    let pid = i32::try_from(restored.pid).unwrap();
    // SAFETY: verify this fixture owns a separate child group before targeting it.
    assert!(pid > 1);
    assert_eq!(unsafe { libc::getpgid(pid) }, pid);
    assert_eq!(unsafe { libc::kill(-pid, libc::SIGTERM) }, 0);
    let replacement = session
        .health(|h| h.signaling_connected && h.pid != restored.pid)
        .await;
    assert!(session.log().contains("received SIGTERM"));
    assert_eq!(
        aixnn_node::cli::daemon::session_watchdog_pid(&session.0),
        Some(watchdog)
    );
    assert!(session.log().contains("restarting serve"));
    // SAFETY: PID is this fixture's replacement CLI child.
    assert_eq!(
        unsafe { libc::kill(replacement.pid as i32, libc::SIGKILL) },
        0
    );
    let replacement = session
        .health(|h| h.signaling_connected && h.pid != replacement.pid && h.pid != restored.pid)
        .await;
    // A complete session teardown leaves no in-VM supervisor. A fresh
    // shell must restore the pair and record the unclean shutdown.
    let supervisor = i32::try_from(watchdog).unwrap();
    let worker = i32::try_from(replacement.pid).unwrap();
    assert!(supervisor > 1 && worker > 1);
    // SAFETY: both belong to the isolated session created by this fixture.
    assert_eq!(unsafe { libc::getsid(worker) }, supervisor);
    assert_ne!(unsafe { libc::getsid(0) }, supervisor);
    assert_eq!(unsafe { libc::kill(supervisor, libc::SIGKILL) }, 0);
    assert_eq!(unsafe { libc::kill(worker, libc::SIGKILL) }, 0);
    tokio::time::timeout(Duration::from_secs(5), async {
        while aixnn_node::cli::daemon::session_watchdog_pid(&session.0).is_some()
            || aixnn_node::cli::daemon::serve_lock(&session.0)
                .unwrap()
                .is_none()
        {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .unwrap();
    let status = session.cli().args(["status", "--json"]).output().unwrap();
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(
        status["session_interruption"],
        if cfg!(target_os = "linux") {
            "unclean_same_boot"
        } else {
            "unclean_unknown_boot"
        }
    );
    assert!(!status["daemon"]["running"].as_bool().unwrap());
    let resumed = session
        .cli()
        .env("http_proxy", &proxy_url)
        .args(["ssh-link", "--wait", "--json"])
        .output()
        .unwrap();
    assert!(
        resumed.status.success(),
        "{}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    let link: serde_json::Value = serde_json::from_slice(&resumed.stdout).unwrap();
    assert_eq!(link["device_id"], "123456789012");
    assert!(!session.log().contains("abcdef1234567890"));
    let replacement = session
        .health(|h| h.signaling_connected && h.pid != replacement.pid)
        .await;
    assert!(session.log().contains("left no clean shutdown record"));
    if cfg!(target_os = "linux") {
        assert!(session.log().contains("boot=unchanged"));
    }
    assert!(!session.log().contains("fake-secret"));
    assert_eq!(
        session.0.load_device().unwrap().unwrap().device_id,
        "123456789012"
    );
    close.notify_one();
    session
        .health(|h| h.pid == replacement.pid && !h.signaling_connected)
        .await;
    assert!(session.command().arg("stop").status().unwrap().success());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!session.0.dir().join("session.pid").exists());
    assert!(!session.0.dir().join("session.enabled").exists());
    assert!(!session.0.dir().join("session.watchdog.json").exists());
    assert!(aixnn_node::cli::daemon::session_watchdog_pid(&session.0).is_none());
    assert!(!session.0.dir().join("ensure-session.sh").exists());
}
