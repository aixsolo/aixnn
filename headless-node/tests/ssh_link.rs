//! Local control plane + stock OpenSSH. No public gateway, credentials or external account.
#![cfg(all(unix, feature = "cli"))]
use aixnn_node::cli::{
    sshd::EmbeddedSshServer,
    state::{random_hex, CliStateStore, DaemonHealth, DeviceIdentity, SavedSession},
};
use axum::{routing::post, Json, Router};
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use std::{
    fs,
    process::Command,
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Arc,
    },
};
use tokio::{net::TcpListener, sync::watch};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_link_uses_native_gateway_and_openssh_exec() {
    let temp = tempfile::tempdir().unwrap();
    let store = CliStateStore::open(temp.path().join("state")).unwrap();
    let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let base_url = format!("http://{}/", api.local_addr().unwrap());
    let token = random_hex(16).unwrap();
    let user = format!("mdns-{token}");
    let issued = Arc::new(AtomicUsize::new(0));
    let count = issued.clone();
    // There is deliberately no primary-device status endpoint. A direct
    // OpenSSH link is issued solely by the authenticated token endpoint.
    let app = Router::new()
        .route("/v1/devices/123456789012/ssh-tokens", post(move |Json(input): Json<Value>| {
            let token = token.clone();
            count.fetch_add(1, SeqCst);
            async move {
                assert_eq!(input["allow_web_ssh"],false);
                assert_eq!(input["allow_native_ssh"],true);
                assert_eq!(input["expires_in_seconds"],3600);
                Json(json!({"token_info":{"id":"33cd8e32-c807-44fe-abc0-cdacbceb0450",
                    "token_prefix":&token[..6],"label":"CLI MagicDNS SSH","allow_native_ssh":true,
                    "allow_web_ssh":false,"expires_at":Utc::now()+Duration::hours(1)},
                    "token":token,"magic_dns_host":"client.invalid","ssh_command":"ssh client.invalid",
                    "direct_ssh_command":"do not execute this","direct_ssh_host":"127.0.0.1",
                    "direct_ssh_port":port,"web_url":"https://client.invalid"}))
            }
        }));
    tokio::spawn(async move { axum::serve(api, app).await.unwrap() });
    store
        .save_session(&SavedSession {
            base_url: base_url.clone(),
            access_token: "test-oauth".into(),
            account_id: "owner".into(),
            email: None,
            scope: None,
            expires_at: Utc::now() + Duration::hours(2),
        })
        .unwrap();
    store
        .save_device(&DeviceIdentity {
            device_id: "123456789012".into(),
            base_url,
            display_name: "test".into(),
            owner_account_id: Some("owner".into()),
            install_proof: "b".repeat(64),
            registered: true,
            claimed: true,
        })
        .unwrap();
    let cli = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_aixnn-cli"))
            .env_clear()
            .env("HOME", temp.path())
            .arg("--state-dir")
            .arg(store.dir())
            .args(args)
            .output()
            .unwrap()
    };
    let link = || cli(&["ssh-link", "--json"]);
    assert!(!link().status.success());
    let now = Utc::now().timestamp();
    let mut health = DaemonHealth {
        pid: std::process::id(),
        updated_at_epoch: now,
        signaling_connected: true,
        ssh_disabled: true,
        relay_configured: true,
        relay_ok: true,
        last_publish_ok_epoch: Some(now),
        consecutive_failures: 0,
        last_error: None,
    };
    store.save_health(&health).unwrap();
    assert!(String::from_utf8_lossy(&link().stderr).contains("disabled"));
    health.ssh_disabled = false;
    store.save_health(&health).unwrap();
    assert_eq!(issued.load(SeqCst), 0);
    let output = link();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("client.invalid") && !text.contains("test-oauth"));
    let data: Value = serde_json::from_str(&text).unwrap();
    let args: Vec<String> = serde_json::from_value(data["agent_argv"].clone()).unwrap();
    assert_eq!(args[0], "ssh");
    assert!(data["ssh_command"]
        .as_str()
        .unwrap()
        .ends_with(&format!("-p {port} {user}@127.0.0.1")));
    for file in fs::read_dir(store.dir()).unwrap() {
        assert!(!fs::read_to_string(file.unwrap().path())
            .unwrap()
            .contains(&user[5..]));
    }
    let status = cli(&["status", "--json"]);
    assert!(status.status.success());
    assert!(!String::from_utf8_lossy(&status.stdout).contains(&user[5..]));
    assert_eq!(issued.load(SeqCst), 1);

    // Accept only the ephemeral test username. Exercise the real node's embedded SSH exec path.
    if Command::new("ssh").arg("-V").output().is_err() {
        eprintln!("OpenSSH not installed, skipping the exec part");
        return;
    }
    tokio::spawn(async move {
        let (mut stream, _) = tcp.accept().await.unwrap();
        drop(tcp);
        let (mut bridge, sshd_io) = tokio::io::duplex(65536);
        let (_tx, rx) = watch::channel(false);
        let server = EmbeddedSshServer::new_ephemeral(Arc::new(Vec::new));
        tokio::select! {
            _ = server.serve_ctun_stream(sshd_io,Some(user),rx) => {}
            _ = tokio::io::copy_bidirectional(&mut stream,&mut bridge) => {}
        }
    });
    let config = temp.path().join("config");
    fs::write(&config, "Host *\n  ProxyCommand false\n").unwrap();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::process::Command::new(&args[0])
            .arg("-F")
            .arg(config)
            .arg("-o")
            .arg(format!(
                "UserKnownHostsFile={}",
                temp.path().join("hosts").display()
            ))
            .args(&args[1..])
            .arg("printf agent-ok")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, b"agent-ok");
}
