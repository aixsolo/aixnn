//! Short-lived, native-only MagicDNS access for a plain OpenSSH client.
//! Keep issuance in the caller. A daemon, status check or retry must never mint a link.
use super::{api::CliApiClient, daemon::runtime_health, state::CliStateStore};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::time::Duration;

#[derive(Serialize)]
pub struct SshLink {
    pub device_id: String,
    pub token_id: String,
    pub expires_at: DateTime<Utc>,
    pub ssh_command: String,
    pub agent_argv: Vec<String>,
}

impl SshLink {
    pub fn display(&self) {
        println!(
            "MagicDNS SSH (OpenSSH only, keep private, expires {}):",
            self.expires_at.to_rfc3339()
        );
        println!("{}", self.ssh_command);
        println!(
            "Revoke: aixnn-cli ssh-token revoke {} --device {}",
            self.token_id, self.device_id
        );
    }
}

// Only construct command arguments from validated fields, never evaluate server-supplied shell text.
fn gateway_args(host: &str, port: u16, token: &str) -> Result<Vec<String>, String> {
    let valid_host = host.parse::<std::net::IpAddr>().is_ok()
        || (host.len() <= 253
            && host.split('.').all(|s| {
                !s.is_empty()
                    && s.len() <= 63
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }));
    if !valid_host
        || port == 0
        || token.len() != 32
        || !token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("Invalid MagicDNS gateway response".into());
    }
    // Override existing *.aixnn.com ProxyCommand rules. Never reuse a multiplexed
    // connection authenticated with another token.
    Ok(vec![
        "ssh".into(),
        "-o".into(),
        "ProxyCommand=none".into(),
        "-o".into(),
        "ControlPath=none".into(),
        "-p".into(),
        port.to_string(),
        format!("mdns-{token}@{host}"),
    ])
}

pub async fn issue(store: &CliStateStore, wait: bool) -> Result<SshLink, String> {
    let session = store
        .load_session()?
        .filter(|s| s.is_valid())
        .ok_or("Run `aixnn-cli login` before requesting a link.")?;
    #[cfg(unix)]
    if wait {
        super::daemon::resume_enabled_session(store)?;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(h) = runtime_health(store) {
            if h.is_online() {
                if h.ssh_disabled {
                    return Err("SSH is disabled on this node.".into());
                }
                break;
            }
        }
        if !wait || tokio::time::Instant::now() >= deadline {
            return Err(
                "This node is offline. Check `aixnn-cli status` and retry when online.".into(),
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let device = store.load_device()?.ok_or("Device is not registered.")?;
    let id = &device.device_id;
    if !device.claimed
        || !device.registered
        || device.owner_account_id.as_deref() != Some(&session.account_id)
        || device.base_url != session.base_url
        || id.len() != 12
        || !id.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("This node is not claimed by the current account.".into());
    }
    let api = CliApiClient::new(&session.base_url, Some(session.access_token.clone()))?;
    let created = api
        .create_ssh_token(id, "CLI MagicDNS SSH", None, Some(1), true, false)
        .await?;
    let info = created.token_info;
    let token_id = uuid::Uuid::parse_str(&info.id)
        .map_err(|_| "Invalid MagicDNS token ID")?
        .to_string();
    let args = gateway_args(
        created.direct_ssh_host.as_deref().unwrap_or_default(),
        created.direct_ssh_port.unwrap_or_default(),
        &created.token,
    );
    if args.is_err()
        || !info.allow_native_ssh
        || info.allow_web_ssh
        || info.allowed_username.is_some()
        || info.revoked_at.is_some()
        || info.expires_at <= Utc::now()
    {
        let _ = api.revoke_ssh_token(id, &token_id).await;
        return Err("No usable SSH gateway link. Check `aixnn-cli ssh-token list`.".into());
    }
    let mut agent_argv = args?;
    let ssh_command = agent_argv.join(" ");
    agent_argv.splice(
        1..1,
        [
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
        ]
        .map(String::from),
    );
    Ok(SshLink {
        device_id: id.clone(),
        token_id,
        expires_at: info.expires_at,
        ssh_command,
        agent_argv,
    })
}

pub async fn show_after_setup(store: &CliStateStore) {
    match issue(store, true).await {
        Ok(link) => link.display(),
        Err(err) => eprintln!("MagicDNS SSH unavailable: {err}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_fields_cannot_inject_shell_or_ssh_options() {
        let token = "ab".repeat(16);
        for host in [
            "",
            "-F",
            "gw;id",
            "gw\nfoo",
            "gw $(id)",
            "gw@example.org",
            "bad..host",
        ] {
            assert!(gateway_args(host, 22, &token).is_err());
        }
        assert!(gateway_args("gw.example.org", 0, &token).is_err());
        assert!(gateway_args("gw.example.org", 22, "invalid").is_err());
        assert!(gateway_args("::1", 2222, &token).is_ok());
    }
}
