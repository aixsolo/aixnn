//! Local stdio MCP server. It is deliberately a process-local launcher: the
//! profile is revalidated against the durable grant before every tool call.
use crate::{
    domain::{Capability, LocalControlPlane},
    local_state::LocalStateStore,
    ssh_session::{self, SftpOperation, SshManager, SshTarget, TerminalAction},
};
use chrono::Utc;
use serde_json::{json, Value};
use std::{
    io::{self, BufRead, Write},
    path::PathBuf,
    time::Duration,
};

fn app_data_dir() -> PathBuf {
    if let Ok(path) = std::env::var("AIXNN_APP_DATA_DIR") {
        return PathBuf::from(path);
    }
    #[cfg(target_os = "macos")]
    if let Ok(home) = std::env::var("HOME") {
        return macos_app_data_dir(std::path::Path::new(&home));
    }
    #[cfg(target_os = "windows")]
    if let Ok(path) = std::env::var("APPDATA") {
        let app_name = if crate::build_identity::is_production() {
            "aixnn"
        } else {
            crate::build_identity::IDENTIFIER
        };
        return PathBuf::from(path).join(app_name);
    }
    if let Ok(path) = std::env::var("XDG_DATA_HOME") {
        let app_name = if crate::build_identity::is_production() {
            "aixnn"
        } else {
            crate::build_identity::IDENTIFIER
        };
        return PathBuf::from(path).join(app_name);
    }
    let app_name = if crate::build_identity::is_production() {
        "aixnn"
    } else {
        crate::build_identity::IDENTIFIER
    };
    std::env::var("HOME")
        .map(|home| PathBuf::from(home).join(".local/share").join(app_name))
        .unwrap_or_else(|_| {
            PathBuf::from(".").join(if crate::build_identity::is_production() {
                "aixnn-data"
            } else {
                app_name
            })
        })
}

#[cfg(target_os = "macos")]
fn macos_app_data_dir(home: &std::path::Path) -> PathBuf {
    home.join("Library/Application Support")
        .join(crate::build_identity::IDENTIFIER)
}

fn has(scope: &[Capability], capability: Capability) -> bool {
    scope.contains(&capability)
}
fn text_result(value: impl Into<String>) -> Value {
    json!({"content":[{"type":"text","text":value.into()}]})
}
fn error_result(value: impl Into<String>) -> Value {
    json!({"isError":true,"content":[{"type":"text","text":value.into()}]})
}

fn tools(scope: &[Capability]) -> Vec<Value> {
    let mut out = Vec::new();
    if has(scope, Capability::SshTerminal) {
        for (name, description) in [
            ("aixnn_system_info", "Read fixed system information"),
            (
                "aixnn_current_directory",
                "Read the current working directory",
            ),
            ("aixnn_current_identity", "Read the current SSH identity"),
            (
                "aixnn_ssh_command",
                "Run one locally confirmed, lexically bounded SSH command",
            ),
        ] {
            let input_schema = if name == "aixnn_ssh_command" {
                json!({"type":"object","properties":{"command":{"type":"string","minLength":1,"maxLength":4096}},"required":["command"],"additionalProperties":false})
            } else {
                json!({"type":"object","properties":{},"additionalProperties":false})
            };
            out.push(json!({"name":name,"description":description,"inputSchema":input_schema}));
        }
    }
    if has(scope, Capability::SftpRead) {
        out.push(json!({"name":"aixnn_sftp_list","description":"List an allowlisted remote directory","inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}}));
        out.push(json!({"name":"aixnn_sftp_read","description":"Read an allowlisted remote file","inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}}));
    }
    if has(scope, Capability::SftpWrite) {
        out.push(json!({"name":"aixnn_sftp_write","description":"Write bounded text to an allowlisted remote file","inputSchema":{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string","maxLength":1048576}},"required":["path","content"],"additionalProperties":false}}));
    }
    out
}

fn call_current_tool(
    persistence: &LocalStateStore,
    profile_id: &str,
    name: &str,
    arguments: &Value,
    manager: &SshManager,
) -> Value {
    persistence
        .with_existing_policy(|control| call_tool(control, profile_id, name, arguments, manager))
        .unwrap_or_else(|error| error_result(error.to_string()))
}

fn call_tool(
    control: &mut LocalControlPlane,
    profile_id: &str,
    name: &str,
    arguments: &Value,
    manager: &SshManager,
) -> Value {
    let profile = match control.mcp_profile(profile_id) {
        Some(profile) => profile,
        None => return error_result("MCP profile is missing"),
    };
    let scope = match control.effective_mcp_scope(profile_id, Utc::now()) {
        Ok(scope) => scope,
        Err(error) => return error_result(error.to_string()),
    };
    let required_capability = match name {
        "aixnn_system_info"
        | "aixnn_current_directory"
        | "aixnn_current_identity"
        | "aixnn_ssh_command" => Capability::SshTerminal,
        "aixnn_sftp_list" | "aixnn_sftp_read" => Capability::SftpRead,
        "aixnn_sftp_write" => Capability::SftpWrite,
        _ => return error_result("Tool is not granted by the active MCP profile"),
    };
    if !has(&scope, required_capability) {
        return error_result("Tool is not granted by the active MCP profile");
    }
    if let Err(error) = control.authorize_mcp_call(profile_id, Utc::now()) {
        return error_result(error.to_string());
    }
    let target = SshTarget {
        host: profile.host_alias,
        user: profile.target_os_user,
        port: 22,
    };
    let timeout = Duration::from_secs(30);
    let result = match name {
        "aixnn_system_info" if has(&scope, Capability::SshTerminal) => {
            ssh_session::run_terminal(manager, &target, TerminalAction::SystemInfo, timeout)
                .map(|value| value.output)
                .map_err(|error| error.to_string())
        }
        "aixnn_current_directory" if has(&scope, Capability::SshTerminal) => {
            ssh_session::run_terminal(manager, &target, TerminalAction::CurrentDirectory, timeout)
                .map(|value| value.output)
                .map_err(|error| error.to_string())
        }
        "aixnn_current_identity" if has(&scope, Capability::SshTerminal) => {
            ssh_session::run_terminal(manager, &target, TerminalAction::CurrentIdentity, timeout)
                .map(|value| value.output)
                .map_err(|error| error.to_string())
        }
        "aixnn_ssh_command" if has(&scope, Capability::SshTerminal) => arguments
            .get("command")
            .and_then(Value::as_str)
            .ok_or_else(|| "command is required".to_owned())
            .and_then(|command| {
                ssh_session::validate_command(command).map_err(|error| error.to_string())?;
                ssh_session::run_terminal(
                    manager,
                    &target,
                    TerminalAction::Command {
                        command: command.to_owned(),
                    },
                    timeout,
                )
                .map(|value| value.output)
                .map_err(|error| error.to_string())
            }),
        "aixnn_sftp_list" if has(&scope, Capability::SftpRead) => arguments
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "path is required".to_owned())
            .and_then(|path| {
                ssh_session::run_sftp(manager, &target, SftpOperation::List, path, None, timeout)
                    .map(|value| value.entries.join("\n"))
                    .map_err(|error| error.to_string())
            }),
        "aixnn_sftp_read" if has(&scope, Capability::SftpRead) => arguments
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "path is required".to_owned())
            .and_then(|path| {
                ssh_session::run_sftp(manager, &target, SftpOperation::Read, path, None, timeout)
                    .map(|value| {
                        String::from_utf8_lossy(&value.bytes.unwrap_or_default()).into_owned()
                    })
                    .map_err(|error| error.to_string())
            }),
        "aixnn_sftp_write" if has(&scope, Capability::SftpWrite) => arguments
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "path is required".to_owned())
            .and_then(|path| {
                arguments
                    .get("content")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "content is required".to_owned())
                    .and_then(|content| {
                        ssh_session::run_sftp(
                            manager,
                            &target,
                            SftpOperation::Write,
                            path,
                            Some(content.as_bytes()),
                            timeout,
                        )
                        .map(|value| value.message)
                        .map_err(|error| error.to_string())
                    })
            }),
        _ => unreachable!("tool capability was classified above"),
    };
    match result {
        Ok(output) => {
            control.audit.append(
                "MCP tool call",
                format!("profile={profile_id}; tool={name}; status=completed; content=omitted"),
            );
            text_result(output)
        }
        Err(error) => {
            control.audit.append(
                "MCP tool call",
                format!("profile={profile_id}; tool={name}; status=failed; content=omitted"),
            );
            error_result(error.to_string())
        }
    }
}

pub fn serve(profile_id: &str) -> Result<(), String> {
    if profile_id.is_empty() || profile_id.len() > 80 {
        return Err("invalid MCP profile id".into());
    }
    let persistence =
        LocalStateStore::at_app_data_dir(app_data_dir()).map_err(|error| error.to_string())?;
    let manager = SshManager::default();
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = line.map_err(|error| error.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let request: Value =
            serde_json::from_str(&line).map_err(|_| "invalid MCP JSON-RPC request")?;
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        let response = match method {
            "notifications/initialized" => None,
            "initialize" => Some(
                json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"aixnn-local","version":"0.2.0"}}}),
            ),
            "tools/list" => {
                let result = persistence
                    .with_existing_policy_read(|control| {
                        match control.effective_mcp_scope(profile_id, Utc::now()) {
                            Ok(scope) => json!({"tools":tools(&scope)}),
                            Err(error) => error_result(error.to_string()),
                        }
                    })
                    .unwrap_or_else(|error| error_result(error.to_string()));
                Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
            }
            "tools/call" => {
                let params = request.get("params").cloned().unwrap_or_else(|| json!({}));
                let name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let args = params.get("arguments").cloned().unwrap_or(Value::Null);
                let result = call_current_tool(&persistence, profile_id, &name, &args, &manager);
                Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
            }
            _ => Some(
                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"method not found"}}),
            ),
        };
        if let Some(response) = response {
            let mut stdout = io::stdout().lock();
            writeln!(
                stdout,
                "{}",
                serde_json::to_string(&response)
                    .map_err(|_| "MCP response serialization failed")?
            )
            .map_err(|error| error.to_string())?;
            stdout.flush().map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

/// 直接以 stdio 模式启动已启用的 `aix-control mcp --stdio` 进程（零硬编码透传，随组件自更新同步演进）。
pub fn serve_aix_control_stdio() -> Result<(), String> {
    let data_dir = app_data_dir();
    let cfg = crate::aix_control_sidecar::load_component_config(&data_dir);
    if !cfg.enabled {
        return Err(
            "aix-control component is disabled on this device; enable it in AIXNN settings first"
                .into(),
        );
    }
    let (bin, _) = crate::aix_control_sidecar::resolve_aix_control_binary(&data_dir).ok_or_else(
        || "aix-control binary not found; enable the component in AIXNN to download from dive.aixuc.com".to_owned(),
    )?;
    let status = std::process::Command::new(&bin)
        .args(["mcp", "--stdio"])
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status()
        .map_err(|e| format!("Failed launching aix-control mcp --stdio ({}): {e}", bin.display()))?;
    if !status.success() {
        return Err(format!("aix-control mcp --stdio exited with {status}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{AccountId, DeviceStatus, McpProfile, Role};
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    static NEXT_TEST_STORE: AtomicU64 = AtomicU64::new(0);

    #[cfg(target_os = "macos")]
    #[test]
    fn mcp_uses_the_compiled_app_data_namespace() {
        assert_eq!(
            macos_app_data_dir(std::path::Path::new("/Users/example")),
            std::path::Path::new("/Users/example/Library/Application Support")
                .join(crate::build_identity::IDENTIFIER)
        );
    }

    fn test_store() -> (PathBuf, LocalStateStore) {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT_TEST_STORE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aixnn-mcp-state-{}-{suffix}-{sequence}",
            std::process::id()
        ));
        let store = LocalStateStore::at_app_data_dir(path.clone()).unwrap();
        (path, store)
    }

    fn active_profile() -> (LocalControlPlane, AccountId, String) {
        let mut control = LocalControlPlane::new("AX-3817-6420", "mcp-process-proof");
        let owner = control.create_account("owner", Role::Member);
        let subject = control.create_account("subject", Role::Member);
        control.claim_device(&owner.id, true, None).unwrap();
        let grant = control
            .issue_grant(&owner.id, &subject.id, vec![Capability::SshTerminal], false)
            .unwrap();
        control
            .create_mcp_profile(McpProfile {
                id: "diagnostics".into(),
                account: subject.id,
                device: control.device.id.clone(),
                grant_id: grant.id.clone(),
                target_os_user: "dev".into(),
                host_alias: "lab".into(),
                scope: vec![Capability::SshTerminal],
                expires_at: Utc::now() + chrono::Duration::minutes(1),
                revoked: false,
            })
            .unwrap();
        (control, owner.id, grant.id)
    }

    fn error_text(value: &Value) -> &str {
        value["content"][0]["text"].as_str().unwrap()
    }

    #[test]
    fn tool_catalog_is_exactly_scope_bounded() {
        let catalog = tools(&[Capability::SshTerminal]);
        assert_eq!(catalog.len(), 4);
        assert!(catalog.iter().all(|tool| tool
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .starts_with("aixnn_")));
        assert!(super::tools(&[Capability::SftpRead])
            .iter()
            .any(|tool| tool["name"] == "aixnn_sftp_read"));
        assert!(super::tools(&[]).is_empty());
    }

    #[test]
    fn launcher_reads_the_persisted_device_identity() {
        let (path, store) = test_store();
        let control = LocalControlPlane::new("AX-different-device", "proof-never-persisted");
        store.save(&control).unwrap();
        let device_id = store
            .with_existing_policy_read(|current| current.device.id.0.clone())
            .unwrap();
        assert_eq!(device_id, "AX-different-device");
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn running_server_revalidates_profile_grant_and_device_revocations() {
        let manager = SshManager::default();
        for revocation in ["profile", "grant", "device"] {
            let (path, store) = test_store();
            let (control, owner, grant_id) = active_profile();
            store.save(&control).unwrap();

            // This models a server that has already accepted a prior request.
            let first =
                call_current_tool(&store, "diagnostics", "not-a-tool", &Value::Null, &manager);
            assert!(first["isError"].as_bool().unwrap());
            assert_eq!(
                error_text(&first),
                "Tool is not granted by the active MCP profile"
            );

            let mut revoker = store
                .load_or_initialize("AX-3817-6420", "desktop-process-proof")
                .unwrap();
            match revocation {
                "profile" => revoker.revoke_mcp_profile("diagnostics").unwrap(),
                "grant" => revoker.revoke_grant(&owner, &grant_id).unwrap(),
                "device" => {
                    revoker
                        .transition_device_and_revoke(DeviceStatus::Suspended)
                        .unwrap();
                }
                _ => unreachable!(),
            }
            store.save(&revoker).unwrap();

            let denied = call_current_tool(
                &store,
                "diagnostics",
                "aixnn_system_info",
                &Value::Null,
                &manager,
            );
            assert!(denied["isError"].as_bool().unwrap());
            let expected = match revocation {
                "profile" => "ProfileRevoked",
                "grant" => "GrantRevoked",
                "device" => "DeviceNotActive",
                _ => unreachable!(),
            };
            assert_eq!(error_text(&denied), expected);
            fs::remove_dir_all(path).unwrap();
        }
    }

    #[test]
    fn failed_tool_call_returns_mcp_error_without_serializing_arguments() {
        let (path, store) = test_store();
        let (control, _, _) = active_profile();
        store.save(&control).unwrap();
        let manager = SshManager::default();
        let arguments = json!({"content":"private-call-content"});
        let response = call_current_tool(&store, "diagnostics", "not-a-tool", &arguments, &manager);
        assert!(response["isError"].as_bool().unwrap());
        assert_eq!(
            error_text(&response),
            "Tool is not granted by the active MCP profile"
        );
        let durable = fs::read_to_string(path.join("local-policy-state.json")).unwrap();
        assert!(!durable.contains("private-call-content"));
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn mcp_unknown_tools_do_not_consume_a_limited_grant() {
        let mut control = LocalControlPlane::new("AX-3817-6420", "mcp-process-proof");
        let owner = control.create_account("owner", Role::Member);
        let subject = control.create_account("subject", Role::Member);
        control.claim_device(&owner.id, true, None).unwrap();
        let grant = control
            .issue_grant_limited(
                &owner.id,
                &subject.id,
                vec![Capability::SshTerminal],
                false,
                None,
                Some(1),
            )
            .unwrap();
        control
            .create_mcp_profile(McpProfile {
                id: "limited".into(),
                account: subject.id,
                device: control.device.id.clone(),
                grant_id: grant.id,
                target_os_user: "dev".into(),
                host_alias: "lab".into(),
                scope: vec![Capability::SshTerminal],
                expires_at: Utc::now() + chrono::Duration::minutes(1),
                revoked: false,
            })
            .unwrap();
        let manager = SshManager::default();
        let unknown = call_tool(
            &mut control,
            "limited",
            "not-a-tool",
            &Value::Null,
            &manager,
        );
        assert!(unknown["isError"].as_bool().unwrap());
        let known = call_tool(
            &mut control,
            "limited",
            "aixnn_system_info",
            &Value::Null,
            &manager,
        );
        assert_ne!(error_text(&known), "GrantUsageExhausted");
        let exhausted = call_tool(
            &mut control,
            "limited",
            "aixnn_system_info",
            &Value::Null,
            &manager,
        );
        assert_eq!(error_text(&exhausted), "GrantUsageExhausted");
    }
}
