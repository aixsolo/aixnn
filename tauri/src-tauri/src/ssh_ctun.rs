//! Typed, endpoint-to-endpoint SSH/SFTP requests carried in CTUN.
//!
//! This is intentionally a bounded, policy-gated RPC layer rather than an
//! unbounded shell-over-QUIC feature.  Terminal values on the wire are typed
//! [`TerminalAction`] variants; caller commands are lexically constrained and
//! the existing SFTP implementation remains responsible for target and path
//! validation. Requests are accepted only after CTUN has verified the exact
//! session/access-grant/nonce binding at *both* endpoints.
use crate::{
    ctun::{CtunConnection, CtunError, CtunFrame, CtunStreamKind, GrantBinding},
    ssh_session::{
        self, OperationStatus, SftpOperation, SftpResult, SshCommandResult, SshManager, SshTarget,
        TerminalAction,
    },
};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};

// SFTP payloads are JSON Vec<u8> arrays on the CTUN wire. Keep the raw cap
// below 256 KiB so worst-case high-byte JSON plus framing stays under 1 MiB.
const MAX_REMOTE_FILE_BYTES: usize = 192 * 1024;
const MAX_TIMEOUT_MS: u64 = 60_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum RemoteSshRequest {
    Terminal {
        request_id: String,
        target: SshTarget,
        action: TerminalAction,
        timeout_ms: u64,
    },
    Sftp {
        request_id: String,
        target: SshTarget,
        action: SftpOperation,
        remote_path: String,
        write_bytes: Option<Vec<u8>>,
        #[serde(default)]
        task_id: Option<String>,
        #[serde(default)]
        resume: bool,
        timeout_ms: u64,
    },
}
impl RemoteSshRequest {
    fn id(&self) -> &str {
        match self {
            Self::Terminal { request_id, .. } | Self::Sftp { request_id, .. } => request_id,
        }
    }
    fn kind(&self) -> CtunStreamKind {
        match self {
            Self::Terminal { .. } => CtunStreamKind::Terminal,
            Self::Sftp { .. } => CtunStreamKind::Sftp,
        }
    }
    fn validate(&self) -> Result<(), RemoteSshError> {
        let valid_id = |value: &str| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        };
        if !valid_id(self.id()) {
            return Err(RemoteSshError::Malformed);
        }
        let (target, timeout_ms) = match self {
            Self::Terminal {
                target,
                action,
                timeout_ms,
                ..
            } => {
                if let TerminalAction::Command { command } = action {
                    ssh_session::validate_command(command)
                        .map_err(|_| RemoteSshError::Malformed)?;
                }
                (target, *timeout_ms)
            }
            Self::Sftp {
                target,
                action,
                write_bytes,
                task_id,
                timeout_ms,
                ..
            } => {
                if task_id.as_ref().is_some_and(|value| {
                    value.is_empty()
                        || value.len() > 96
                        || !value
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                }) {
                    return Err(RemoteSshError::Malformed);
                }
                if *action == SftpOperation::Write && write_bytes.as_ref().is_none_or(Vec::is_empty)
                {
                    return Err(RemoteSshError::Malformed);
                }
                if write_bytes
                    .as_ref()
                    .is_some_and(|bytes| bytes.len() > MAX_REMOTE_FILE_BYTES)
                {
                    return Err(RemoteSshError::FileTooLarge);
                }
                (target, *timeout_ms)
            }
        };
        ssh_session::validate_target(target).map_err(|_| RemoteSshError::Malformed)?;
        if !(500..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(RemoteSshError::Malformed);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum RemoteSshResponse {
    Terminal {
        request_id: String,
        value: SshCommandResult,
    },
    Sftp {
        request_id: String,
        value: SftpResult,
    },
    Denied {
        request_id: String,
        message: String,
    },
}
impl RemoteSshResponse {
    fn id(&self) -> &str {
        match self {
            Self::Terminal { request_id, .. }
            | Self::Sftp { request_id, .. }
            | Self::Denied { request_id, .. } => request_id,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RemoteSshError {
    #[error("CTUN transport: {0}")]
    Ctun(#[from] CtunError),
    #[error("remote SSH message is malformed or exceeds the policy bounds")]
    Malformed,
    #[error("remote SFTP transfer exceeds the encrypted RPC file limit")]
    FileTooLarge,
    #[error("received a response for a different request")]
    ResponseMismatch,
    #[error("remote endpoint denied the operation: {0}")]
    Denied(String),
    #[error("remote SSH operation failed: {0}")]
    Execution(String),
}

/// An execution seam makes the transport testable without an SSH daemon. The
/// production implementation below delegates to the same constrained OpenSSH
/// wrapper used for local operations; it never receives raw command text.
pub trait RemoteSshExecutor: Send + Sync {
    fn terminal(
        &self,
        binding: &GrantBinding,
        target: &SshTarget,
        action: TerminalAction,
        timeout: Duration,
    ) -> Result<SshCommandResult, String>;
    #[allow(clippy::too_many_arguments)]
    fn sftp(
        &self,
        binding: &GrantBinding,
        target: &SshTarget,
        action: SftpOperation,
        path: &str,
        bytes: Option<&[u8]>,
        task_id: Option<&str>,
        resume: bool,
        timeout: Duration,
    ) -> Result<SftpResult, String>;
}
pub struct LocalSshExecutor(pub Arc<SshManager>);
impl RemoteSshExecutor for LocalSshExecutor {
    fn terminal(
        &self,
        binding: &GrantBinding,
        target: &SshTarget,
        action: TerminalAction,
        timeout: Duration,
    ) -> Result<SshCommandResult, String> {
        ssh_session::run_terminal_bound(&self.0, target, action, timeout, Some(binding))
            .map_err(|e| e.to_string())
    }
    fn sftp(
        &self,
        binding: &GrantBinding,
        target: &SshTarget,
        action: SftpOperation,
        path: &str,
        bytes: Option<&[u8]>,
        task_id: Option<&str>,
        resume: bool,
        timeout: Duration,
    ) -> Result<SftpResult, String> {
        ssh_session::run_sftp_bound_task(
            &self.0,
            target,
            action,
            path,
            bytes,
            timeout,
            Some(binding),
            task_id,
            resume,
        )
        .map_err(|e| e.to_string())
    }
}
/// Endpoint agent executor that deliberately ignores the peer's host/user/
/// port request. It can only use the endpoint-owned configured target.
pub struct FixedLocalSshExecutor {
    pub manager: Arc<SshManager>,
    pub target: SshTarget,
}
impl RemoteSshExecutor for FixedLocalSshExecutor {
    fn terminal(
        &self,
        binding: &GrantBinding,
        _: &SshTarget,
        action: TerminalAction,
        timeout: Duration,
    ) -> Result<SshCommandResult, String> {
        ssh_session::run_terminal_bound(&self.manager, &self.target, action, timeout, Some(binding))
            .map_err(|error| error.to_string())
    }
    fn sftp(
        &self,
        binding: &GrantBinding,
        _: &SshTarget,
        action: SftpOperation,
        path: &str,
        bytes: Option<&[u8]>,
        task_id: Option<&str>,
        resume: bool,
        timeout: Duration,
    ) -> Result<SftpResult, String> {
        ssh_session::run_sftp_bound_task(
            &self.manager,
            &self.target,
            action,
            path,
            bytes,
            timeout,
            Some(binding),
            task_id,
            resume,
        )
        .map_err(|error| error.to_string())
    }
}

/// Sends one policy-shaped request and waits for its matching encrypted reply.
pub async fn request(
    connection: &CtunConnection,
    binding: GrantBinding,
    request: RemoteSshRequest,
) -> Result<RemoteSshResponse, RemoteSshError> {
    request.validate()?;
    let kind = request.kind();
    let expected_id = request.id().to_owned();
    let payload = serde_json::to_vec(&request).map_err(|_| RemoteSshError::Malformed)?;
    connection
        .send(CtunFrame {
            kind,
            binding: binding.clone(),
            payload,
        })
        .await?;
    let frame = connection.recv().await?;
    if frame.kind != kind || frame.binding != binding {
        return Err(RemoteSshError::ResponseMismatch);
    }
    crate::tool_response::check(&frame.payload).map_err(RemoteSshError::Denied)?;
    let response: RemoteSshResponse =
        serde_json::from_slice(&frame.payload).map_err(|_| RemoteSshError::Malformed)?;
    if response.id() != expected_id {
        return Err(RemoteSshError::ResponseMismatch);
    }
    if let RemoteSshResponse::Denied { message, .. } = &response {
        return Err(RemoteSshError::Denied(message.clone()));
    }
    Ok(response)
}

fn request_matches_capability(request: &RemoteSshRequest, capability: &str) -> bool {
    match request {
        RemoteSshRequest::Terminal { .. } => {
            matches!(capability, "ssh.terminal" | "device.connect")
        }
        RemoteSshRequest::Sftp { action, .. } => {
            (matches!(action, SftpOperation::List | SftpOperation::Read)
                && matches!(capability, "sftp.read" | "device.connect"))
                || (*action == SftpOperation::Write
                    && matches!(capability, "sftp.write" | "device.connect"))
        }
    }
}

/// Serves exactly one request. A caller must couple this with endpoint-local
/// grant/ACL checks before choosing to call it. CTUN independently verifies
/// the same binding before this function sees the payload and before the reply
/// is sent, so a stale connection cannot bypass revocation.
pub async fn serve_once(
    connection: &CtunConnection,
    executor: &dyn RemoteSshExecutor,
) -> Result<(), RemoteSshError> {
    let frame = connection.recv().await?;
    serve_received(connection, frame, executor).await
}
/// Continues a service after an endpoint router has consumed the first exact
/// CTUN frame to choose its typed handler. Callers must not alter or recreate
/// `frame`; its binding has already been authorized by CTUN.
pub async fn serve_received(
    connection: &CtunConnection,
    frame: CtunFrame,
    executor: &dyn RemoteSshExecutor,
) -> Result<(), RemoteSshError> {
    serve_received_with_capability(connection, frame, executor, None).await
}

/// Serves a request only when it matches the active direct-offer capability.
/// This prevents a read-scoped offer from being upgraded by a crafted write.
pub async fn serve_received_with_capability(
    connection: &CtunConnection,
    frame: CtunFrame,
    executor: &dyn RemoteSshExecutor,
    capability: Option<&str>,
) -> Result<(), RemoteSshError> {
    let response = execute_received(frame, executor, capability)?;
    connection.send(response).await?;
    Ok(())
}

/// Synchronous execution for the endpoint's dedicated blocking pool. The
/// router must revalidate current permissions before sending this response.
pub(crate) fn execute_received(
    frame: CtunFrame,
    executor: &dyn RemoteSshExecutor,
    capability: Option<&str>,
) -> Result<CtunFrame, RemoteSshError> {
    if !matches!(frame.kind, CtunStreamKind::Terminal | CtunStreamKind::Sftp) {
        return Err(RemoteSshError::Malformed);
    }
    let request: RemoteSshRequest =
        serde_json::from_slice(&frame.payload).map_err(|_| RemoteSshError::Malformed)?;
    if request.kind() != frame.kind {
        return Err(RemoteSshError::Malformed);
    }
    let request_id = request.id().to_owned();
    let response = match capability {
        Some(expected) if !request_matches_capability(&request, expected) => {
            RemoteSshResponse::Denied {
                request_id,
                message: "remote direct-offer capability does not permit this operation".into(),
            }
        }
        _ => match request.validate() {
            Err(error) => RemoteSshResponse::Denied {
                request_id,
                message: error.to_string(),
            },
            Ok(()) => match request {
                RemoteSshRequest::Terminal {
                    request_id,
                    target,
                    action,
                    timeout_ms,
                } => match executor.terminal(
                    &frame.binding,
                    &target,
                    action,
                    Duration::from_millis(timeout_ms),
                ) {
                    Ok(value) => RemoteSshResponse::Terminal { request_id, value },
                    Err(message) => RemoteSshResponse::Denied {
                        request_id,
                        message,
                    },
                },
                RemoteSshRequest::Sftp {
                    request_id,
                    target,
                    action,
                    remote_path,
                    write_bytes,
                    task_id,
                    resume,
                    timeout_ms,
                } => {
                    let result = if capability == Some("device.connect") {
                        crate::shared_files::directory().and_then(|root| {
                            crate::shared_files::execute(
                                &root,
                                action,
                                &remote_path,
                                write_bytes.as_deref(),
                            )
                        })
                    } else {
                        executor.sftp(
                            &frame.binding,
                            &target,
                            action,
                            &remote_path,
                            write_bytes.as_deref(),
                            task_id.as_deref(),
                            resume,
                            Duration::from_millis(timeout_ms),
                        )
                    };
                    match result {
                        Ok(mut value) => {
                            // JSON framing adds overhead. Never emit a frame that
                            // could exceed CTUN's bounded SFTP payload.
                            if value
                                .bytes
                                .as_ref()
                                .is_some_and(|b| b.len() > MAX_REMOTE_FILE_BYTES)
                            {
                                value.bytes = None;
                                value.status = OperationStatus::Failed;
                                value.message =
                                    "SFTP read exceeds the remote CTUN response limit.".into();
                            }
                            RemoteSshResponse::Sftp { request_id, value }
                        }
                        Err(message) => RemoteSshResponse::Denied {
                            request_id,
                            message,
                        },
                    }
                }
            },
        },
    };
    let payload = serde_json::to_vec(&response).map_err(|_| RemoteSshError::Malformed)?;
    if payload.len() > 1024 * 1024 {
        return Err(RemoteSshError::FileTooLarge);
    }
    Ok(CtunFrame {
        kind: frame.kind,
        binding: frame.binding,
        payload,
    })
}

/// Development-only local wiring probe. It creates two pinned CTUN endpoints
/// on loopback, uses the supplied *already authorized* binding, and runs one
/// fixed OpenSSH diagnostic against `127.0.0.1:22`. It accepts neither a host
/// nor command string. The production path uses the same typed RPC through a
/// real rendezvous endpoint; this helper is deliberately excluded from release
/// builds and exists only for local transport diagnostics.
#[cfg(debug_assertions)]
pub async fn dev_loopback_terminal(
    binding: GrantBinding,
    user: String,
    action: TerminalAction,
    timeout: Duration,
    manager: Arc<SshManager>,
) -> Result<SshCommandResult, RemoteSshError> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()])
        .map_err(|_| RemoteSshError::Malformed)?;
    let certificate = certified.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let server = crate::ctun::CtunEndpoint::bind_pinned_identity(
        certificate.clone(),
        key,
        std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0),
    )?;
    let address = server.local_addr()?;
    let registry = Arc::new(crate::ctun::GrantRegistry::default());
    registry.allow_scoped(binding.clone(), &[CtunStreamKind::Terminal]);
    let server_auth: Arc<dyn crate::ctun::GrantAuthorizer> = registry.clone();
    let executor = LocalSshExecutor(manager);
    let server_task = tokio::spawn(async move {
        let connection = server.accept(server_auth).await?;
        let result = serve_once(&connection, &executor).await;
        // The dev endpoint owns the connection only for this probe; allow the
        // single reply to flush before dropping that ownership.
        tokio::time::sleep(Duration::from_millis(50)).await;
        result
    });
    let client = crate::ctun::pinned_client(certificate)?;
    let connection = crate::ctun::connect_pinned(&client, address, registry).await?;
    let reply = request(
        &connection,
        binding,
        RemoteSshRequest::Terminal {
            request_id: "dev_loopback_terminal".into(),
            target: SshTarget {
                host: "127.0.0.1".into(),
                user,
                port: 22,
            },
            action,
            timeout_ms: timeout.as_millis().clamp(500, MAX_TIMEOUT_MS as u128) as u64,
        },
    )
    .await?;
    server_task
        .await
        .map_err(|error| RemoteSshError::Execution(error.to_string()))??;
    connection.close();
    client.close(0_u32.into(), b"dev probe complete");
    match reply {
        RemoteSshResponse::Terminal { value, .. } => Ok(value),
        _ => Err(RemoteSshError::ResponseMismatch),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctun::{
        connect_pinned, pinned_client, CtunEndpoint, GrantAuthorizer, GrantRegistry,
    };
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
    };

    struct Fake;
    impl RemoteSshExecutor for Fake {
        fn terminal(
            &self,
            _: &GrantBinding,
            _: &SshTarget,
            action: TerminalAction,
            _: Duration,
        ) -> Result<SshCommandResult, String> {
            Ok(SshCommandResult {
                operation_id: "remote-1".into(),
                status: OperationStatus::Completed,
                output: format!("{action:?}"),
                message: "fixed action".into(),
            })
        }
        fn sftp(
            &self,
            _: &GrantBinding,
            _: &SshTarget,
            _: SftpOperation,
            _: &str,
            _: Option<&[u8]>,
            _: Option<&str>,
            _: bool,
            _: Duration,
        ) -> Result<SftpResult, String> {
            Err("Fake executor does not implement SFTP".into())
        }
    }
    fn binding() -> GrantBinding {
        GrantBinding {
            session_grant_id: "session-1".into(),
            access_grant_id: "access-1".into(),
            nonce: "0123456789abcdef".into(),
        }
    }
    fn endpoint() -> (CtunEndpoint, CertificateDer<'static>) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = certified.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        (
            CtunEndpoint::bind_pinned_identity(
                cert.clone(),
                key,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            )
            .unwrap(),
            cert,
        )
    }
    #[tokio::test]
    async fn two_real_quic_peers_carry_only_fixed_terminal_action() {
        let (server, cert) = endpoint();
        let grants = Arc::new(GrantRegistry::default());
        grants.allow_scoped(binding(), &[CtunStreamKind::Terminal]);
        let auth: Arc<dyn GrantAuthorizer> = grants.clone();
        let address = server.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let server_conn = server.accept(auth).await.unwrap();
            let result = serve_once(&server_conn, &Fake).await;
            // Keep the endpoint-owned connection alive until the reply has a
            // scheduling opportunity to reach the peer. Production agents
            // keep it alive for their session lifetime.
            tokio::time::sleep(Duration::from_millis(50)).await;
            result
        });
        let client = pinned_client(cert).unwrap();
        let conn = connect_pinned(&client, address, grants).await.unwrap();
        let reply = request(
            &conn,
            binding(),
            RemoteSshRequest::Terminal {
                request_id: "req_1".into(),
                target: SshTarget {
                    host: "host.example".into(),
                    user: "dev".into(),
                    port: 22,
                },
                action: TerminalAction::CurrentIdentity,
                timeout_ms: 500,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            reply,
            RemoteSshResponse::Terminal {
                value: SshCommandResult {
                    status: OperationStatus::Completed,
                    ..
                },
                ..
            }
        ));
        task.await.unwrap().unwrap();
        conn.close();
        client.close(0_u32.into(), b"done");
    }
    #[test]
    fn rejects_read_offer_escalation_to_write() {
        let request = RemoteSshRequest::Sftp {
            request_id: "write-1".into(),
            target: SshTarget {
                host: "host.example".into(),
                user: "dev".into(),
                port: 22,
            },
            action: SftpOperation::Write,
            remote_path: "/srv/aixnn/payload".into(),
            write_bytes: Some(vec![1]),
            task_id: None,
            resume: false,
            timeout_ms: 500,
        };
        assert!(!request_matches_capability(&request, "sftp.read"));
        assert!(request_matches_capability(&request, "sftp.write"));
    }

    #[test]
    fn rejects_empty_write_and_bounds_high_byte_json_payload() {
        let base = SshTarget {
            host: "host.example".into(),
            user: "dev".into(),
            port: 22,
        };
        for write_bytes in [None, Some(Vec::new())] {
            assert!(RemoteSshRequest::Sftp {
                request_id: "empty-write".into(),
                target: base.clone(),
                action: SftpOperation::Write,
                remote_path: "/srv/aixnn/payload".into(),
                write_bytes,
                task_id: None,
                resume: false,
                timeout_ms: 500,
            }
            .validate()
            .is_err());
        }
        let payload = vec![0xff; MAX_REMOTE_FILE_BYTES];
        let request = RemoteSshRequest::Sftp {
            request_id: "max-write".into(),
            target: base,
            action: SftpOperation::Write,
            remote_path: "/srv/aixnn/payload".into(),
            write_bytes: Some(payload),
            task_id: None,
            resume: false,
            timeout_ms: 500,
        };
        assert!(request.validate().is_ok());
        assert!(serde_json::to_vec(&request).unwrap().len() < 1024 * 1024);
    }

    #[test]
    fn rejects_shell_like_request_id_and_oversize_remote_write() {
        let base = SshTarget {
            host: "host.example".into(),
            user: "dev".into(),
            port: 22,
        };
        assert!(RemoteSshRequest::Terminal {
            request_id: "x;id".into(),
            target: base.clone(),
            action: TerminalAction::SystemInfo,
            timeout_ms: 500
        }
        .validate()
        .is_err());
        assert!(matches!(
            RemoteSshRequest::Sftp {
                request_id: "x".into(),
                target: base,
                action: SftpOperation::Write,
                remote_path: "/srv/aixnn/a".into(),
                write_bytes: Some(vec![0; MAX_REMOTE_FILE_BYTES + 1]),
                task_id: None,
                resume: false,
                timeout_ms: 500
            }
            .validate(),
            Err(RemoteSshError::FileTooLarge)
        ));
    }
}
