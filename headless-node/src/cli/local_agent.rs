//! Minimal loopback-only local agent HTTP service.
//!
//! The service is deliberately opt-in: callers construct and serve it explicitly. It
//! has no process execution capability and keeps its bearer token only in memory.

use super::files::{CliDeviceFiles, FileAction, FileRequest};
use axum::{
    extract::{Path, Query, State},
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::net::TcpListener;

const ROOT_ID: &str = "default";
const TOKEN_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_READ_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone)]
struct AppState {
    files: Arc<CliDeviceFiles>,
    token: Arc<String>,
    expires_at: Instant,
}

/// An opt-in local agent service. The returned token is the only credential and is
/// invalidated when this value is dropped or when its short in-memory TTL expires.
pub struct LocalAgent {
    state: AppState,
}

impl LocalAgent {
    pub fn new(root_dir: PathBuf) -> Result<Self, String> {
        Self::with_token_ttl(root_dir, TOKEN_TTL)
    }

    pub fn with_token_ttl(root_dir: PathBuf, ttl: Duration) -> Result<Self, String> {
        let mut bytes = [0_u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| "local agent token unavailable".to_owned())?;
        let token = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(Self {
            state: AppState {
                files: Arc::new(CliDeviceFiles::new(root_dir)?),
                token: Arc::new(token),
                expires_at: Instant::now() + ttl,
            },
        })
    }

    pub fn token(&self) -> &str {
        self.state.token.as_str()
    }

    pub fn router(&self) -> Router {
        Router::new()
            // Keep the unversioned routes for the native CLI smoke tests. The
            // connector-facing contract is versioned under /agent/v1.
            .route("/health", get(health))
            .route("/roots", get(roots))
            .route("/roots/:root_id/list", get(list))
            .route("/roots/:root_id/read", get(read))
            .route("/exec", post(exec_disabled))
            .route("/agent/v1/health", get(health))
            .route("/agent/v1/connection", get(connection))
            .route("/agent/v1/descriptor", get(descriptor))
            .route("/agent/v1/roots", get(roots))
            .route("/agent/v1/list", get(list_compat))
            .route("/agent/v1/read", get(read_compat))
            .route("/agent/v1/search", post(search))
            .route("/agent/v1/write", post(write))
            .route("/agent/v1/mkdir", post(mkdir))
            .route("/agent/v1/exec", post(exec_disabled))
            .with_state(self.state.clone())
    }

    /// Serves only on loopback. Binding port zero is supported for callers that
    /// need an ephemeral test or per-process port.
    pub async fn serve(self, listener: TcpListener) -> Result<(), String> {
        self.serve_with_shutdown(listener, std::future::pending())
            .await
    }

    /// Serves on loopback until `signal` resolves so CLI callers can shut down
    /// cleanly on SIGINT/SIGTERM without dropping in-flight HTTP responses.
    pub async fn serve_with_shutdown<F>(
        self,
        listener: TcpListener,
        signal: F,
    ) -> Result<(), String>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let address = listener
            .local_addr()
            .map_err(|error| format!("local agent listener: {error}"))?;
        if !address.ip().is_loopback() {
            return Err("local agent must bind to loopback".into());
        }
        axum::serve(listener, self.router())
            .with_graceful_shutdown(signal)
            .await
            .map_err(|error| format!("local agent server: {error}"))
    }

    pub async fn bind_and_serve(self, port: u16) -> Result<(), String> {
        let listener = TcpListener::bind(SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port,
        ))
        .await
        .map_err(|error| format!("local agent bind: {error}"))?;
        self.serve(listener).await
    }
}

#[derive(Serialize)]
struct RootInfo {
    id: &'static str,
    name: &'static str,
}

#[derive(Serialize)]
struct ReadResult {
    path: String,
    content_base64: String,
}

#[derive(Deserialize, Default)]
struct PathQuery {
    #[serde(default)]
    path: String,
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({"status": "ok"}))
}

async fn roots(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if authorize(&state, &headers).is_err() {
        return unauthorized();
    }
    Json(json!({"roots": [RootInfo { id: ROOT_ID, name: "workspace" }]})).into_response()
}

async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(root_id): Path<String>,
    Query(query): Query<PathQuery>,
) -> Response {
    if authorize(&state, &headers).is_err() {
        return unauthorized();
    }
    if root_id != ROOT_ID || validate_list_path(&query.path).is_err() {
        return not_found();
    }
    let path = super::files::to_virtual_path(&query.path);
    let response = state.files.execute(
        &binding(),
        &FileRequest {
            request_id: "local-agent-list".into(),
            action: FileAction::List { path },
        },
    );
    match response.error {
        Some(error) => operation_error(error),
        None => Json(json!({"entries": normalize_entries(response.entries)})).into_response(),
    }
}

async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(root_id): Path<String>,
    Query(query): Query<PathQuery>,
) -> Response {
    if authorize(&state, &headers).is_err() {
        return unauthorized();
    }
    if root_id != ROOT_ID || validate_file_path(&query.path).is_err() {
        return not_found();
    }
    let path = super::files::to_virtual_path(&query.path);
    let binding = binding();
    let request_id = "local-agent-read";
    let begin = state.files.execute(
        &binding,
        &FileRequest {
            request_id: request_id.into(),
            action: FileAction::BeginDownload { path: path.clone() },
        },
    );
    let Some(task) = begin.task else {
        return operation_error(begin.error.unwrap_or_else(|| "read failed".into()));
    };
    if task.total_bytes > MAX_READ_BYTES {
        let _ = state.files.execute(
            &binding,
            &FileRequest {
                request_id: request_id.into(),
                action: FileAction::Cancel {
                    task_id: task.task_id,
                },
            },
        );
        return too_large();
    }
    let mut bytes = Vec::with_capacity(task.total_bytes as usize);
    let mut offset = 0;
    while offset < task.total_bytes {
        let chunk = state.files.execute(
            &binding,
            &FileRequest {
                request_id: request_id.into(),
                action: FileAction::DownloadChunk {
                    task_id: task.task_id.clone(),
                    offset,
                },
            },
        );
        let Some(chunk_bytes) = chunk.bytes else {
            cancel_transfer(&state.files, &binding, request_id, &task.task_id);
            return operation_error(chunk.error.unwrap_or_else(|| "read failed".into()));
        };
        if chunk_bytes.is_empty() {
            cancel_transfer(&state.files, &binding, request_id, &task.task_id);
            return operation_error("unexpected end of file".into());
        }
        offset += chunk_bytes.len() as u64;
        bytes.extend_from_slice(&chunk_bytes);
    }
    let finish = state.files.execute(
        &binding,
        &FileRequest {
            request_id: request_id.into(),
            action: FileAction::Finish {
                task_id: task.task_id,
            },
        },
    );
    if let Some(error) = finish.error {
        return operation_error(error);
    }
    Json(ReadResult {
        path: query.path,
        content_base64: STANDARD.encode(bytes),
    })
    .into_response()
}

async fn exec_disabled(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if authorize(&state, &headers).is_err() {
        return unauthorized();
    }
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": "disabled", "code": "approval_required"})),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RootPathRequest {
    root: String,
    #[serde(default)]
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadCompatQuery {
    root: String,
    path: String,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    raw: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchRequest {
    name: String,
    root: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteRequest {
    root: String,
    path: String,
    content: String,
    #[serde(default = "default_encoding")]
    encoding: String,
}

fn default_encoding() -> String {
    "text".to_owned()
}

fn check_root(root: &str) -> Result<(), Response> {
    if matches!(root, ROOT_ID | "workspace") {
        Ok(())
    } else {
        Err(not_found())
    }
}

fn request_id() -> String {
    let mut bytes = [0_u8; 16];
    if getrandom::fill(&mut bytes).is_err() {
        return "local-agent-request".to_owned();
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn connection(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if authorize(&state, &headers).is_err() {
        return unauthorized();
    }
    Json(json!({"connected": true, "transport": "loopback", "protocol_version": 1})).into_response()
}

async fn descriptor(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if authorize(&state, &headers).is_err() {
        return unauthorized();
    }
    Json(json!({
        "version": 1,
        "transport": "loopback",
        "roots": [{"id": ROOT_ID, "name": "workspace"}],
        "capabilities": ["connection", "search", "list", "read", "write", "mkdir"],
        "exec": {"enabled": false, "approval": "required"}
    }))
    .into_response()
}

async fn list_compat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<RootPathRequest>,
) -> Response {
    if authorize(&state, &headers).is_err() {
        return unauthorized();
    }
    if let Err(response) = check_root(&query.root) {
        return response;
    }
    list_path(&state, &query.path)
}

fn list_path(state: &AppState, raw_path: &str) -> Response {
    if validate_list_path(raw_path).is_err() {
        return not_found();
    }
    let response = state.files.execute(
        &binding(),
        &FileRequest {
            request_id: request_id(),
            action: FileAction::List {
                path: super::files::to_virtual_path(raw_path),
            },
        },
    );
    match response.error {
        Some(error) => operation_error(error),
        None => Json(json!({"entries": normalize_entries(response.entries)})).into_response(),
    }
}

async fn read_compat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ReadCompatQuery>,
) -> Response {
    if authorize(&state, &headers).is_err() {
        return unauthorized();
    }
    if let Err(response) = check_root(&query.root) {
        return response;
    }
    if query.limit == Some(0) {
        return bad_request("limit must be positive");
    }
    let is_raw = match query.raw.as_deref() {
        None => false,
        Some("1" | "true") => true,
        Some("0" | "false") => false,
        Some(_) => return bad_request("invalid raw flag"),
    };
    read_path(&state, &query.path, query.offset, query.limit, is_raw).await
}

async fn read_path(
    state: &AppState,
    raw_path: &str,
    offset: Option<usize>,
    limit: Option<usize>,
    is_raw: bool,
) -> Response {
    if validate_file_path(raw_path).is_err() {
        return not_found();
    }
    let path = super::files::to_virtual_path(raw_path);
    let binding = binding();
    let id = request_id();
    let begin = state.files.execute(
        &binding,
        &FileRequest {
            request_id: id.clone(),
            action: FileAction::BeginDownload { path: path.clone() },
        },
    );
    let Some(task) = begin.task else {
        return operation_error(begin.error.unwrap_or_else(|| "read failed".into()));
    };
    if task.total_bytes > MAX_READ_BYTES {
        cancel_transfer(&state.files, &binding, &id, &task.task_id);
        return too_large();
    }
    let mut bytes = Vec::with_capacity(task.total_bytes as usize);
    let mut file_offset = 0;
    while file_offset < task.total_bytes {
        let chunk = state.files.execute(
            &binding,
            &FileRequest {
                request_id: id.clone(),
                action: FileAction::DownloadChunk {
                    task_id: task.task_id.clone(),
                    offset: file_offset,
                },
            },
        );
        let Some(chunk_bytes) = chunk.bytes else {
            cancel_transfer(&state.files, &binding, &id, &task.task_id);
            return operation_error(chunk.error.unwrap_or_else(|| "read failed".into()));
        };
        if chunk_bytes.is_empty() {
            cancel_transfer(&state.files, &binding, &id, &task.task_id);
            return operation_error("unexpected end of file".into());
        }
        file_offset += chunk_bytes.len() as u64;
        bytes.extend_from_slice(&chunk_bytes);
    }
    let finish = state.files.execute(
        &binding,
        &FileRequest {
            request_id: id,
            action: FileAction::Finish {
                task_id: task.task_id,
            },
        },
    );
    if let Some(error) = finish.error {
        return operation_error(error);
    }
    let total_bytes = bytes.len();
    // Apply connector-requested byte slicing after bounded download so large offsets
    // past EOF safely yield an empty slice with accurate metadata instead of panicking.
    let start = offset.unwrap_or(0).min(total_bytes);
    let end = limit.map_or(total_bytes, |n| start.saturating_add(n).min(total_bytes));
    let slice = &bytes[start..end];
    let truncated = end < total_bytes;
    Json(json!({
        "path": raw_path,
        "content_base64": STANDARD.encode(slice),
        "bytes": slice.len(),
        "offset": start,
        "total_bytes": total_bytes,
        "truncated": truncated,
        "raw": is_raw,
    }))
    .into_response()
}

async fn search(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(query): Json<SearchRequest>,
) -> Response {
    if authorize(&state, &headers).is_err() {
        return unauthorized();
    }
    if query.name.is_empty() || query.name.len() > 256 {
        return bad_request("invalid search name");
    }
    if let Some(root) = query.root.as_deref() {
        if let Err(response) = check_root(root) {
            return response;
        }
    }
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let mut pending = vec![String::new()];
    let mut entries = Vec::new();
    while let Some(path) = pending.pop() {
        let response = state.files.execute(
            &binding(),
            &FileRequest {
                request_id: request_id(),
                action: FileAction::List {
                    path: super::files::to_virtual_path(&path),
                },
            },
        );
        if response.error.is_some() {
            continue;
        }
        for entry in response.entries {
            let child = if path.is_empty() {
                entry.name.clone()
            } else {
                format!("{path}/{}", entry.name)
            };
            if entry
                .name
                .to_ascii_lowercase()
                .contains(&query.name.to_ascii_lowercase())
            {
                entries.push(entry.clone());
                if entries.len() >= limit {
                    break;
                }
            }
            if entry.is_dir && child.split('/').count() < 32 {
                pending.push(child);
            }
        }
        if entries.len() >= limit {
            break;
        }
    }
    Json(json!({"entries": normalize_entries(entries)})).into_response()
}

async fn mkdir(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(query): Json<RootPathRequest>,
) -> Response {
    if authorize(&state, &headers).is_err() {
        return unauthorized();
    }
    if let Err(response) = check_root(&query.root) {
        return response;
    }
    if validate_file_path(&query.path).is_err() {
        return not_found();
    }
    let response = state.files.execute(
        &binding(),
        &FileRequest {
            request_id: request_id(),
            action: FileAction::Mkdir {
                path: super::files::to_virtual_path(&query.path),
            },
        },
    );
    match response.error {
        Some(error) => operation_error(error),
        // Return a JSON body on 201 Created so AgentConnectorClient._request() can parse JSON uniformly.
        None => (
            StatusCode::CREATED,
            Json(json!({"created": true, "root": query.root, "path": query.path})),
        )
            .into_response(),
    }
}

async fn write(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(query): Json<WriteRequest>,
) -> Response {
    if authorize(&state, &headers).is_err() {
        return unauthorized();
    }
    if let Err(response) = check_root(&query.root) {
        return response;
    }
    if validate_file_path(&query.path).is_err() {
        return not_found();
    }
    let bytes = if query.encoding == "base64" {
        match STANDARD.decode(query.content.as_bytes()) {
            Ok(bytes) => bytes,
            Err(_) => return bad_request("invalid base64 content"),
        }
    } else if query.encoding == "text" {
        query.content.into_bytes()
    } else {
        return bad_request("encoding must be text or base64");
    };
    if bytes.len() > MAX_READ_BYTES as usize {
        return too_large();
    }
    let total_len = bytes.len();
    let binding = binding();
    let id = request_id();
    let begin = state.files.execute(
        &binding,
        &FileRequest {
            request_id: id.clone(),
            action: FileAction::BeginUpload {
                path: super::files::to_virtual_path(&query.path),
                total_bytes: total_len as u64,
            },
        },
    );
    let Some(task) = begin.task else {
        return operation_error(begin.error.unwrap_or_else(|| "write failed".into()));
    };
    // CliDeviceFiles enforces CHUNK_BYTES (64 KiB) per UploadChunk; split larger writes
    // sequentially and cancel the staging task on error so no .part file or slot leaks.
    let mut upload_offset = 0_u64;
    for part in bytes.chunks(super::files::CHUNK_BYTES) {
        let part_len = part.len() as u64;
        let chunk = state.files.execute(
            &binding,
            &FileRequest {
                request_id: id.clone(),
                action: FileAction::UploadChunk {
                    task_id: task.task_id.clone(),
                    offset: upload_offset,
                    bytes: part.to_vec(),
                },
            },
        );
        if let Some(error) = chunk.error {
            cancel_transfer(&state.files, &binding, &id, &task.task_id);
            return operation_error(error);
        }
        upload_offset += part_len;
    }
    let finish = state.files.execute(
        &binding,
        &FileRequest {
            request_id: id.clone(),
            action: FileAction::Finish {
                task_id: task.task_id.clone(),
            },
        },
    );
    match finish.error {
        Some(error) => {
            cancel_transfer(&state.files, &binding, &id, &task.task_id);
            operation_error(error)
        }
        None => (
            StatusCode::CREATED,
            Json(json!({
                "written": true,
                "root": query.root,
                "path": query.path,
                "bytes": total_len,
            })),
        )
            .into_response(),
    }
}

/// Strip the internal `/srv/aixnn/` virtual root prefix from FileEntry paths so
/// clients can pass listed/searched paths directly back to `/agent/v1/{list,read}`.
fn normalize_entries(mut entries: Vec<super::files::FileEntry>) -> Vec<super::files::FileEntry> {
    for entry in &mut entries {
        if let Some(stripped) = entry.path.strip_prefix("/srv/aixnn/") {
            entry.path = stripped.to_owned();
        } else if entry.path == "/srv/aixnn" {
            entry.path.clear();
        }
    }
    entries
}

/// Best-effort cleanup of an in-flight CliDeviceFiles transfer on error so temporary
/// `.part` staging files and session transfer slots do not remain allocated.
fn cancel_transfer(
    files: &CliDeviceFiles,
    binding: &crate::ctun::GrantBinding,
    request_id: &str,
    task_id: &str,
) {
    let _ = files.execute(
        binding,
        &FileRequest {
            request_id: request_id.to_owned(),
            action: FileAction::Cancel {
                task_id: task_id.to_owned(),
            },
        },
    );
}

fn bad_request(message: &'static str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"error": message}))).into_response()
}

fn binding() -> crate::ctun::GrantBinding {
    crate::ctun::GrantBinding {
        session_grant_id: "local-agent".into(),
        access_grant_id: "local-agent".into(),
        nonce: "local-agent-nonce".into(),
    }
}

fn authorize(state: &AppState, headers: &HeaderMap) -> Result<(), ()> {
    if Instant::now() >= state.expires_at {
        return Err(());
    }
    let Some(value) = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return Err(());
    };
    let Some(candidate) = value.strip_prefix("Bearer ") else {
        return Err(());
    };
    // Hash before comparing to avoid making token length observable, then use
    // a fixed-time byte comparison so the bearer is not exposed to a timing
    // oracle through the loopback service.
    use sha2::{Digest, Sha256};
    let expected = Sha256::digest(state.token.as_bytes());
    let actual = Sha256::digest(candidate.as_bytes());
    let mut difference = 0_u8;
    for (left, right) in actual.iter().zip(expected.iter()) {
        difference |= left ^ right;
    }
    if difference == 0 {
        Ok(())
    } else {
        Err(())
    }
}

fn validate_relative_path(path: &str) -> Result<(), ()> {
    if path.is_empty() || path.len() > 4096 || path.starts_with('/') || path.contains('\\') {
        return Err(());
    }
    if path
        .split('/')
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(());
    }
    Ok(())
}

fn validate_list_path(path: &str) -> Result<(), ()> {
    if path.is_empty() {
        Ok(())
    } else {
        validate_relative_path(path)
    }
}

fn validate_file_path(path: &str) -> Result<(), ()> {
    validate_relative_path(path)
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "unauthorized"})),
    )
        .into_response()
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({"error": "not_found"}))).into_response()
}

fn too_large() -> Response {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        Json(json!({"error": "too_large"})),
    )
        .into_response()
}

fn operation_error(error: String) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn request(uri: &str, token: Option<&str>) -> Request<Body> {
        let mut request = Request::builder().uri(uri).body(Body::empty()).unwrap();
        if let Some(token) = token {
            request
                .headers_mut()
                .insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
        }
        request
    }

    #[tokio::test]
    async fn token_is_required_and_expires() {
        let dir = tempfile::tempdir().unwrap();
        let agent =
            LocalAgent::with_token_ttl(dir.path().to_path_buf(), Duration::from_millis(5)).unwrap();
        let token = agent.token().to_owned();
        let app = agent.router();
        assert_eq!(
            app.clone()
                .oneshot(request("/roots", None))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(
            app.oneshot(request("/roots", Some(&token)))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn traversal_and_wrong_root_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ok.txt"), b"ok").unwrap();
        let agent = LocalAgent::new(dir.path().to_path_buf()).unwrap();
        let token = agent.token().to_owned();
        let app = agent.router();
        let response = app
            .clone()
            .oneshot(request("/roots/default/read?path=../ok.txt", Some(&token)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = app
            .oneshot(request("/roots/other/list?path=", Some(&token)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn versioned_contract_supports_descriptor_search_write_and_mkdir() {
        let dir = tempfile::tempdir().unwrap();
        let agent = LocalAgent::new(dir.path().to_path_buf()).unwrap();
        let token = agent.token().to_owned();
        let app = agent.router();

        let response = app
            .clone()
            .oneshot(request("/agent/v1/descriptor", Some(&token)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/agent/v1/mkdir")
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"root":"workspace","path":"nested"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let mkdir_body: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(mkdir_body["created"], true);
        assert_eq!(mkdir_body["path"], "nested");

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/agent/v1/write")
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"root":"workspace","path":"nested/a.txt","content":"hello","encoding":"text"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let write_body: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(write_body["written"], true);
        assert_eq!(write_body["bytes"], 5);

        let response = app
            .clone()
            .oneshot(request("/agent/v1/search?ignored=1", Some(&token)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/agent/v1/search")
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"name":"a.txt","root":"workspace"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let search_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(search_json["entries"][0]["path"], "nested/a.txt");

        // Verify list returns normalized workspace-relative paths directly usable in read.
        let list_res = app
            .clone()
            .oneshot(request(
                "/agent/v1/list?root=workspace&path=nested",
                Some(&token),
            ))
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        let list_json: serde_json::Value =
            serde_json::from_slice(&list_res.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let listed_path = list_json["entries"][0]["path"].as_str().unwrap();
        assert_eq!(listed_path, "nested/a.txt");

        // Verify offset/limit/raw slicing and bad-query rejections on /agent/v1/read.
        let slice_res = app
            .clone()
            .oneshot(request(
                &format!("/agent/v1/read?root=workspace&path={listed_path}&offset=1&limit=3&raw=1"),
                Some(&token),
            ))
            .await
            .unwrap();
        assert_eq!(slice_res.status(), StatusCode::OK);
        let slice_json: serde_json::Value =
            serde_json::from_slice(&slice_res.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(slice_json["content_base64"], STANDARD.encode(b"ell"));
        assert_eq!(slice_json["bytes"], 3);
        assert_eq!(slice_json["offset"], 1);
        assert_eq!(slice_json["total_bytes"], 5);
        assert_eq!(slice_json["truncated"], true);
        assert_eq!(slice_json["raw"], true);

        let bad_limit = app
            .clone()
            .oneshot(request(
                "/agent/v1/read?root=workspace&path=nested/a.txt&limit=0",
                Some(&token),
            ))
            .await
            .unwrap();
        assert_eq!(bad_limit.status(), StatusCode::BAD_REQUEST);
        let bad_raw = app
            .oneshot(request(
                "/agent/v1/read?root=workspace&path=nested/a.txt&raw=maybe",
                Some(&token),
            ))
            .await
            .unwrap();
        assert_eq!(bad_raw.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn multichunk_write_and_no_clobber_work_across_chunk_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let agent = LocalAgent::new(dir.path().to_path_buf()).unwrap();
        let token = agent.token().to_owned();
        let app = agent.router();

        // Exceed CHUNK_BYTES (64 KiB) to exercise multi-chunk upload & reassembly.
        let payload = vec![0x5a_u8; 130 * 1024 + 17];
        let b64 = STANDARD.encode(&payload);
        let body = serde_json::json!({
            "root": "workspace",
            "path": "large.bin",
            "content": b64,
            "encoding": "base64",
        });
        let write_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/agent/v1/write")
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(write_res.status(), StatusCode::CREATED);
        let write_json: serde_json::Value =
            serde_json::from_slice(&write_res.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(write_json["written"], true);
        assert_eq!(write_json["bytes"], payload.len());

        let read_res = app
            .clone()
            .oneshot(request(
                "/agent/v1/read?root=workspace&path=large.bin",
                Some(&token),
            ))
            .await
            .unwrap();
        assert_eq!(read_res.status(), StatusCode::OK);
        let read_json: serde_json::Value =
            serde_json::from_slice(&read_res.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(read_json["content_base64"], b64);

        // No-clobber: writing to an existing path must fail cleanly without overwriting.
        let clobber_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/agent/v1/write")
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"root":"workspace","path":"large.bin","content":"overwrite","encoding":"text"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(clobber_res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            std::fs::read(dir.path().join("large.bin")).unwrap(),
            payload
        );
    }

    #[tokio::test]
    async fn read_and_exec_are_scoped() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ok.txt"), b"ok").unwrap();
        let agent = LocalAgent::new(dir.path().to_path_buf()).unwrap();
        let token = agent.token().to_owned();
        let response = agent
            .router()
            .oneshot(request("/roots/default/read?path=ok.txt", Some(&token)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&body).contains("b2s="));
        let response = agent
            .router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/exec")
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            String::from_utf8_lossy(&response.into_body().collect().await.unwrap().to_bytes())
                .contains("approval_required")
        );
    }
}
