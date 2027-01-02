//! Platform administration and exact-node opaque relay assignment.
//! Personal nodes receive only their own key during single-use enrollment.
use super::*;
mod personal;
use axum::extract::Query;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/personal-relay",
            get(personal::status).post(personal::create),
        )
        .route("/v1/orca/link", post(orca_link))
        .route("/v1/orca/links", get(orca_links_list))
        .route("/v1/orca/links/:id/revoke", post(orca_link_revoke))
        .route("/v1/personal-relay/enroll", post(personal::enroll))
        .route("/v1/personal-relay/heartbeat", post(personal::heartbeat))
        .route(
            "/v1/personal-relay/orca-revocations",
            get(personal::orca_revocations),
        )
        .route("/v1/personal-relay/:id", post(personal::change))
        .route("/v1/admin/session", get(session))
        .route("/v1/admin/users", get(users))
        .route("/v1/admin/relay-servers", get(list).post(create))
        .route("/v1/admin/relay-servers/probe", post(probe_all))
        .route(
            "/v1/admin/relay-servers/update-all",
            post(update_all_relays),
        )
        .route("/v1/admin/relay-servers/:id", patch(update).delete(delete))
        .route("/v1/admin/relay-servers/:id/probe", post(probe_one))
        .route("/v1/admin/relay-servers/:id/update", post(update_one_relay))
        .route("/v1/devices/:id/relay-assignment", post(assignment))
        .route_layer(axum::middleware::from_fn(no_store))
}
async fn no_store(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

#[derive(Clone, Default)]
pub struct Config {
    pub admins: HashSet<Uuid>,
    pub keys: HashMap<String, [u8; 32]>,
}
impl Config {
    pub fn from_values(value: &impl Fn(&str) -> Option<String>) -> Result<Self, &'static str> {
        let mut admins = HashSet::new();
        if let Some(raw) = value("AIXNN_PLATFORM_ADMIN_ACCOUNT_IDS") {
            for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                admins.insert(
                    entry
                        .parse()
                        .map_err(|_| "invalid platform admin account UUID")?,
                );
            }
        }
        let raw: HashMap<String, String> = match value("AIXNN_RELAY_REGISTRATION_KEYS") {
            None => HashMap::new(),
            Some(raw) => serde_json::from_str(&raw)
                .map_err(|_| "relay registration keys must be a JSON object")?,
        };
        if raw.len() > 256 || admins.len() > 256 {
            return Err("too many relay keys or platform admins");
        }
        let mut keys = HashMap::new();
        for (reference, encoded) in raw {
            if !valid_key_ref(&reference) {
                return Err("invalid relay key reference");
            }
            let decoded = URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| "relay keys must be URL-safe unpadded Base64")?;
            keys.insert(
                reference,
                decoded
                    .try_into()
                    .map_err(|_| "relay keys must decode to 32 bytes")?,
            );
        }
        Ok(Self { admins, keys })
    }
}
fn valid_key_ref(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

#[derive(Clone, Serialize)]
pub struct RelayRuntimeSnapshot {
    pub connected: bool,
    pub running_version: Option<String>,
    pub platform: Option<String>,
    pub ssh_gateway_enabled: bool,
    pub self_update_supported: bool,
    pub started_at: Option<DateTime<Utc>>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub update_state: Option<String>,
    pub update_target_version: Option<String>,
    pub update_message: Option<String>,
    pub update_updated_at: Option<DateTime<Utc>>,
}

#[derive(Default)]
struct RelayRuntimeEntry {
    conn_id: u64,
    connected: bool,
    cmd_tx: Option<mpsc::Sender<String>>,
    running_version: Option<String>,
    platform: Option<String>,
    ssh_gateway_enabled: bool,
    self_update_supported: bool,
    started_at: Option<DateTime<Utc>>,
    last_seen_at: Option<DateTime<Utc>>,
    update_state: Option<String>,
    update_target_version: Option<String>,
    update_message: Option<String>,
    update_updated_at: Option<DateTime<Utc>>,
}

impl RelayRuntimeEntry {
    fn snapshot(&self) -> RelayRuntimeSnapshot {
        RelayRuntimeSnapshot {
            connected: self.connected,
            running_version: self.running_version.clone(),
            platform: self.platform.clone(),
            ssh_gateway_enabled: self.ssh_gateway_enabled,
            self_update_supported: self.self_update_supported,
            started_at: self.started_at,
            last_seen_at: self.last_seen_at,
            update_state: self.update_state.clone(),
            update_target_version: self.update_target_version.clone(),
            update_message: self.update_message.clone(),
            update_updated_at: self.update_updated_at,
        }
    }
}

#[derive(Default)]
struct RelayRuntimeInner {
    next_conn_id: u64,
    nodes: HashMap<Uuid, RelayRuntimeEntry>,
}

/// Tracks connected Relay nodes' live running versions, update states, and outbound command channels
/// over `/v1/internal/relay/events-ws` so `/aixadmin` can trigger zero-SSH rolling updates.
#[derive(Clone, Default)]
pub struct RelayRuntimeHub {
    inner: Arc<Mutex<RelayRuntimeInner>>,
}

impl RelayRuntimeHub {
    pub(crate) async fn register_connection(&self, node_id: Uuid) -> (u64, mpsc::Receiver<String>) {
        let (tx, rx) = mpsc::channel(32);
        let mut guard = self.inner.lock().await;
        guard.next_conn_id = guard.next_conn_id.wrapping_add(1);
        let conn_id = guard.next_conn_id;
        let entry = guard.nodes.entry(node_id).or_default();
        entry.conn_id = conn_id;
        entry.connected = true;
        entry.cmd_tx = Some(tx);
        entry.last_seen_at = Some(Utc::now());
        (conn_id, rx)
    }

    pub(crate) async fn disconnect(&self, node_id: Uuid, conn_id: u64) {
        let mut guard = self.inner.lock().await;
        if let Some(entry) = guard.nodes.get_mut(&node_id) {
            if entry.conn_id == conn_id {
                entry.connected = false;
                entry.cmd_tx = None;
            }
        }
    }

    pub(crate) async fn record_hello(
        &self,
        node_id: Uuid,
        version: String,
        platform: String,
        ssh_gateway_enabled: bool,
        self_update_supported: bool,
        started_at: Option<DateTime<Utc>>,
    ) {
        let mut guard = self.inner.lock().await;
        let entry = guard.nodes.entry(node_id).or_default();
        let prev_version = entry.running_version.as_deref();
        let was_restarting = entry.update_state.as_deref() == Some("restarting");
        if prev_version.is_some_and(|v| v != version) || was_restarting {
            entry.update_state = Some("idle".into());
            entry.update_target_version = None;
            entry.update_message = None;
            entry.update_updated_at = Some(Utc::now());
        }
        entry.connected = true;
        entry.running_version = Some(version);
        entry.platform = Some(platform);
        entry.ssh_gateway_enabled = ssh_gateway_enabled;
        entry.self_update_supported = self_update_supported;
        entry.started_at = started_at;
        entry.last_seen_at = Some(Utc::now());
    }

    pub(crate) async fn record_update_status(
        &self,
        node_id: Uuid,
        state: String,
        target_version: Option<String>,
        message: Option<String>,
    ) {
        let mut guard = self.inner.lock().await;
        let entry = guard.nodes.entry(node_id).or_default();
        entry.last_seen_at = Some(Utc::now());
        entry.update_state = Some(state);
        if let Some(ver) = target_version {
            entry.update_target_version = Some(ver);
        }
        entry.update_message = message;
        entry.update_updated_at = Some(Utc::now());
    }

    pub(crate) async fn send_update_command(
        &self,
        node_id: Uuid,
        target_version: Option<String>,
        payload: String,
    ) -> Result<(), &'static str> {
        let tx = {
            let mut guard = self.inner.lock().await;
            let Some(entry) = guard.nodes.get_mut(&node_id) else {
                return Err("relay_offline");
            };
            if !entry.connected {
                return Err("relay_offline");
            }
            if !entry.self_update_supported {
                return Err("self_update_unsupported");
            }
            let Some(tx) = entry.cmd_tx.clone() else {
                return Err("relay_offline");
            };
            entry.update_state = Some("queued".into());
            entry.update_target_version = target_version;
            entry.update_message = None;
            entry.update_updated_at = Some(Utc::now());
            tx
        };
        tx.send(payload).await.map_err(|_| "relay_offline")
    }

    pub(crate) async fn snapshot_all(&self) -> HashMap<Uuid, RelayRuntimeSnapshot> {
        self.inner
            .lock()
            .await
            .nodes
            .iter()
            .map(|(id, entry)| (*id, entry.snapshot()))
            .collect()
    }
}

// 显式列出 `relay_servers` 对应 `Node` 的全部列，避免 `SELECT *` / `RETURNING *`
// 在 PgBouncer transaction pooling 模式下于迁移后触发 `cached plan must not change result type`。
macro_rules! relay_server_cols {
    () => {
        "id,name,region,udp_address,wss_url,ssh_gateway_host,ssh_gateway_port,priority,enabled,key_ref,version,created_at,updated_at"
    };
}
macro_rules! relay_server_cols_aliased {
    () => {
        "n.id,n.name,n.region,n.udp_address,n.wss_url,n.ssh_gateway_host,n.ssh_gateway_port,n.priority,n.enabled,n.key_ref,n.version,n.created_at,n.updated_at"
    };
}
#[cfg(test)]
const RELAY_SERVER_COLUMNS: &str = relay_server_cols!();
#[cfg(test)]
const RELAY_SERVER_COLUMNS_ALIASED: &str = relay_server_cols_aliased!();

#[derive(Serialize)]
pub struct Node {
    id: Uuid,
    name: String,
    region: String,
    udp_address: String,
    wss_url: Option<String>,
    // 托管 Relay 可选暴露的公网 MagicDNS TCP SSH 网关主机名与端口（例如 ssh-tokyo.aixnn.com:2222）。
    ssh_gateway_host: Option<String>,
    ssh_gateway_port: Option<i32>,
    priority: i32,
    enabled: bool,
    key_ref: String,
    version: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    key_configured: bool,
    active_assignments: i64,
    active_endpoints: i64,
    // 实时运行状态（来自 Relay 节点经 events-ws 上报的心跳与更新进度）。
    runtime: Option<RelayRuntimeSnapshot>,
}
impl<'r> FromRow<'r, PgRow> for Node {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            region: row.try_get("region")?,
            udp_address: row.try_get("udp_address")?,
            wss_url: row.try_get("wss_url")?,
            ssh_gateway_host: row.try_get("ssh_gateway_host")?,
            ssh_gateway_port: row.try_get("ssh_gateway_port")?,
            priority: row.try_get("priority")?,
            enabled: row.try_get("enabled")?,
            key_ref: row.try_get("key_ref")?,
            version: row.try_get("version")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            key_configured: false,
            active_assignments: 0,
            active_endpoints: 0,
            runtime: None,
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeInput {
    name: String,
    region: String,
    udp_address: String,
    wss_url: Option<String>,
    #[serde(default)]
    ssh_gateway_host: Option<String>,
    #[serde(default)]
    ssh_gateway_port: Option<i32>,
    priority: i32,
    enabled: bool,
    key_ref: String,
    version: Option<i64>,
}
fn normalize_ssh_gateway_input(input: &mut NodeInput) {
    // 归一化空白主机名，避免前端表单留空字符串时触发长度校验错误。
    input.ssh_gateway_host = input
        .ssh_gateway_host
        .take()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty());
    if input.ssh_gateway_host.is_some() && input.ssh_gateway_port.is_none() {
        input.ssh_gateway_port = Some(2222);
    }
}
fn validate_node(input: &NodeInput, config: &Config) -> ApiResult<()> {
    if input.name.trim().is_empty()
        || input.name.len() > 120
        || input.region.len() > 80
        || input.name.chars().any(char::is_control)
        || input.region.chars().any(char::is_control)
        || !(0..=1_000_000).contains(&input.priority)
        || !valid_key_ref(&input.key_ref)
    {
        return Err(ApiError::BadRequest("invalid relay server metadata"));
    }
    let address: SocketAddr = input
        .udp_address
        .parse()
        .map_err(|_| ApiError::BadRequest("relay UDP address must be an IP socket address"))?;
    if address.port() == 0 || address.ip().is_unspecified() || address.ip().is_multicast() {
        return Err(ApiError::BadRequest("invalid relay UDP address"));
    }
    if let Some(url) = &input.wss_url {
        if url.len() > 2048 {
            return Err(ApiError::BadRequest("relay WebSocket URL is too long"));
        }
        validate_relay_websocket_url(url).map_err(ApiError::BadRequest)?;
    }
    if let Some(raw_host) = input.ssh_gateway_host.as_deref() {
        if raw_host.len() > 253 {
            return Err(ApiError::BadRequest("relay SSH gateway host is too long"));
        }
        validate_ssh_gateway_host(raw_host).map_err(ApiError::BadRequest)?;
        // 节点承载 SSH/WebSSH 时必须配置 wss_url，以便控制面派生目标设备直连节点的 /v1/mdns-ssh/agent-ws。
        if input.wss_url.is_none() {
            return Err(ApiError::BadRequest(
                "ssh_gateway_host requires wss_url on the relay node",
            ));
        }
        if let Some(port) = input.ssh_gateway_port {
            if !(1..=65535).contains(&port) {
                return Err(ApiError::BadRequest(
                    "ssh_gateway_port must be between 1 and 65535",
                ));
            }
        }
    } else if input.ssh_gateway_port.is_some() {
        return Err(ApiError::BadRequest(
            "ssh_gateway_port requires ssh_gateway_host",
        ));
    }
    if input.enabled && !config.keys.contains_key(&input.key_ref) {
        return Err(ApiError::BadRequest(
            "relay key reference is not configured",
        ));
    }
    Ok(())
}
async fn admin(state: &AppState, headers: &HeaderMap) -> ApiResult<Uuid> {
    // Fail closed before database work when platform administration is disabled.
    if state.relay_registry.admins.is_empty() {
        return Err(ApiError::Forbidden);
    }
    let account = authenticated_account(&state.db, headers).await?;
    if !state.relay_registry.admins.contains(&account) {
        return Err(ApiError::Forbidden);
    }
    require_verified(&state.db, account).await?;
    Ok(account)
}
pub async fn managed(db: &PgPool) -> ApiResult<bool> {
    let (enabled,): (bool,) = sqlx::query_as::query_as(
        "SELECT managed_enabled FROM relay_registry_settings WHERE singleton=TRUE",
    )
    .fetch_one(db)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(enabled)
}
pub async fn session(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let account_id = admin(&state, &headers).await?;
    Ok(Json(
        json!({"account_id":account_id,"managed_mode":managed(&state.db).await?}),
    ))
}
async fn populate_node_metrics(db: &PgPool, nodes: &mut [Node]) -> ApiResult<()> {
    if nodes.is_empty() {
        return Ok(());
    }
    let assignment_rows: Vec<(Uuid, i64)> = sqlx::query_as::query_as(
        "SELECT relay_node_id, count(*) FROM relay_assignments WHERE expires_at>now() GROUP BY relay_node_id",
    )
    .fetch_all(db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let endpoint_rows: Vec<(Uuid, i64)> = sqlx::query_as::query_as(
        "SELECT relay_node_id, count(*) FROM device_endpoint_advertisements WHERE relay_node_id IS NOT NULL AND expires_at>now() GROUP BY relay_node_id",
    )
    .fetch_all(db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let assignments: HashMap<Uuid, i64> = assignment_rows.into_iter().collect();
    let endpoints: HashMap<Uuid, i64> = endpoint_rows.into_iter().collect();
    for node in nodes {
        node.active_assignments = assignments.get(&node.id).copied().unwrap_or(0);
        node.active_endpoints = endpoints.get(&node.id).copied().unwrap_or(0);
    }
    Ok(())
}

struct CachedRelayManifest {
    fetched_at: tokio::time::Instant,
    version: Option<String>,
}

static RELAY_MANIFEST_CACHE: std::sync::OnceLock<tokio::sync::Mutex<Option<CachedRelayManifest>>> =
    std::sync::OnceLock::new();

/// Fetches the latest published Relay version from `https://<domain>/downloads/relay/manifest.json`
/// (with 60s in-memory caching so `/v1/admin/relay-servers` never stalls).
async fn latest_relay_version_cached(origin: &str) -> Option<String> {
    if let Ok(path) = env::var("AIXNN_RELAY_MANIFEST_PATH") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            if let Ok(raw) = tokio::fs::read_to_string(trimmed).await {
                if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                    if let Some(ver) = parsed.get("version").and_then(Value::as_str) {
                        return Some(ver.to_owned());
                    }
                }
            }
        }
    }

    let cache = RELAY_MANIFEST_CACHE.get_or_init(|| tokio::sync::Mutex::new(None));
    {
        let guard = cache.lock().await;
        if let Some(entry) = guard.as_ref() {
            if entry.fetched_at.elapsed() < StdDuration::from_secs(60) {
                return entry.version.clone();
            }
        }
    }

    let domain = crate::mdns_ssh::control_plane_domain(origin);
    let url = format!("https://{domain}/downloads/relay/manifest.json");
    let fetched_version = match reqwest::Client::builder()
        .timeout(StdDuration::from_secs(2))
        .build()
    {
        Ok(client) => match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                Ok(parsed) => parsed
                    .get("version")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                Err(_) => None,
            },
            _ => None,
        },
        Err(_) => None,
    };

    let mut guard = cache.lock().await;
    *guard = Some(CachedRelayManifest {
        fetched_at: tokio::time::Instant::now(),
        version: fetched_version.clone(),
    });
    fetched_version
}

pub async fn list(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    admin(&state, &headers).await?;
    let mut nodes: Vec<Node> = sqlx::query_as::query_as(concat!(
        "SELECT ",
        relay_server_cols!(),
        " FROM relay_servers WHERE personal_owner IS NULL ORDER BY priority,id LIMIT 256"
    ))
    .fetch_all(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let runtimes = state.relay_runtime.snapshot_all().await;
    for node in &mut nodes {
        node.key_configured = state.relay_registry.keys.contains_key(&node.key_ref);
        node.runtime = runtimes.get(&node.id).cloned();
    }
    populate_node_metrics(&state.db, &mut nodes).await?;
    let latest_relay_version = latest_relay_version_cached(&state.device_enrollment_origin).await;
    Ok(Json(json!({
        "servers": nodes,
        "managed_mode": managed(&state.db).await?,
        "latest_relay_version": latest_relay_version,
    })))
}
fn sql_error(error: sqlx::Error) -> ApiError {
    if error
        .as_database_error()
        .is_some_and(|e| e.is_unique_violation() || e.is_foreign_key_violation())
    {
        ApiError::Conflict
    } else {
        ApiError::Internal
    }
}
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut input): Json<NodeInput>,
) -> ApiResult<Json<Node>> {
    let actor = admin(&state, &headers).await?;
    normalize_ssh_gateway_input(&mut input);
    validate_node(&input, &state.relay_registry)?;
    input.udp_address = input
        .udp_address
        .parse::<SocketAddr>()
        .map_err(|_| ApiError::BadRequest("invalid relay UDP address"))?
        .to_string();
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    // The settings row serializes creation and caps registry cardinality.
    sqlx::query::query(
        "UPDATE relay_registry_settings SET managed_enabled=TRUE WHERE singleton=TRUE",
    )
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (count,): (i64,) =
        sqlx::query_as::query_as("SELECT count(*) FROM relay_servers WHERE personal_owner IS NULL")
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
    if count >= 256 {
        return Err(ApiError::BadRequest("relay registry is full"));
    }
    let mut node: Node = sqlx::query_as::query_as(concat!(
        "INSERT INTO relay_servers(id,name,region,udp_address,wss_url,ssh_gateway_host,ssh_gateway_port,priority,enabled,key_ref) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING ",
        relay_server_cols!()
    ))
        .bind(Uuid::new_v4()).bind(input.name.trim()).bind(input.region.trim()).bind(input.udp_address).bind(input.wss_url).bind(input.ssh_gateway_host).bind(input.ssh_gateway_port).bind(input.priority).bind(input.enabled).bind(input.key_ref).fetch_one(&mut *tx).await.map_err(sql_error)?;
    node.key_configured = state.relay_registry.keys.contains_key(&node.key_ref);
    audit_tx(
        &mut tx,
        Some(actor),
        None,
        "relay.server_created",
        json!({"relay_node_id":node.id,"enabled":node.enabled}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(Json(node))
}
pub async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(mut input): Json<NodeInput>,
) -> ApiResult<Json<Node>> {
    let actor = admin(&state, &headers).await?;
    normalize_ssh_gateway_input(&mut input);
    validate_node(&input, &state.relay_registry)?;
    input.udp_address = input
        .udp_address
        .parse::<SocketAddr>()
        .map_err(|_| ApiError::BadRequest("invalid relay UDP address"))?
        .to_string();
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let old: Node = sqlx::query_as::query_as(concat!(
        "SELECT ",
        relay_server_cols!(),
        " FROM relay_servers WHERE personal_owner IS NULL AND id=$1 FOR UPDATE"
    ))
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?
    .ok_or(ApiError::NotFound)?;
    if input.version != Some(old.version) {
        return Err(ApiError::Conflict);
    }
    let transport_changed = old.udp_address != input.udp_address
        || old.wss_url != input.wss_url
        || old.key_ref != input.key_ref;
    if transport_changed && has_active_assignments(&mut tx, id).await? {
        return Err(ApiError::ConnectionConflict(
            "relay has active assignments; disable and wait for expiry before changing transport",
        ));
    }
    let mut node: Node = sqlx::query_as::query_as(concat!(
        "UPDATE relay_servers SET name=$2,region=$3,udp_address=$4,wss_url=$5,ssh_gateway_host=$6,ssh_gateway_port=$7,priority=$8,enabled=$9,key_ref=$10,version=version+1,updated_at=now() WHERE id=$1 RETURNING ",
        relay_server_cols!()
    ))
        .bind(id).bind(input.name.trim()).bind(input.region.trim()).bind(input.udp_address).bind(input.wss_url).bind(input.ssh_gateway_host).bind(input.ssh_gateway_port).bind(input.priority).bind(input.enabled).bind(input.key_ref).fetch_one(&mut *tx).await.map_err(sql_error)?;
    node.key_configured = state.relay_registry.keys.contains_key(&node.key_ref);
    audit_tx(
        &mut tx,
        Some(actor),
        None,
        "relay.server_updated",
        json!({"relay_node_id":id,"version":node.version,"enabled":node.enabled}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    populate_node_metrics(&state.db, std::slice::from_mut(&mut node)).await?;
    Ok(Json(node))
}
const PROBE_TIMEOUT: StdDuration = StdDuration::from_millis(2500);

#[derive(Serialize)]
pub struct TransportProbe {
    status: &'static str,
    latency_ms: Option<u64>,
}

#[derive(Serialize)]
pub struct RelayServerProbeResult {
    id: Uuid,
    overall: &'static str,
    udp: TransportProbe,
    wss: TransportProbe,
    ssh_gateway: TransportProbe,
    best_latency_ms: Option<u64>,
    checked_at: DateTime<Utc>,
}

fn build_probe_packet(key: &[u8; 32], route: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let token = opaque_relay::registration_token(
        key,
        route,
        opaque_relay::Role::Initiator,
        Utc::now() + chrono::Duration::seconds(30),
    )?;
    let token_bytes = URL_SAFE_NO_PAD.decode(token).ok()?;
    let mut packet = Vec::with_capacity(13 + route.len() + token_bytes.len());
    packet.extend_from_slice(b"AIXRLY02");
    packet.extend_from_slice(&(route.len() as u16).to_be_bytes());
    packet.push(opaque_relay::Role::Initiator as u8);
    packet.extend_from_slice(&(token_bytes.len() as u16).to_be_bytes());
    packet.extend_from_slice(route.as_bytes());
    packet.extend_from_slice(&token_bytes);

    let route_hash: [u8; 32] = Sha256::digest(route.as_bytes()).into();
    let mut expected_ack = Vec::with_capacity(41);
    expected_ack.extend_from_slice(b"AIXACK02");
    expected_ack.extend_from_slice(&route_hash);
    expected_ack.push(opaque_relay::Role::Initiator as u8);
    Some((packet, expected_ack))
}

async fn probe_udp_transport(
    udp_address: &str,
    packet: &[u8],
    expected_ack: &[u8],
    timeout: StdDuration,
) -> TransportProbe {
    let Ok(target) = udp_address.parse::<SocketAddr>() else {
        return TransportProbe {
            status: "unreachable",
            latency_ms: None,
        };
    };
    let bind_addr = match target.ip() {
        IpAddr::V4(ip) if ip.is_loopback() => "127.0.0.1:0",
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(ip) if ip.is_loopback() => "[::1]:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let Ok(socket) = tokio::net::UdpSocket::bind(bind_addr).await else {
        return TransportProbe {
            status: "unreachable",
            latency_ms: None,
        };
    };
    let started = tokio::time::Instant::now();
    if socket.send_to(packet, target).await.is_err() {
        return TransportProbe {
            status: "unreachable",
            latency_ms: None,
        };
    }
    let mut buf = [0u8; 128];
    let recv_result = tokio::time::timeout(timeout, async {
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, from)) if from == target && &buf[..len] == expected_ack => {
                    return Ok(());
                }
                Ok(_) => continue,
                Err(_) => return Err(()),
            }
        }
    })
    .await;
    match recv_result {
        Ok(Ok(())) => TransportProbe {
            status: "ok",
            latency_ms: Some(started.elapsed().as_millis() as u64),
        },
        Ok(Err(())) => TransportProbe {
            status: "unreachable",
            latency_ms: None,
        },
        Err(_) => TransportProbe {
            status: "timeout",
            latency_ms: None,
        },
    }
}

async fn probe_wss_transport(
    wss_url: Option<&str>,
    packet: &[u8],
    expected_ack: &[u8],
    timeout: StdDuration,
) -> TransportProbe {
    use tokio_tungstenite::tungstenite::{protocol::WebSocketConfig, Message};

    let Some(url) = wss_url else {
        return TransportProbe {
            status: "not_configured",
            latency_ms: None,
        };
    };
    if validate_relay_websocket_url(url).is_err() {
        return TransportProbe {
            status: "unreachable",
            latency_ms: None,
        };
    }
    let config = WebSocketConfig {
        max_message_size: Some(64 * 1024),
        max_frame_size: Some(64 * 1024),
        ..Default::default()
    };
    let started = tokio::time::Instant::now();
    let connect_result = tokio::time::timeout(
        timeout,
        tokio_tungstenite::connect_async_with_config(url, Some(config), false),
    )
    .await;
    let Ok(Ok((mut ws, _))) = connect_result else {
        return TransportProbe {
            status: match connect_result {
                Err(_) => "timeout",
                _ => "unreachable",
            },
            latency_ms: None,
        };
    };
    if tokio::time::timeout(timeout, ws.send(Message::Binary(packet.to_vec())))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        return TransportProbe {
            status: "unreachable",
            latency_ms: None,
        };
    }
    let reply = tokio::time::timeout(timeout, ws.next()).await;
    let _ = ws.close(None).await;
    match reply {
        Ok(Some(Ok(Message::Binary(bytes)))) if bytes == expected_ack => TransportProbe {
            status: "ok",
            latency_ms: Some(started.elapsed().as_millis() as u64),
        },
        Ok(_) => TransportProbe {
            status: "auth_rejected",
            latency_ms: None,
        },
        Err(_) => TransportProbe {
            status: "timeout",
            latency_ms: None,
        },
    }
}

async fn probe_ssh_gateway_transport(
    host: Option<&str>,
    port: Option<i32>,
    timeout: StdDuration,
) -> TransportProbe {
    use tokio::io::AsyncReadExt;

    let Some(host) = host.map(str::trim).filter(|h| !h.is_empty()) else {
        return TransportProbe {
            status: "not_configured",
            latency_ms: None,
        };
    };
    let port = port
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p > 0)
        .unwrap_or(2222);
    let started = tokio::time::Instant::now();
    let connect_result =
        tokio::time::timeout(timeout, tokio::net::TcpStream::connect((host, port))).await;
    let Ok(Ok(mut stream)) = connect_result else {
        return TransportProbe {
            status: match connect_result {
                Err(_) => "timeout",
                _ => "unreachable",
            },
            latency_ms: None,
        };
    };
    let mut banner = [0u8; 32];
    let remaining = timeout.saturating_sub(started.elapsed());
    let read_result = tokio::time::timeout(remaining, stream.read(&mut banner)).await;
    match read_result {
        Ok(Ok(n)) if banner[..n].starts_with(b"SSH-2.0-") => TransportProbe {
            status: "ok",
            latency_ms: Some(started.elapsed().as_millis() as u64),
        },
        Ok(Ok(_)) | Ok(Err(_)) => TransportProbe {
            status: "auth_rejected",
            latency_ms: None,
        },
        Err(_) => TransportProbe {
            status: "timeout",
            latency_ms: None,
        },
    }
}

async fn probe_node_with_timeout(
    node: &Node,
    keys: &HashMap<String, [u8; 32]>,
    timeout: StdDuration,
) -> RelayServerProbeResult {
    let checked_at = Utc::now();
    let Some(key) = keys.get(&node.key_ref) else {
        return RelayServerProbeResult {
            id: node.id,
            overall: "key_unconfigured",
            udp: TransportProbe {
                status: "key_unconfigured",
                latency_ms: None,
            },
            wss: TransportProbe {
                status: if node.wss_url.is_some() {
                    "key_unconfigured"
                } else {
                    "not_configured"
                },
                latency_ms: None,
            },
            ssh_gateway: TransportProbe {
                status: if node.ssh_gateway_host.is_some() {
                    "key_unconfigured"
                } else {
                    "not_configured"
                },
                latency_ms: None,
            },
            best_latency_ms: None,
            checked_at,
        };
    };
    let route = format!("admin-probe-{}", Uuid::new_v4().simple());
    let Some((packet, expected_ack)) = build_probe_packet(key, &route) else {
        return RelayServerProbeResult {
            id: node.id,
            overall: "offline",
            udp: TransportProbe {
                status: "unreachable",
                latency_ms: None,
            },
            wss: TransportProbe {
                status: if node.wss_url.is_some() {
                    "unreachable"
                } else {
                    "not_configured"
                },
                latency_ms: None,
            },
            ssh_gateway: TransportProbe {
                status: if node.ssh_gateway_host.is_some() {
                    "unreachable"
                } else {
                    "not_configured"
                },
                latency_ms: None,
            },
            best_latency_ms: None,
            checked_at,
        };
    };
    let (udp, wss, ssh_gateway) = tokio::join!(
        probe_udp_transport(&node.udp_address, &packet, &expected_ack, timeout),
        probe_wss_transport(node.wss_url.as_deref(), &packet, &expected_ack, timeout),
        probe_ssh_gateway_transport(
            node.ssh_gateway_host.as_deref(),
            node.ssh_gateway_port,
            timeout
        ),
    );
    let ssh_ok = ssh_gateway.status == "ok" || ssh_gateway.status == "not_configured";
    let wss_ok = wss.status == "ok" || wss.status == "not_configured";
    let overall = if udp.status == "ok" && wss_ok && ssh_ok {
        "healthy"
    } else if udp.status == "ok" || wss.status == "ok" || ssh_gateway.status == "ok" {
        "degraded"
    } else {
        "offline"
    };
    let best_latency_ms = [&udp, &wss, &ssh_gateway]
        .into_iter()
        .filter(|probe| probe.status == "ok")
        .filter_map(|probe| probe.latency_ms)
        .min();
    RelayServerProbeResult {
        id: node.id,
        overall,
        udp,
        wss,
        ssh_gateway,
        best_latency_ms,
        checked_at: Utc::now(),
    }
}

pub async fn probe_all(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    admin(&state, &headers).await?;
    let nodes: Vec<Node> = sqlx::query_as::query_as(concat!(
        "SELECT ",
        relay_server_cols!(),
        " FROM relay_servers WHERE personal_owner IS NULL ORDER BY priority,id LIMIT 256"
    ))
    .fetch_all(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let semaphore = Arc::new(tokio::sync::Semaphore::new(8));
    let keys = Arc::new(state.relay_registry.keys.clone());
    let results = futures_util::future::join_all(nodes.into_iter().map(|node| {
        let semaphore = semaphore.clone();
        let keys = keys.clone();
        async move {
            let _permit = semaphore.acquire_owned().await.ok();
            probe_node_with_timeout(&node, &keys, PROBE_TIMEOUT).await
        }
    }))
    .await;
    Ok(Json(json!({
        "checked_at": Utc::now(),
        "results": results,
    })))
}

pub async fn probe_one(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<RelayServerProbeResult>> {
    admin(&state, &headers).await?;
    let node: Node = sqlx::query_as::query_as(concat!(
        "SELECT ",
        relay_server_cols!(),
        " FROM relay_servers WHERE personal_owner IS NULL AND id=$1"
    ))
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?
    .ok_or(ApiError::NotFound)?;
    Ok(Json(
        probe_node_with_timeout(&node, &state.relay_registry.keys, PROBE_TIMEOUT).await,
    ))
}
async fn has_active_assignments(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> ApiResult<bool> {
    let (active,): (bool,) = sqlx::query_as::query_as("SELECT EXISTS(SELECT 1 FROM relay_assignments WHERE relay_node_id=$1 AND expires_at>now()) OR EXISTS(SELECT 1 FROM device_endpoint_advertisements WHERE relay_node_id=$1 AND expires_at>now())")
        .bind(id).fetch_one(&mut **tx).await.map_err(|_| ApiError::Internal)?;
    Ok(active)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteInput {
    version: i64,
}
pub async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<DeleteInput>,
) -> ApiResult<StatusCode> {
    let actor = admin(&state, &headers).await?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let row: Option<(i64,)> = sqlx::query_as::query_as(
        "SELECT version FROM relay_servers WHERE personal_owner IS NULL AND id=$1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (version,) = row.ok_or(ApiError::NotFound)?;
    if input.version != version {
        return Err(ApiError::Conflict);
    }
    if has_active_assignments(&mut tx, id).await? {
        return Err(ApiError::ConnectionConflict(
            "relay has active assignments; disable and wait for expiry before deleting",
        ));
    }
    sqlx::query::query("DELETE FROM relay_servers WHERE personal_owner IS NULL AND id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(sql_error)?;
    audit_tx(
        &mut tx,
        Some(actor),
        None,
        "relay.server_deleted",
        json!({"relay_node_id":id}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriggerRelayUpdateInput {
    #[serde(default)]
    manifest_url: Option<String>,
    #[serde(default)]
    target_version: Option<String>,
    #[serde(default)]
    force: bool,
}

fn validate_relay_manifest_url(raw: Option<&str>, control_plane_origin: &str) -> ApiResult<String> {
    let domain = crate::mdns_ssh::control_plane_domain(control_plane_origin);
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(format!("https://{domain}/downloads/relay/manifest.json"));
    };
    let parsed =
        reqwest::Url::parse(trimmed).map_err(|_| ApiError::BadRequest("invalid manifest_url"))?;
    let host = parsed
        .host_str()
        .map(|h| {
            h.trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase()
        })
        .ok_or(ApiError::BadRequest("manifest_url missing host"))?;
    if host != domain && !matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1") {
        return Err(ApiError::BadRequest(
            "manifest_url host must match control plane domain",
        ));
    }
    match parsed.scheme() {
        "https" => Ok(parsed.to_string()),
        "http" if matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1") => {
            Ok(parsed.to_string())
        }
        _ => Err(ApiError::BadRequest("manifest_url must use https://")),
    }
}

/// Admin triggers a signed self-update on one online Relay node via `/v1/internal/relay/events-ws`.
pub async fn update_one_relay(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Option<Json<TriggerRelayUpdateInput>>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let actor = admin(&state, &headers).await?;
    let input = body.map(|Json(v)| v).unwrap_or_default();
    let manifest_url = validate_relay_manifest_url(
        input.manifest_url.as_deref(),
        &state.device_enrollment_origin,
    )?;
    let target_version = input
        .target_version
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());

    let node: Option<Node> = sqlx::query_as::query_as(concat!(
        "SELECT ",
        relay_server_cols!(),
        " FROM relay_servers WHERE personal_owner IS NULL AND id=$1"
    ))
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let node = node.ok_or(ApiError::NotFound)?;
    if !node.enabled {
        return Err(ApiError::ConnectionConflict("relay node is disabled"));
    }

    let command = json!({
        "type": "update_relay",
        "manifest_url": manifest_url,
        "target_version": target_version,
        "force": input.force,
    })
    .to_string();

    state
        .relay_runtime
        .send_update_command(id, target_version.clone(), command)
        .await
        .map_err(|reason| ApiError::ConnectionConflict(reason))?;

    audit(
        &state.db,
        Some(actor),
        None,
        "relay.server_update_triggered",
        json!({
            "relay_node_id": id,
            "target_version": target_version,
            "force": input.force,
        }),
    )
    .await?;

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "id": id,
            "status": "queued",
            "target_version": target_version,
        })),
    ))
}

/// Admin triggers signed rolling updates across all online, self-update-capable Relay nodes.
pub async fn update_all_relays(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<TriggerRelayUpdateInput>>,
) -> ApiResult<Json<Value>> {
    let actor = admin(&state, &headers).await?;
    let input = body.map(|Json(v)| v).unwrap_or_default();
    let manifest_url = validate_relay_manifest_url(
        input.manifest_url.as_deref(),
        &state.device_enrollment_origin,
    )?;
    let target_version = input
        .target_version
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());

    let nodes: Vec<Node> =
        sqlx::query_as::query_as(concat!(
            "SELECT ",
            relay_server_cols!(),
            " FROM relay_servers WHERE personal_owner IS NULL AND enabled=TRUE ORDER BY priority,id LIMIT 256"
        ))
            .fetch_all(&state.db)
            .await
            .map_err(|_| ApiError::Internal)?;

    let mut triggered = Vec::new();
    let mut skipped = Vec::new();
    let command = json!({
        "type": "update_relay",
        "manifest_url": manifest_url,
        "target_version": target_version,
        "force": input.force,
    })
    .to_string();

    for node in nodes {
        match state
            .relay_runtime
            .send_update_command(node.id, target_version.clone(), command.clone())
            .await
        {
            Ok(()) => triggered.push(node.id),
            Err(reason) => skipped.push(json!({ "id": node.id, "reason": reason })),
        }
    }

    if !triggered.is_empty() {
        audit(
            &state.db,
            Some(actor),
            None,
            "relay.server_update_all_triggered",
            json!({
                "triggered": triggered,
                "target_version": target_version,
                "force": input.force,
            }),
        )
        .await?;
    }

    Ok(Json(json!({
        "triggered": triggered,
        "skipped": skipped,
    })))
}

#[derive(Deserialize)]
pub struct UserQuery {
    page: Option<u32>,
    page_size: Option<u32>,
    search: Option<String>,
}
pub async fn users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<UserQuery>,
) -> ApiResult<Json<Value>> {
    admin(&state, &headers).await?;
    let page = query.page.unwrap_or(1);
    let page_size = query.page_size.unwrap_or(25);
    let search = query.search.unwrap_or_default();
    if page == 0
        || page > 1_000_000
        || page_size == 0
        || page_size > 100
        || search.len() > 320
        || search.chars().any(char::is_control)
    {
        return Err(ApiError::BadRequest("invalid user pagination or search"));
    }
    // Literal case-insensitive substring search; SQL wildcards are escaped.
    let pattern = format!(
        "%{}%",
        search
            .trim()
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
    );
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    sqlx::query::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    let (total,): (i64,) =
        sqlx::query_as::query_as("SELECT count(*) FROM accounts WHERE email ILIKE $1")
            .bind(&pattern)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
    let rows = sqlx::query::query("SELECT id,email,email_verified_at IS NOT NULL AS verified,created_at FROM accounts WHERE email ILIKE $1 ORDER BY created_at DESC,id LIMIT $2 OFFSET $3")
        .bind(pattern).bind(i64::from(page_size)).bind(i64::from(page-1)*i64::from(page_size)).fetch_all(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let items: Vec<Value> = rows.iter().map(|row| -> Result<Value, sqlx::Error> { Ok(json!({"id":row.try_get::<Uuid,_>("id")?,"email":row.try_get::<String,_>("email")?,"verified":row.try_get::<bool,_>("verified")?,"created_at":row.try_get::<DateTime<Utc>,_>("created_at")?})) }).collect::<Result<_,_>>().map_err(|_| ApiError::Internal)?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(Json(
        json!({"items":items,"total":total,"page":page,"page_size":page_size}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentInput {
    relay_route: String,
    expires_at: DateTime<Utc>,
}

async fn relay_candidates(
    tx: &mut Transaction<'_, Postgres>,
    owner: Option<Uuid>,
    managed_mode: bool,
) -> ApiResult<Vec<Node>> {
    let nodes: Vec<Node> = sqlx::query_as::query_as(concat!(
        "SELECT ",
        relay_server_cols!(),
        " FROM relay_servers WHERE enabled=TRUE AND
              ((personal_owner=$1 AND reachable_until>now()) OR (personal_owner IS NULL AND $2))
              ORDER BY (personal_owner IS NOT NULL) DESC,priority,id FOR SHARE"
    ))
    .bind(owner)
    .bind(managed_mode)
    .fetch_all(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(nodes)
}

const PLATFORM_ORCA_LINK_LIMIT: i64 = 1;

#[derive(Deserialize, Default)]
struct OrcaLinkCreateInput {
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    expires_in_seconds: Option<i64>,
}

async fn orca_link(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Json<Value>> {
    let owner = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, owner).await?;
    // Accept empty body or JSON null for compatibility with older clients.
    let trimmed = std::str::from_utf8(&body)
        .map_err(|_| ApiError::BadRequest("invalid JSON body"))?
        .trim();
    let input: OrcaLinkCreateInput = if trimmed.is_empty() || trimmed == "null" {
        OrcaLinkCreateInput::default()
    } else {
        serde_json::from_str(trimmed).map_err(|_| ApiError::BadRequest("invalid Orca link input"))?
    };
    let target = match input.target.as_deref().map(str::trim) {
        None | Some("") | Some("auto") => "auto",
        Some("platform") => "platform",
        Some("personal") => "personal",
        Some(_) => return Err(ApiError::BadRequest("invalid Orca target")),
    };
    let label = input
        .label
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if let Some(ref text) = label {
        if text.chars().count() > 80 || text.chars().any(char::is_control) {
            return Err(ApiError::BadRequest("invalid Orca link label"));
        }
    }
    let expires_at = match input.expires_in_seconds {
        None => None,
        Some(ttl) if (60..=315_360_000).contains(&ttl) => Some(Utc::now() + Duration::seconds(ttl)),
        Some(_) => {
            return Err(ApiError::BadRequest(
                "expires_in_seconds must be between 60 and 315360000",
            ))
        }
    };
    let managed_mode = managed(&state.db).await?;
    let mut tx = state.db.begin().await.map_err(sql_error)?;
    // Serialize Orca link creation per account so concurrent requests cannot exceed the platform limit.
    sqlx::query::query("SELECT id FROM accounts WHERE id = $1 FOR UPDATE")
        .bind(owner)
        .fetch_one(&mut *tx)
        .await
        .map_err(sql_error)?;
    let nodes = relay_candidates(&mut tx, Some(owner), managed_mode).await?;
    let selected = if target == "platform" {
        None
    } else {
        nodes.iter().find_map(|node| {
            let is_personal = node.key_ref.starts_with("personal:");
            if target == "personal" && !is_personal {
                return None;
            }
            let url = node
                .wss_url
                .as_deref()
                .filter(|s| s.starts_with("wss://"))?;
            let base = derive_relay_ws_url(url, "/ws/orca")?;
            let key = personal::node_key(&state, node).ok()?;
            let cloudflare_tls = !url.contains("/pinned/");
            Some((
                base,
                key,
                is_personal,
                cloudflare_tls,
                is_personal.then_some(node.udp_address.clone()),
                Some(node.id),
                node.name.clone(),
            ))
        })
    };
    if target == "personal" && selected.is_none() {
        return Err(ApiError::ConnectionConflict("personal_relay_unavailable"));
    }
    let (base, key, personal, cloudflare_tls, address, relay_node_id, relay_name) = match selected {
        Some(node) => node,
        None => {
            let origin = state
                .device_enrollment_origin
                .strip_prefix("https://")
                .ok_or(ApiError::ServiceUnavailable(
                    "Orca requires a TLS platform endpoint",
                ))?;
            (
                format!("wss://{}/ws/orca", origin.trim_end_matches('/')),
                state.personal_relay_secret,
                false,
                true,
                None,
                None,
                "AIxNN Platform".to_owned(),
            )
        }
    };
    // Enforce strictly 1 active platform-relayed Orca link per account.
    if !personal {
        let (active_platform,): (i64,) = sqlx::query_as::query_as(
            "SELECT count(*) FROM orca_links
             WHERE account_id = $1
               AND personal = FALSE
               AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > now())",
        )
        .bind(owner)
        .fetch_one(&mut *tx)
        .await
        .map_err(sql_error)?;
        if active_platform >= PLATFORM_ORCA_LINK_LIMIT {
            return Err(ApiError::ConnectionConflict(
                "platform_orca_link_limit_reached",
            ));
        }
    }
    // Default issued links to non-expiring (NO_EXPIRY / expires_at = NULL);
    // users manage lifecycle through explicit manual revocation.
    let link_id = Uuid::new_v4();
    let ticket_exp = expires_at.map_or(orca_bridge::NO_EXPIRY, |dt| dt.timestamp());
    let token = orca_bridge::ticket_with_id(&key, link_id, ticket_exp);
    let (created_at,): (DateTime<Utc>,) = sqlx::query_as::query_as(
        "INSERT INTO orca_links(id, account_id, relay_node_id, relay_name, endpoint, personal, label, expires_at)
         VALUES($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING created_at",
    )
    .bind(link_id)
    .bind(owner)
    .bind(relay_node_id)
    .bind(&relay_name)
    .bind(&base)
    .bind(personal)
    .bind(&label)
    .bind(expires_at)
    .fetch_one(&mut *tx)
    .await
    .map_err(sql_error)?;
    tx.commit().await.map_err(sql_error)?;

    Ok(Json(json!({
        "id": link_id,
        "url": format!("{base}?token={token}"),
        "endpoint": base,
        "personal": personal,
        "cloudflare_tls": cloudflare_tls,
        "address": address,
        "relay_node_id": relay_node_id,
        "relay_name": relay_name,
        "label": label,
        "created_at": created_at,
        "expires_at": expires_at,
    })))
}

async fn orca_links_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let owner = authenticated_account(&state.db, &headers).await?;
    let rows: Vec<(
        Uuid,
        Option<Uuid>,
        String,
        String,
        bool,
        Option<String>,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
    )> = sqlx::query_as::query_as(
        "SELECT id, relay_node_id, relay_name, endpoint, personal, label, created_at, expires_at, revoked_at
         FROM orca_links
         WHERE account_id = $1
         ORDER BY created_at DESC
         LIMIT 100",
    )
    .bind(owner)
    .fetch_all(&state.db)
    .await
    .map_err(sql_error)?;
    let now = Utc::now();
    let mut platform_active_count = 0_i64;
    let items: Vec<Value> = rows
        .into_iter()
        .map(
            |(id, relay_node_id, relay_name, endpoint, personal, label, created_at, expires_at, revoked_at)| {
                let active = revoked_at.is_none() && expires_at.is_none_or(|exp| exp > now);
                if active && !personal {
                    platform_active_count += 1;
                }
                json!({
                    "id": id,
                    "relay_node_id": relay_node_id,
                    "relay_name": relay_name,
                    "endpoint": endpoint,
                    "personal": personal,
                    "label": label,
                    "created_at": created_at,
                    "expires_at": expires_at,
                    "revoked_at": revoked_at,
                    "active": active,
                })
            },
        )
        .collect();
    Ok(Json(json!({
        "items": items,
        "platform_limit": PLATFORM_ORCA_LINK_LIMIT,
        "platform_active_count": platform_active_count,
    })))
}

async fn orca_link_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let owner = authenticated_account(&state.db, &headers).await?;
    let row: Option<(Uuid, DateTime<Utc>)> = sqlx::query_as::query_as(
        "UPDATE orca_links
         SET revoked_at = COALESCE(revoked_at, now())
         WHERE id = $1 AND account_id = $2
         RETURNING id, revoked_at",
    )
    .bind(id)
    .bind(owner)
    .fetch_optional(&state.db)
    .await
    .map_err(sql_error)?;
    let (link_id, revoked_at) = row.ok_or(ApiError::NotFound)?;
    // Immediately revoke on the platform relay hub; personal relays sync via revocation endpoint.
    state.orca_hub.revoke(link_id);
    Ok(Json(json!({
        "id": link_id,
        "revoked": true,
        "revoked_at": revoked_at,
    })))
}

pub async fn assignment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<AssignmentInput>,
) -> ApiResult<Json<Value>> {
    let proof = bearer(&headers)?;
    validate_relay_metadata(
        Some("127.0.0.1:1"),
        Some(&input.relay_route),
        input.expires_at,
    )?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let stored: Option<(String, Option<Uuid>)> = sqlx::query_as::query_as(
        "SELECT install_proof_hash,owner_account_id FROM devices WHERE id=$1 AND status='active' FOR UPDATE",
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (_, owner) = stored
        .filter(|(hash, _)| verify_secret(proof, hash))
        .ok_or(ApiError::Unauthorized)?;
    let (managed_mode,): (bool,) = sqlx::query_as::query_as(
        "SELECT managed_enabled FROM relay_registry_settings WHERE singleton=TRUE FOR SHARE",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;

    // Keep route ownership reserved through every issued capability's expiry.
    sqlx::query::query("DELETE FROM relay_assignments WHERE expires_at<=now()")
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    let existing: Option<(Uuid,)> = sqlx::query_as::query_as(
        "SELECT relay_node_id FROM relay_assignments WHERE device_id=$1 AND relay_route=$2",
    )
    .bind(&id)
    .bind(&input.relay_route)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (count,): (i64,) =
        sqlx::query_as::query_as("SELECT count(*) FROM relay_assignments WHERE device_id=$1")
            .bind(&id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
    if existing.is_none() && count >= 64 {
        return Err(ApiError::RateLimited);
    }
    // Stable priority order is a configuration policy, not a health assertion.
    // Repeated requests for a reserved route may only renew its exact node.
    let nodes = relay_candidates(&mut tx, owner, managed_mode).await?;
    let node = nodes.into_iter().find(|node| {
        personal::node_key(&state, node).is_ok()
            && existing.is_none_or(|(node_id,)| node.id == node_id)
    });
    let Some(node) = node else {
        if !managed_mode && existing.is_none() {
            return Ok(Json(json!({"mode":"legacy"})));
        }
        return Err(ApiError::ServiceUnavailable(
            "no configured relay server is available",
        ));
    };
    let key = personal::node_key(&state, &node)?;
    sqlx::query::query("INSERT INTO relay_assignments(device_id,relay_node_id,relay_route,expires_at) VALUES($1,$2,$3,$4) ON CONFLICT(device_id,relay_route) DO UPDATE SET expires_at=GREATEST(relay_assignments.expires_at,EXCLUDED.expires_at)")
        .bind(&id).bind(node.id).bind(&input.relay_route).bind(input.expires_at).execute(&mut *tx).await.map_err(sql_error)?;
    let registration = opaque_relay::registration_token(
        &key,
        &input.relay_route,
        opaque_relay::Role::Target,
        input.expires_at,
    )
    .ok_or(ApiError::BadRequest("invalid relay expiry"))?;
    audit_tx(
        &mut tx,
        None,
        Some(&id),
        "relay.assigned",
        json!({"relay_node_id":node.id,"expires_at":input.expires_at}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(Json(
        json!({"mode":"managed","relay_node_id":node.id,"relay_candidate":node.udp_address,"relay_websocket_url":node.wss_url,"relay_registration":registration,"expires_at":input.expires_at}),
    ))
}

pub async fn publication_key(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    device: &str,
    input: &PublishEndpointRequest,
) -> ApiResult<Option<[u8; 32]>> {
    if let Some(node_id) = input.relay_node_id {
        let row: Option<Node> = sqlx::query_as::query_as(concat!(
            "SELECT ",
            relay_server_cols_aliased!(),
            " FROM relay_servers n JOIN relay_assignments a ON a.relay_node_id=n.id WHERE a.device_id=$1 AND a.relay_route=$2 AND n.id=$3 AND n.enabled=TRUE AND (n.personal_owner IS NULL OR n.personal_owner=(SELECT owner_account_id FROM devices WHERE id=a.device_id)) AND a.expires_at>now() AND a.expires_at >= $4 FOR SHARE OF n,a"
        ))
            .bind(device).bind(&input.relay_route).bind(node_id).bind(input.expires_at).fetch_optional(&mut **tx).await.map_err(|_| ApiError::Internal)?;
        let node = row.ok_or(ApiError::Conflict)?;
        if input.relay_candidate.as_deref() != Some(node.udp_address.as_str()) {
            return Err(ApiError::BadRequest("relay assignment address mismatch"));
        }
        return personal::node_key(state, &node).map(Some);
    }
    if input.relay_route.is_some() {
        let (managed_mode,): (bool,) = sqlx::query_as::query_as(
            "SELECT managed_enabled FROM relay_registry_settings WHERE singleton=TRUE FOR SHARE",
        )
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| ApiError::Internal)?;
        if managed_mode {
            return Err(ApiError::BadRequest("managed relay assignment is required"));
        }
        return state
            .relay_registration_key
            .map(Some)
            .ok_or(ApiError::BadRequest("opaque relay is unavailable"));
    }
    Ok(None)
}

/// 计算发起端（Initiator）中继令牌的签名过期时间。
///
/// 对于 `device.connect` 持久会话（`session_expires_at` 为 9999 年哨兵），即便目标端当前
/// 广告仅剩 90 秒窗口，也应签发最长 9 分钟（低于 relay 10 分钟硬上限）的 Initiator 令牌，
/// 防止短令牌心跳把目标端维持的活跃路由有效期往回覆盖或提前过期断流。
pub(crate) fn initiator_relay_token_expiry(
    now: DateTime<Utc>,
    endpoint_expires_at: DateTime<Utc>,
    session_expires_at: Option<DateTime<Utc>>,
) -> DateTime<Utc> {
    let max_expiry = now + Duration::minutes(9);
    session_expires_at
        .unwrap_or(endpoint_expires_at)
        .min(max_expiry)
}

/// 为发起端正在使用的既有/排空（draining）中继路由签发新的 Initiator 能力令牌。
///
/// 当目标端已经发布新路由到 `device_endpoint_advertisements` 时，发起端活跃 QUIC 隧道仍绑定
/// 在旧的 `relay_route` 上；此处按 `(device_id, relay_route)` 校验未过期的 `relay_assignments`，
/// 若该路由已彻底淘汰则返回 `Ok(None)` 而不阻断普通端点刷新。
pub async fn sign_initiator_renewal(
    state: &AppState,
    device_id: &str,
    relay_route: &str,
    token_expiry: DateTime<Utc>,
) -> ApiResult<Option<String>> {
    validate_relay_metadata(Some("127.0.0.1:1"), Some(relay_route), token_expiry)?;
    {
        let row: Option<Node> = sqlx::query_as::query_as(
            concat!(
                "SELECT ",
                relay_server_cols_aliased!(),
                " FROM relay_servers n \
                 JOIN relay_assignments a ON a.relay_node_id=n.id \
                 WHERE a.device_id=$1 AND a.relay_route=$2 AND n.enabled=TRUE AND (n.personal_owner IS NULL OR n.personal_owner=(SELECT owner_account_id FROM devices WHERE id=a.device_id)) AND a.expires_at>now()"
            ),
        )
        .bind(device_id)
        .bind(relay_route)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| ApiError::Internal)?;
        if let Some(node) = row {
            let key = personal::node_key(state, &node)?;
            return Ok(opaque_relay::registration_token(
                &key,
                relay_route,
                opaque_relay::Role::Initiator,
                token_expiry,
            ));
        }
        if managed(&state.db).await? {
            return Ok(None);
        }
    }
    let Some(key) = state.relay_registration_key else {
        return Ok(None);
    };
    Ok(opaque_relay::registration_token(
        &key,
        relay_route,
        opaque_relay::Role::Initiator,
        token_expiry,
    ))
}

pub async fn decorate(
    state: &AppState,
    endpoint: &mut DeviceEndpointAdvertisement,
) -> ApiResult<()> {
    let token_expiry =
        initiator_relay_token_expiry(Utc::now(), endpoint.expires_at, endpoint.session_expires_at);
    if let Some(id) = endpoint.relay_node_id {
        let node: Node =
            sqlx::query_as::query_as(concat!(
                "SELECT ",
                relay_server_cols!(),
                " FROM relay_servers WHERE id=$1 AND enabled=TRUE AND (personal_owner IS NULL OR EXISTS (
                  SELECT 1 FROM relay_assignments a JOIN devices d ON d.id=a.device_id
                  WHERE a.relay_node_id=$1 AND a.relay_route=$2 AND a.expires_at>now() AND d.owner_account_id=personal_owner))"
            ))
                .bind(id)
                .bind(&endpoint.relay_route)
                .fetch_optional(&state.db)
                .await
                .map_err(|_| ApiError::Internal)?
                .ok_or(ApiError::ServiceUnavailable(
                    "assigned relay server is disabled or unavailable",
                ))?;
        if endpoint.relay_candidate.as_deref() != Some(node.udp_address.as_str()) {
            return Err(ApiError::Conflict);
        }
        let key = personal::node_key(state, &node)?;
        let route = endpoint.relay_route.as_deref().ok_or(ApiError::Internal)?;
        endpoint.relay_registration = opaque_relay::registration_token(
            &key,
            route,
            opaque_relay::Role::Initiator,
            token_expiry,
        );
        endpoint.relay_websocket_url = node.wss_url;
        return if endpoint.relay_registration.is_some() {
            Ok(())
        } else {
            Err(ApiError::Internal)
        };
    }
    if endpoint.relay_route.is_some() && managed(&state.db).await? {
        return Err(ApiError::ServiceUnavailable(
            "endpoint requires a managed relay assignment",
        ));
    }
    if endpoint.relay_candidate.is_some() && state.relay_websocket.is_some() {
        endpoint.relay_websocket_url = state.relay_websocket_url.clone();
    }
    if let Some(route) = endpoint.relay_route.as_deref() {
        let key = state.relay_registration_key.ok_or(ApiError::Internal)?;
        endpoint.relay_registration = opaque_relay::registration_token(
            &key,
            route,
            opaque_relay::Role::Initiator,
            token_expiry,
        );
        if endpoint.relay_registration.is_none() {
            return Err(ApiError::Internal);
        }
    }
    Ok(())
}

/// Derives a sibling WebSocket URL (`/v1/mdns-ssh/agent-ws` or `/v1/mdns-ssh/ws`)
/// from a relay node's validated `wss_url` while keeping scheme/host/port intact.
pub(crate) fn derive_relay_ws_url(wss_url: &str, path: &str) -> Option<String> {
    let mut parsed = reqwest::Url::parse(wss_url.trim()).ok()?;
    if !matches!(parsed.scheme(), "wss" | "ws") {
        return None;
    }
    parsed.set_path(path);
    parsed.set_query(None);
    parsed.set_fragment(None);
    Some(parsed.to_string())
}

/// Resolves the preferred Relay SSH Gateway host, port, and browser WebSSH URL for `device_id`,
/// preferring an enabled SSH-capable Relay node currently assigned to that device and falling back
/// to the lowest-priority SSH-capable Relay node or control-plane defaults.
pub(crate) async fn resolve_ssh_gateway_for_device(
    db: &PgPool,
    registry: &Config,
    device_id: &str,
    fallback_host: &str,
    fallback_port: u16,
) -> (String, u16, Option<String>) {
    let preferred_rows: Vec<(Option<String>, Option<i32>, Option<String>, String)> =
        sqlx::query_as::query_as(
            "SELECT r.ssh_gateway_host, r.ssh_gateway_port, r.wss_url, r.key_ref
             FROM relay_servers r
             WHERE r.enabled = TRUE
               AND r.ssh_gateway_host IS NOT NULL
               AND r.wss_url IS NOT NULL
               AND (
                   EXISTS (
                       SELECT 1 FROM device_endpoint_advertisements dea
                       WHERE dea.device_id = $1 AND dea.relay_node_id = r.id AND dea.expires_at > now()
                   )
                   OR EXISTS (
                       SELECT 1 FROM relay_assignments ra
                       WHERE ra.device_id = $1 AND ra.relay_node_id = r.id AND ra.expires_at > now()
                   )
               )
             ORDER BY r.priority, r.id
             LIMIT 16",
        )
        .bind(device_id)
        .fetch_all(db)
        .await
        .unwrap_or_default();

    for (host_opt, port_opt, wss_opt, key_ref) in preferred_rows {
        if !registry.keys.contains_key(&key_ref) {
            continue;
        }
        if let (Some(host), Some(wss_url)) = (host_opt, wss_opt) {
            let port = port_opt
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p > 0)
                .unwrap_or(2222);
            return (
                host,
                port,
                derive_relay_ws_url(&wss_url, "/v1/mdns-ssh/ws"),
            );
        }
    }

    let global_rows: Vec<(Option<String>, Option<i32>, Option<String>, String)> =
        sqlx::query_as::query_as(
            "SELECT ssh_gateway_host, ssh_gateway_port, wss_url, key_ref
             FROM relay_servers
             WHERE enabled = TRUE
               AND ssh_gateway_host IS NOT NULL
               AND wss_url IS NOT NULL
             ORDER BY priority, id
             LIMIT 32",
        )
        .fetch_all(db)
        .await
        .unwrap_or_default();

    for (host_opt, port_opt, wss_opt, key_ref) in global_rows {
        if !registry.keys.contains_key(&key_ref) {
            continue;
        }
        if let (Some(host), Some(wss_url)) = (host_opt, wss_opt) {
            let port = port_opt
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p > 0)
                .unwrap_or(2222);
            return (
                host,
                port,
                derive_relay_ws_url(&wss_url, "/v1/mdns-ssh/ws"),
            );
        }
    }

    (fallback_host.to_owned(), fallback_port, None)
}

#[derive(Clone, Debug)]
pub(crate) struct AuthenticatedRelayNode {
    pub id: Uuid,
    pub name: String,
    pub agent_ws_url: String,
}

const RELAY_AUTH_SKEW_SECONDS: i64 = 60;

/// Computes `{ts}\n{method}\n{path}\n{sha256_hex(body)}` HMAC-SHA256 signature encoded as unpadded URL-safe Base64.
pub(crate) fn sign_relay_control_request(
    key: &[u8; 32],
    ts: i64,
    method: &str,
    path: &str,
    body: &[u8],
) -> String {
    let body_hash: String = Sha256::digest(body)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let payload = format!("{ts}\n{method}\n{path}\n{body_hash}");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("32-byte HMAC key is valid");
    mac.update(payload.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

/// Authenticates an internal request from an enabled `aixnn-opaque-relay` node using
/// HMAC-SHA256 over timestamp, method, path, and SHA-256 request body digest, and derives
/// `agent_ws_url` strictly from the registry's stored `wss_url`.
pub(crate) async fn authenticate_relay_request(
    state: &AppState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
) -> ApiResult<AuthenticatedRelayNode> {
    let key_ref = headers
        .get("x-aixnn-relay-key-ref")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| valid_key_ref(v))
        .ok_or(ApiError::Unauthorized)?;
    let ts: i64 = headers
        .get("x-aixnn-relay-ts")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
        .ok_or(ApiError::Unauthorized)?;
    let sig_raw = headers
        .get("x-aixnn-relay-sig")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 128)
        .ok_or(ApiError::Unauthorized)?;

    let now_ts = Utc::now().timestamp();
    if (now_ts - ts).abs() > RELAY_AUTH_SKEW_SECONDS {
        return Err(ApiError::Unauthorized);
    }

    let key = state
        .relay_registry
        .keys
        .get(key_ref)
        .ok_or(ApiError::Unauthorized)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_raw)
        .map_err(|_| ApiError::Unauthorized)?;

    let body_hash: String = Sha256::digest(body)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let payload = format!("{ts}\n{method}\n{path}\n{body_hash}");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| ApiError::Internal)?;
    mac.update(payload.as_bytes());
    mac.verify_slice(&sig_bytes)
        .map_err(|_| ApiError::Unauthorized)?;

    let explicit_node_id: Option<Uuid> = match headers.get("x-aixnn-relay-node-id") {
        Some(value) => {
            let parsed = value
                .to_str()
                .ok()
                .and_then(|raw| Uuid::parse_str(raw.trim()).ok())
                .ok_or(ApiError::Unauthorized)?;
            Some(parsed)
        }
        None => None,
    };

    let nodes: Vec<Node> = if let Some(node_id) = explicit_node_id {
        sqlx::query_as::query_as(concat!(
            "SELECT ",
            relay_server_cols!(),
            " FROM relay_servers WHERE id=$1 AND key_ref=$2 AND enabled=TRUE"
        ))
        .bind(node_id)
        .bind(key_ref)
        .fetch_all(&state.db)
        .await
        .map_err(|_| ApiError::Internal)?
    } else {
        sqlx::query_as::query_as(concat!(
            "SELECT ",
            relay_server_cols!(),
            " FROM relay_servers WHERE key_ref=$1 AND enabled=TRUE ORDER BY priority, id LIMIT 2"
        ))
        .bind(key_ref)
        .fetch_all(&state.db)
        .await
        .map_err(|_| ApiError::Internal)?
    };

    if nodes.len() > 1 {
        return Err(ApiError::Conflict);
    }
    let node = nodes.into_iter().next().ok_or(ApiError::Forbidden)?;
    let Some(wss_url) = node.wss_url.as_deref() else {
        return Err(ApiError::ConnectionConflict("relay_wss_not_configured"));
    };
    let Some(agent_ws_url) = derive_relay_ws_url(wss_url, "/v1/mdns-ssh/agent-ws") else {
        return Err(ApiError::ConnectionConflict("relay_wss_not_configured"));
    };

    Ok(AuthenticatedRelayNode {
        id: node.id,
        name: node.name,
        agent_ws_url,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use tower::ServiceExt;

    #[test]
    fn config_and_activation_validate_without_exposing_keys() {
        let key = URL_SAFE_NO_PAD.encode([31u8; 32]);
        let config = Config::from_values(&|name| match name {
            "AIXNN_PLATFORM_ADMIN_ACCOUNT_IDS" => {
                Some("00000000-0000-0000-0000-000000000001".into())
            }
            "AIXNN_RELAY_REGISTRATION_KEYS" => Some(format!("{{\"region-a\":\"{key}\"}}")),
            _ => None,
        })
        .unwrap();
        assert_eq!(config.admins.len(), 1);
        let mut node = NodeInput {
            name: "Test relay".into(),
            region: "local".into(),
            udp_address: "127.0.0.1:9000".into(),
            wss_url: Some("ws://127.0.0.1:8080/v1/relay/ws".into()),
            ssh_gateway_host: Some("ssh-local.aixnn.com".into()),
            ssh_gateway_port: Some(2222),
            priority: 0,
            enabled: true,
            key_ref: "region-a".into(),
            version: None,
        };
        assert!(validate_node(&node, &config).is_ok());
        // 端口存在但主机名为空时必须拒绝。
        let mut bad_ssh_node = NodeInput {
            name: "Test relay".into(),
            region: "local".into(),
            udp_address: "127.0.0.1:9000".into(),
            wss_url: Some("ws://127.0.0.1:8080/v1/relay/ws".into()),
            ssh_gateway_host: None,
            ssh_gateway_port: Some(2222),
            priority: 0,
            enabled: true,
            key_ref: "region-a".into(),
            version: None,
        };
        assert!(matches!(
            validate_node(&bad_ssh_node, &config),
            Err(ApiError::BadRequest(_))
        ));
        bad_ssh_node.ssh_gateway_host = Some("ssh-local.aixnn.com".into());
        bad_ssh_node.wss_url = None;
        assert!(matches!(
            validate_node(&bad_ssh_node, &config),
            Err(ApiError::BadRequest(_))
        ));
        node.key_ref = "missing".into();
        assert!(matches!(
            validate_node(&node, &config),
            Err(ApiError::BadRequest(_))
        ));
        node.enabled = false;
        assert!(validate_node(&node, &config).is_ok());
        assert!(
            Config::from_values(&|name| (name == "AIXNN_RELAY_REGISTRATION_KEYS")
                .then(|| "{\"x\":\"secret-invalid\"}".into()))
            .is_err()
        );
    }
    async fn request(
        app: &Router,
        method: &str,
        path: &str,
        token: Option<&str>,
        value: Value,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json");
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let response = app
            .clone()
            .oneshot(builder.body(Body::from(value.to_string())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        if path.starts_with("/v1/admin/") || path.ends_with("/relay-assignment") {
            assert_eq!(
                response
                    .headers()
                    .get("cache-control")
                    .and_then(|value| value.to_str().ok()),
                Some("no-store")
            );
        }
        let bytes = to_bytes(response.into_body(), 1_000_000).await.unwrap();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, body)
    }

    /// Explicit isolated-DB test: never reads DATABASE_URL or production settings.
    #[tokio::test]
    #[ignore = "requires dedicated AIXNN_RELAY_TEST_DATABASE_URL with empty test database"]
    async fn postgres_registry_api_assignment_and_user_pagination() {
        let url = env::var("AIXNN_RELAY_TEST_DATABASE_URL").expect("dedicated test URL required");
        let parsed = reqwest::Url::parse(&url).unwrap();
        assert!(
            matches!(parsed.host_str(), Some("127.0.0.1" | "localhost"))
                && parsed.path().contains("registry_test"),
            "isolated loopback registry_test database required"
        );
        let db = PgPoolOptions::new()
            .max_connections(8)
            .connect(&url)
            .await
            .unwrap();
        sqlx::migrate::Migrator::new(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("migrations")
                .as_path(),
        )
        .await
        .unwrap()
        .run(&db)
        .await
        .unwrap();
        let admin_id = Uuid::from_u128(1);
        let ordinary_id = Uuid::from_u128(2);
        let unverified_id = Uuid::from_u128(3);
        for (id, email, verified, token) in [
            (admin_id, "admin-registry@example.test", true, "admin-token"),
            (
                ordinary_id,
                "user-registry@example.test",
                true,
                "ordinary-token",
            ),
            (
                unverified_id,
                "unverified-registry@example.test",
                false,
                "unverified-token",
            ),
        ] {
            sqlx::query::query("INSERT INTO accounts(id,email,password_hash,email_verified_at,created_at) VALUES($1,$2,'not-a-password',CASE WHEN $3 THEN now() ELSE NULL END,'2026-01-01')").bind(id).bind(email).bind(verified).execute(&db).await.unwrap();
            sqlx::query::query("INSERT INTO sessions(token_hash,account_id,expires_at) VALUES($1,$2,now()+interval '1 hour')").bind(token_hash(token)).bind(id).execute(&db).await.unwrap();
        }
        let proof = "registry-install-proof";
        sqlx::query::query("INSERT INTO devices(id,install_proof_hash,owner_account_id,status) VALUES('000123456789',$1,$2,'active')").bind(hash_secret(proof).unwrap()).bind(admin_id).execute(&db).await.unwrap();
        let second_proof = "registry-install-proof-other";
        sqlx::query::query("INSERT INTO devices(id,install_proof_hash,owner_account_id,status) VALUES('000987654321',$1,$2,'active')")
            .bind(hash_secret(second_proof).unwrap()).bind(admin_id).execute(&db).await.unwrap();
        let mut state = AppState {
            db: db.clone(),
            device_enrollment_origin: crate::device_enrollment::DEFAULT_ORIGIN.into(),
            session_ttl: Duration::hours(1),
            personal_relay_secret: [42; 32],
            orca_hub: orca_bridge::Hub::new([42; 32]),
            cloudflare_dns: None,
            mfa_secret_encryption_key: [0; 32],
            verification_delivery: VerificationDelivery::ExplicitDevelopmentResponse,
            password_reset_delivery: PasswordResetDelivery::ExplicitDevelopmentResponse,
            signaling: SignalingHub::default(),
            turn: None,
            relay_registry: Config {
                admins: HashSet::from([admin_id, unverified_id]),
                keys: HashMap::from([("test-key".into(), [31; 32])]),
            },
            relay_registration_key: Some([7; 32]),
            relay_websocket_url: None,
            relay_websocket: None,
            virtual_lan_hub: virtual_lan::TunnelHub::default(),
            webssh_hub: crate::mdns_ssh::WebSshHub::default(),
            relay_runtime: RelayRuntimeHub::default(),
            ssh_gateway_host: "ssh.aixnn.com".into(),
            ssh_gateway_port: 2222,
            primary_proof_cache: crate::primary_device::ProofCache::default(),
        };
        let app = router(state.clone());
        assert_eq!(
            request(&app, "GET", "/v1/admin/session", None, Value::Null)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request(
                &app,
                "GET",
                "/v1/admin/session",
                Some("ordinary-token"),
                Value::Null
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            request(
                &app,
                "GET",
                "/v1/admin/session",
                Some("unverified-token"),
                Value::Null
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            request(
                &app,
                "GET",
                "/v1/admin/session",
                Some("admin-token"),
                Value::Null
            )
            .await
            .1["managed_mode"],
            false
        );
        let expires = Utc::now() + Duration::minutes(5);
        let assignment_input = json!({"relay_route":"registry-route-123456","expires_at":expires});
        // 请求路径中的设备 ID 需与上方插入的 12 位零填充格式（`000123456789` / `000987654321`）保持一致。
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/devices/000123456789/relay-assignment",
                Some("bad-proof"),
                assignment_input.clone()
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/devices/000123456789/relay-assignment",
                Some(proof),
                assignment_input.clone()
            )
            .await
            .1["mode"],
            "legacy"
        );
        // Enrollment is single-use and only a reachable node can become a
        // private candidate. Override the socket after validation for loopback.
        let personal = "/v1/personal-relay";
        let (status, created) = request(
            &app,
            "POST",
            personal,
            Some("admin-token"),
            json!({"name":"Home","ip":"1.2.3.4","port":29443}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{created}");
        let id = created["id"].as_str().unwrap();
        let action = format!("{personal}/{id}");
        assert_eq!(
            request(
                &app,
                "POST",
                &action,
                Some("ordinary-token"),
                json!("remove")
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            request(&app, "GET", personal, Some("ordinary-token"), Value::Null)
                .await
                .1,
            Value::Null
        );
        let code = created["code"].as_str();
        let enroll = "/v1/personal-relay/enroll";
        let environment = json!({"os":"Debian GNU/Linux 12","release":"6.1","arch":"x86_64"});
        let enrollment = json!({"id":id,"certificate":URL_SAFE_NO_PAD.encode([42u8;512]),"environment":environment});
        let (status, credentials) = request(&app, "POST", enroll, code, enrollment.clone()).await;
        assert_eq!(credentials["port"], 29443, "{credentials}");
        assert_eq!(status, StatusCode::OK, "{credentials}");
        assert_eq!(
            request(&app, "POST", enroll, code, enrollment).await.0,
            StatusCode::UNAUTHORIZED
        );
        let key: [u8; 32] = URL_SAFE_NO_PAD
            .decode(credentials["registration"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let relay = opaque_relay::OpaqueRelay::bind("127.0.0.1:0".parse().unwrap(), key)
            .await
            .unwrap();
        let addr = relay.local_addr().unwrap().to_string();
        relay.spawn();
        sqlx::query::query("UPDATE relay_servers SET personal_address=$1 WHERE personal_owner=$2")
            .bind(&addr)
            .bind(admin_id)
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/personal-relay/heartbeat",
                credentials["heartbeat"].as_str(),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
        let (status, details) =
            request(&app, "GET", personal, Some("admin-token"), Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(details["environment"], environment);
        assert_eq!(details["online"], true);
        assert!(details["latency_ms"].as_u64().is_some(), "{details}");
        let (status,link)=request(&app,"POST","/v1/orca/link",Some("admin-token"),Value::Null).await;
        assert_eq!(status,StatusCode::OK);
        assert_eq!(link["personal"],true);
        assert!(link["expires_at"].is_null(), "default Orca link must be non-expiring: {link}");
        assert!(link["url"].as_str().unwrap().starts_with(&format!("wss://urelay-{}.tun.aixnn.com:29443/ws/orca?token=orc1_",id)));
        let link_id = link["id"].as_str().unwrap().to_owned();
        let (list_status, list_body) = request(&app, "GET", "/v1/orca/links", Some("admin-token"), Value::Null).await;
        assert_eq!(list_status, StatusCode::OK);
        assert_eq!(list_body["items"][0]["id"], link_id);
        assert_eq!(list_body["items"][0]["active"], true);
        let (rev_status, rev_body) = request(&app, "POST", &format!("/v1/orca/links/{link_id}/revoke"), Some("admin-token"), Value::Null).await;
        assert_eq!(rev_status, StatusCode::OK);
        assert_eq!(rev_body["revoked"], true);
        let (list_status, list_body) = request(&app, "GET", "/v1/orca/links", Some("admin-token"), Value::Null).await;
        assert_eq!(list_status, StatusCode::OK);
        assert_eq!(list_body["items"][0]["active"], false);
        assert!(list_body["items"][0]["revoked_at"].is_string());
        let (rev_sync_status, rev_sync_body) = request(
            &app,
            "GET",
            "/v1/personal-relay/orca-revocations",
            credentials["heartbeat"].as_str(),
            Value::Null,
        ).await;
        assert_eq!(rev_sync_status, StatusCode::OK);
        assert!(rev_sync_body["revoked_orca_ids"].as_array().unwrap().iter().any(|v| v.as_str() == Some(&link_id)));
        let (_, assigned) = request(
            &app,
            "POST",
            "/v1/devices/000123456789/relay-assignment",
            Some(proof),
            assignment_input.clone(),
        )
        .await;
        assert_eq!(assigned["relay_node_id"], id, "{assigned}");
        assert_eq!(assigned["relay_candidate"], addr);
        assert_eq!(
            assigned["relay_registration"],
            opaque_relay::registration_token(
                &key,
                "registry-route-123456",
                opaque_relay::Role::Target,
                expires
            )
            .unwrap()
        );
        assert_eq!(
            sign_initiator_renewal(&state, "000123456789", "registry-route-123456", expires)
                .await
                .unwrap(),
            opaque_relay::registration_token(
                &key,
                "registry-route-123456",
                opaque_relay::Role::Initiator,
                expires
            )
        );
        let mut endpoint = DeviceEndpointAdvertisement {
            session_expires_at: None,
            credential_kind: None,
            direct_session_id: Uuid::new_v4(),
            authorization_id: Uuid::new_v4(),
            candidate: String::new(),
            candidates: vec![],
            certificate_der_b64: String::new(),
            certificate_fingerprint: String::new(),
            expires_at: expires,
            relay_candidate: Some(addr.clone()),
            relay_node_id: Some(id.parse().unwrap()),
            relay_route: Some("registry-route-123456".into()),
            turn_candidate: None,
            relay_registration: None,
            active_relay_registration: None,
            relay_websocket_url: None,
        };
        decorate(&state, &mut endpoint).await.unwrap();
        assert_eq!(
            endpoint.relay_registration,
            opaque_relay::registration_token(
                &key,
                "registry-route-123456",
                opaque_relay::Role::Initiator,
                expires
            )
        );
        sqlx::query::query("UPDATE devices SET owner_account_id=$1 WHERE id='000987654321'")
            .bind(ordinary_id)
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/devices/000987654321/relay-assignment",
                Some(second_proof),
                assignment_input.clone()
            )
            .await
            .1["mode"],
            "legacy"
        );
        sqlx::query::query("UPDATE devices SET owner_account_id=$1 WHERE id='000987654321'")
            .bind(admin_id)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query::query("UPDATE relay_servers SET reachable_until=now()-interval '1 second' WHERE personal_owner=$1")
            .bind(admin_id).execute(&db).await.unwrap();
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/devices/000123456789/relay-assignment",
                Some(proof),
                json!({"relay_route":"new-route-after-offline","expires_at":expires})
            )
            .await
            .1["mode"],
            "legacy"
        );
        let (status,link)=request(&app,"POST","/v1/orca/link",Some("admin-token"),Value::Null).await;
        assert_eq!(status,StatusCode::OK);
        assert_eq!(link["personal"],false);
        assert!(link["expires_at"].is_null());
        assert!(link["url"].as_str().unwrap().starts_with("wss://aixnn.com/ws/orca?token=orc1_"));
        // Strictly reject a second active platform Orca link until the first is revoked.
        let (dup_status, dup_body) = request(&app, "POST", "/v1/orca/link", Some("admin-token"), json!({"target":"platform"})).await;
        assert_eq!(dup_status, StatusCode::CONFLICT, "{dup_body}");
        assert_eq!(dup_body["error"], "platform_orca_link_limit_reached");
        let (personal_offline_status, personal_offline_body) = request(&app, "POST", "/v1/orca/link", Some("admin-token"), json!({"target":"personal"})).await;
        assert_eq!(personal_offline_status, StatusCode::CONFLICT, "{personal_offline_body}");
        assert_eq!(personal_offline_body["error"], "personal_relay_unavailable");
        let (list_status, list_body) = request(&app, "GET", "/v1/orca/links", Some("admin-token"), Value::Null).await;
        assert_eq!(list_status, StatusCode::OK);
        assert_eq!(list_body["platform_limit"], 1);
        assert_eq!(list_body["platform_active_count"], 1);
        let platform_link_id = link["id"].as_str().unwrap().to_owned();
        let platform_url = link["url"].as_str().unwrap();
        let platform_token = platform_url.split("token=").nth(1).unwrap();
        assert_eq!(
            request(&app, "POST", &format!("/v1/orca/links/{platform_link_id}/revoke"), Some("admin-token"), Value::Null).await.0,
            StatusCode::OK
        );
        // After revocation, platform quota is freed and creating a new link succeeds.
        let (recreate_status, recreated) = request(&app, "POST", "/v1/orca/link", Some("admin-token"), json!({"target":"platform"})).await;
        assert_eq!(recreate_status, StatusCode::OK, "{recreated}");
        assert_eq!(
            request(&app, "POST", &format!("/v1/orca/links/{}/revoke", recreated["id"].as_str().unwrap()), Some("admin-token"), Value::Null).await.0,
            StatusCode::OK
        );
        let ws_req = axum::http::Request::builder()
            .uri(format!("/ws/orca?token={platform_token}"))
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .body(axum::body::Body::empty())
            .unwrap();
        let ws_res = app.clone().oneshot(ws_req).await.unwrap();
        assert_eq!(ws_res.status(), StatusCode::UNAUTHORIZED);
        let (status, changed) = request(
            &app,
            "POST",
            &action,
            Some("admin-token"),
            json!({"change_port":443}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{changed}");
        assert_eq!(changed["id"], id);
        let (status, rotated) = request(&app, "POST", enroll, changed["code"].as_str(),
            json!({"id":id,"certificate":URL_SAFE_NO_PAD.encode([42u8;512])})).await;
        assert_eq!(status, StatusCode::OK, "{rotated}");
        assert_ne!(rotated["registration"], credentials["registration"]);
        assert_eq!(rotated["port"],443);
        let owner_status = request(&app, "GET", personal, Some("admin-token"), Value::Null).await.1;
        assert_eq!(owner_status["certificate"], URL_SAFE_NO_PAD.encode([42u8;512]));
        assert_eq!(
            request(&app, "GET", personal, Some("admin-token"), Value::Null)
                .await
                .1["address"],
            "127.0.0.1:443"
        );
        let action = format!("{personal}/{}", changed["id"].as_str().unwrap());
        for op in ["disable", "enable", "remove"] {
            assert_eq!(
                request(&app, "POST", &action, Some("admin-token"), json!(op))
                    .await
                    .0,
                StatusCode::OK
            );
        }
        // Zero-form creation generates an install code immediately with pending IP on port 8443.
        let (zf_status, zf_created) = request(&app, "POST", personal, Some("admin-token"), json!({})).await;
        assert_eq!(zf_status, StatusCode::OK, "{zf_created}");
        assert_eq!(zf_created["port"], 8443);
        let zf_id = zf_created["id"].as_str().unwrap();
        let zf_action = format!("{personal}/{zf_id}");
        let (zf_enroll_status, zf_enrolled) = request(
            &app,
            "POST",
            enroll,
            zf_created["code"].as_str(),
            json!({"id":zf_id,"certificate":URL_SAFE_NO_PAD.encode([42u8;512]),"ip":"1.2.3.4","hostname":"vps-tokyo"}),
        ).await;
        assert_eq!(zf_enroll_status, StatusCode::OK, "{zf_enrolled}");
        let zf_status_body = request(&app, "GET", personal, Some("admin-token"), Value::Null).await.1;
        assert_eq!(zf_status_body["address"], "1.2.3.4:8443");
        assert_eq!(zf_status_body["name"], "vps-tokyo");
        // Name-only edit keeps credentials intact.
        let (upd_status, upd_body) = request(
            &app,
            "POST",
            &zf_action,
            Some("admin-token"),
            json!({"update":{"name":"Tokyo Prod"}}),
        ).await;
        assert_eq!(upd_status, StatusCode::OK, "{upd_body}");
        assert!(upd_body.get("code").is_none());
        assert_eq!(request(&app, "GET", personal, Some("admin-token"), Value::Null).await.1["name"], "Tokyo Prod");
        assert_eq!(request(&app, "POST", &zf_action, Some("admin-token"), json!("remove")).await.0, StatusCode::OK);
        let mut input = json!({"name":"Test node","region":"local","udp_address":"127.0.0.1:9010","wss_url":"ws://127.0.0.1:8080/v1/relay/ws","priority":10,"enabled":true,"key_ref":"missing"});
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/admin/relay-servers",
                Some("admin-token"),
                input.clone()
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        input["key_ref"] = json!("test-key");
        let (status, node) = request(
            &app,
            "POST",
            "/v1/admin/relay-servers",
            Some("admin-token"),
            input.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{node}");
        assert_eq!(node["key_configured"], true);
        assert!(!node
            .to_string()
            .contains(&URL_SAFE_NO_PAD.encode([31u8; 32])));
        let node_id: Uuid = serde_json::from_value(node["id"].clone()).unwrap();
        let path = format!("/v1/admin/relay-servers/{node_id}");
        let (status, assigned) = request(
            &app,
            "POST",
            "/v1/devices/000123456789/relay-assignment",
            Some(proof),
            assignment_input.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{assigned}");
        assert_eq!(assigned["mode"], "managed");
        assert_eq!(assigned["relay_node_id"], node["id"]);
        assert_eq!(
            assigned["relay_registration"],
            opaque_relay::registration_token(
                &[31; 32],
                "registry-route-123456",
                opaque_relay::Role::Target,
                expires
            )
            .unwrap()
        );
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/devices/000987654321/relay-assignment",
                Some(second_proof),
                assignment_input.clone()
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        let other_route = json!({"relay_route":"registry-route-next-123456","expires_at":expires});
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/devices/000123456789/relay-assignment",
                Some(proof),
                other_route
            )
            .await
            .0,
            StatusCode::OK
        );
        // Another assignment by A must not release A's old live route to B.
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/devices/000987654321/relay-assignment",
                Some(second_proof),
                assignment_input.clone()
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        let der = [42u8; 64];
        let mut publication = json!({"candidates":["127.0.0.1:12345"],"certificate_der_b64":URL_SAFE_NO_PAD.encode(der),"certificate_fingerprint":format!("{:x}",Sha256::digest(der)),"expires_at":expires,"relay_candidate":assigned["relay_candidate"],"relay_route":"wrong-route-123456","relay_node_id":node["id"]});
        let endpoint_path = "/v1/devices/000123456789/endpoint";
        assert_eq!(
            request(
                &app,
                "POST",
                endpoint_path,
                Some(proof),
                publication.clone()
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        publication["relay_route"] = json!("registry-route-123456");
        publication["relay_candidate"] = json!("127.0.0.1:9011");
        assert_eq!(
            request(
                &app,
                "POST",
                endpoint_path,
                Some(proof),
                publication.clone()
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        publication["relay_candidate"] = assigned["relay_candidate"].clone();
        sqlx::query::query("UPDATE relay_assignments SET expires_at=now()-interval '1 second'")
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(
            request(
                &app,
                "POST",
                endpoint_path,
                Some(proof),
                publication.clone()
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/devices/000123456789/relay-assignment",
                Some(proof),
                assignment_input.clone()
            )
            .await
            .0,
            StatusCode::OK
        );
        let (status, published) = request(
            &app,
            "POST",
            endpoint_path,
            Some(proof),
            publication.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{published}");
        let mut endpoint = DeviceEndpointAdvertisement {
            session_expires_at: None,
            credential_kind: None,
            direct_session_id: Uuid::new_v4(),
            authorization_id: Uuid::new_v4(),
            candidate: "127.0.0.1:12345".into(),
            candidates: vec!["127.0.0.1:12345".into()],
            certificate_der_b64: URL_SAFE_NO_PAD.encode(der),
            certificate_fingerprint: format!("{:x}", Sha256::digest(der)),
            expires_at: expires,
            relay_candidate: Some("127.0.0.1:9010".into()),
            relay_node_id: Some(node_id),
            relay_route: Some("registry-route-123456".into()),
            turn_candidate: None,
            relay_registration: None,
            active_relay_registration: None,
            relay_websocket_url: None,
        };
        decorate(&state, &mut endpoint).await.unwrap();
        assert_eq!(
            endpoint.relay_registration,
            opaque_relay::registration_token(
                &[31; 32],
                "registry-route-123456",
                opaque_relay::Role::Initiator,
                expires
            )
        );
        assert_eq!(
            endpoint.relay_websocket_url,
            Some("ws://127.0.0.1:8080/v1/relay/ws".into())
        );
        let mut no_keys = state.clone();
        no_keys.relay_registry.keys.clear();
        assert!(matches!(
            decorate(&no_keys, &mut endpoint).await,
            Err(ApiError::ServiceUnavailable(_))
        ));
        assert_eq!(
            request(
                &router(no_keys),
                "POST",
                "/v1/devices/000123456789/relay-assignment",
                Some(proof),
                assignment_input.clone()
            )
            .await
            .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        input["version"] = json!(99);
        assert_eq!(
            request(&app, "PATCH", &path, Some("admin-token"), input.clone())
                .await
                .0,
            StatusCode::CONFLICT
        );
        input["version"] = json!(1);
        input["enabled"] = json!(false);
        assert_eq!(
            request(&app, "PATCH", &path, Some("admin-token"), input.clone())
                .await
                .0,
            StatusCode::OK
        );
        assert!(matches!(
            decorate(&state, &mut endpoint).await,
            Err(ApiError::ServiceUnavailable(_))
        ));
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/devices/000123456789/relay-assignment",
                Some(proof),
                assignment_input.clone()
            )
            .await
            .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            request(
                &app,
                "POST",
                endpoint_path,
                Some(proof),
                publication.clone()
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            request(
                &app,
                "DELETE",
                &path,
                Some("admin-token"),
                json!({"version":2})
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        input["version"] = json!(2);
        input["udp_address"] = json!("127.0.0.1:9012");
        assert_eq!(
            request(&app, "PATCH", &path, Some("admin-token"), input.clone())
                .await
                .0,
            StatusCode::CONFLICT
        );
        let first = request(
            &app,
            "GET",
            "/v1/admin/users?page=1&page_size=1&search=registry",
            Some("admin-token"),
            Value::Null,
        )
        .await
        .1;
        let second = request(
            &app,
            "GET",
            "/v1/admin/users?page=2&page_size=1&search=registry",
            Some("admin-token"),
            Value::Null,
        )
        .await
        .1;
        assert_eq!(first["total"], 3);
        assert_eq!(first["items"][0]["id"], admin_id.to_string());
        assert_ne!(first["items"][0]["id"], second["items"][0]["id"]);
        assert_eq!(first["items"][0].as_object().unwrap().len(), 4);
        assert_eq!(
            request(
                &app,
                "GET",
                "/v1/admin/users?page_size=101",
                Some("admin-token"),
                Value::Null
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            request(
                &app,
                "GET",
                "/v1/admin/users?search=%25",
                Some("admin-token"),
                Value::Null
            )
            .await
            .1["total"],
            0
        );
        sqlx::query::query("UPDATE relay_assignments SET expires_at=now()-interval '1 second'")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query::query(
            "UPDATE device_endpoint_advertisements SET expires_at=now()-interval '1 second'",
        )
        .execute(&db)
        .await
        .unwrap();
        assert_eq!(
            request(
                &app,
                "DELETE",
                &path,
                Some("admin-token"),
                json!({"version":2})
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            request(
                &app,
                "GET",
                "/v1/admin/relay-servers",
                Some("admin-token"),
                Value::Null
            )
            .await
            .1["managed_mode"],
            true
        );
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/devices/000123456789/relay-assignment",
                Some(proof),
                assignment_input
            )
            .await
            .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        state.relay_registry.admins.clear();
        assert_eq!(
            request(
                &router(state),
                "GET",
                "/v1/admin/session",
                Some("admin-token"),
                Value::Null
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        db.close().await;
    }

    #[tokio::test]
    async fn probe_node_measures_udp_and_wss_health_and_rejects_bad_keys() {
        use axum::{
            extract::{ws::WebSocketUpgrade, ConnectInfo},
            routing::get,
        };
        let key = [42u8; 32];
        let relay = opaque_relay::OpaqueRelay::bind("127.0.0.1:0".parse().unwrap(), key)
            .await
            .unwrap();
        let udp_addr = relay.local_addr().unwrap();
        let ws_bridge = relay.websocket_relay().unwrap();
        relay.spawn();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/v1/relay/ws",
            get(
                move |ConnectInfo(source): ConnectInfo<SocketAddr>, upgrade: WebSocketUpgrade| {
                    let bridge = ws_bridge.clone();
                    async move {
                        let permit = bridge.admit(source.ip()).unwrap();
                        upgrade
                            .max_frame_size(64 * 1024)
                            .max_message_size(64 * 1024)
                            .on_upgrade(move |ws| bridge.serve(ws, permit))
                    }
                },
            ),
        );
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let mut keys = HashMap::new();
        keys.insert("valid".to_owned(), key);
        keys.insert("wrong".to_owned(), [99u8; 32]);

        let now = Utc::now();
        let mut node = Node {
            id: Uuid::new_v4(),
            name: "Probe fixture".into(),
            region: "local".into(),
            udp_address: udp_addr.to_string(),
            wss_url: Some(format!("ws://{ws_addr}/v1/relay/ws")),
            ssh_gateway_host: None,
            ssh_gateway_port: None,
            priority: 10,
            enabled: true,
            key_ref: "valid".into(),
            version: 1,
            created_at: now,
            updated_at: now,
            key_configured: true,
            active_assignments: 0,
            active_endpoints: 0,
            runtime: None,
        };

        let healthy = probe_node_with_timeout(&node, &keys, StdDuration::from_millis(500)).await;
        assert_eq!(healthy.overall, "healthy");
        assert_eq!(healthy.udp.status, "ok");
        assert_eq!(healthy.wss.status, "ok");
        assert_eq!(healthy.ssh_gateway.status, "not_configured");
        assert!(healthy.best_latency_ms.is_some());

        node.key_ref = "wrong".into();
        let rejected = probe_node_with_timeout(&node, &keys, StdDuration::from_millis(250)).await;
        assert_eq!(rejected.overall, "offline");
        assert_eq!(rejected.udp.status, "timeout");
        assert_eq!(rejected.wss.status, "auth_rejected");
        assert!(rejected.best_latency_ms.is_none());

        node.key_ref = "missing".into();
        let unconfigured =
            probe_node_with_timeout(&node, &keys, StdDuration::from_millis(250)).await;
        assert_eq!(unconfigured.overall, "key_unconfigured");
        assert_eq!(unconfigured.udp.status, "key_unconfigured");
        assert_eq!(unconfigured.wss.status, "key_unconfigured");

        // Dead UDP port with live WSS should report degraded and use WSS latency.
        let unused_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_port = unused_udp.local_addr().unwrap().port();
        drop(unused_udp);
        node.key_ref = "valid".into();
        node.udp_address = format!("127.0.0.1:{dead_port}");
        let degraded = probe_node_with_timeout(&node, &keys, StdDuration::from_millis(250)).await;
        assert_eq!(degraded.overall, "degraded");
        assert_eq!(degraded.udp.status, "timeout");
        assert_eq!(degraded.wss.status, "ok");
        assert_eq!(degraded.best_latency_ms, degraded.wss.latency_ms);

        server.abort();
    }

    #[test]
    fn initiator_relay_token_expiry_grants_full_window_for_durable_sessions() {
        let now = Utc::now();
        let short_advertisement = now + Duration::seconds(90);
        let durable_sentinel = DateTime::parse_from_rfc3339("9999-12-31T23:59:59Z")
            .unwrap()
            .with_timezone(&Utc);

        let durable_expiry =
            initiator_relay_token_expiry(now, short_advertisement, Some(durable_sentinel));
        assert_eq!(durable_expiry, now + Duration::minutes(9));

        let short_session = initiator_relay_token_expiry(now, short_advertisement, None);
        assert_eq!(short_session, short_advertisement);

        let long_advertisement = now + Duration::minutes(20);
        assert_eq!(
            initiator_relay_token_expiry(now, long_advertisement, None),
            now + Duration::minutes(9)
        );
    }

    #[test]
    fn derives_relay_mdns_ws_urls_and_signatures() {
        assert_eq!(
            derive_relay_ws_url(
                "wss://relay-hk.aixnn.com/v1/relay/ws",
                "/v1/mdns-ssh/agent-ws"
            )
            .as_deref(),
            Some("wss://relay-hk.aixnn.com/v1/mdns-ssh/agent-ws")
        );
        assert_eq!(
            derive_relay_ws_url("https://relay-hk.aixnn.com/v1/relay/ws", "/v1/mdns-ssh/ws"),
            None
        );

        let key = [9u8; 32];
        let sig1 = sign_relay_control_request(
            &key,
            1_700_000_000,
            "POST",
            "/v1/internal/relay/ssh-gateway/admit",
            b"{}",
        );
        let sig2 = sign_relay_control_request(
            &key,
            1_700_000_000,
            "POST",
            "/v1/internal/relay/ssh-gateway/admit",
            b"{}",
        );
        assert_eq!(sig1, sig2);
        assert!(!sig1.contains('='));
    }

    #[tokio::test]
    async fn relay_runtime_hub_tracks_hello_updates_and_resets_on_reconnect() {
        let hub = RelayRuntimeHub::default();
        let node_id = Uuid::new_v4();
        let (conn1, mut rx1) = hub.register_connection(node_id).await;
        hub.record_hello(
            node_id,
            "0.2.86".into(),
            "linux-x86_64".into(),
            true,
            true,
            None,
        )
        .await;

        let cmd = json!({"type":"update_relay","manifest_url":"https://aixnn.com/downloads/relay/manifest.json"}).to_string();
        hub.send_update_command(node_id, Some("0.2.87".into()), cmd.clone())
            .await
            .unwrap();
        assert_eq!(rx1.recv().await.unwrap(), cmd);

        hub.record_update_status(node_id, "restarting".into(), Some("0.2.87".into()), None)
            .await;
        hub.disconnect(node_id, conn1).await;
        let snap_mid = hub.snapshot_all().await.remove(&node_id).unwrap();
        assert!(!snap_mid.connected);
        assert_eq!(snap_mid.update_state.as_deref(), Some("restarting"));

        let (_conn2, _rx2) = hub.register_connection(node_id).await;
        hub.record_hello(
            node_id,
            "0.2.87".into(),
            "linux-x86_64".into(),
            true,
            true,
            None,
        )
        .await;
        let snap_after = hub.snapshot_all().await.remove(&node_id).unwrap();
        assert!(snap_after.connected);
        assert_eq!(snap_after.running_version.as_deref(), Some("0.2.87"));
        assert_eq!(snap_after.update_state.as_deref(), Some("idle"));

        assert!(validate_relay_manifest_url(
            Some("https://evil.example.com/manifest.json"),
            "https://aixnn.com"
        )
        .is_err());
        assert_eq!(
            validate_relay_manifest_url(None, "https://aixnn.com").unwrap(),
            "https://aixnn.com/downloads/relay/manifest.json"
        );
    }

    #[test]
    fn relay_server_column_list_matches_node_row_schema() {
        let expected = [
            "id",
            "name",
            "region",
            "udp_address",
            "wss_url",
            "ssh_gateway_host",
            "ssh_gateway_port",
            "priority",
            "enabled",
            "key_ref",
            "version",
            "created_at",
            "updated_at",
        ];
        let cols: Vec<&str> = RELAY_SERVER_COLUMNS.split(',').collect();
        let aliased: Vec<&str> = RELAY_SERVER_COLUMNS_ALIASED.split(',').collect();
        assert_eq!(cols, expected);
        assert_eq!(
            aliased,
            expected
                .iter()
                .map(|c| format!("n.{c}"))
                .collect::<Vec<_>>()
        );
    }
}
