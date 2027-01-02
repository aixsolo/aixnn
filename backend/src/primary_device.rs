//! Same-account control is authorized by the server, not by a client mode flag.
use super::*;

const REQUIRED: &str = "primary_device_required";
const SWITCH_REQUIRED: &str = "primary_device_switch_required";
const UNAVAILABLE: &str = "primary_device_unavailable";
const APPROVAL_REQUIRED: &str = "primary_approval_required";
const PENDING: &str = "primary_approval_pending";
const DENIED: &str = "primary_approval_denied";
const PROOF_CACHE_TTL: StdDuration = StdDuration::from_secs(300);
const PROOF_CACHE_MAX_ENTRIES: usize = 2048;

/// 短期有界安装凭据校验缓存：以 `(device_id, install_proof_hash, sha256(proof))` 为键，
/// 避免审批等待期间每 2 秒重复执行高开销 Argon2 校验；设备重置导致 hash 变更时会立即未命中。
#[derive(Clone, Default)]
pub(super) struct ProofCache {
    entries: Arc<std::sync::Mutex<HashMap<(String, String, [u8; 32]), std::time::Instant>>>,
}

impl ProofCache {
    pub(super) fn verify(&self, device_id: &str, proof: &str, hash: &str) -> bool {
        let digest: [u8; 32] = Sha256::digest(proof.as_bytes()).into();
        let key = (device_id.to_owned(), hash.to_owned(), digest);
        let now = std::time::Instant::now();
        if let Ok(guard) = self.entries.lock() {
            if guard.get(&key).is_some_and(|expires_at| *expires_at > now) {
                return true;
            }
        }
        if !verify_secret(proof, hash) {
            return false;
        }
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= PROOF_CACHE_MAX_ENTRIES {
                guard.retain(|_, expires_at| *expires_at > now);
                if guard.len() >= PROOF_CACHE_MAX_ENTRIES {
                    guard.clear();
                }
            }
            guard.insert(key, now + PROOF_CACHE_TTL);
        }
        true
    }
}

pub(super) fn protocol_required() -> ApiError {
    ApiError::ConnectionConflict("approval_protocol_required")
}

#[derive(Deserialize)]
pub(super) struct Installation {
    device_id: String,
    install_proof: String,
}

#[derive(Deserialize)]
struct StepUp {
    password: Option<String>,
    totp_code: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct SetRequest {
    recovery_code: Option<String>,
    #[serde(flatten)]
    installation: Installation,
    target_device_id: String,
    #[serde(flatten)]
    step_up: StepUp,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Decision {
    // Older clients relied on the server to infer the lifetime from the request ID.
    Approve,
    ApproveAlways,
    ApproveOnce,
    Deny,
    Revoke,
}

#[derive(Deserialize)]
pub(super) struct DecisionRequest {
    #[serde(flatten)]
    installation: Installation,
    decision: Decision,
}

#[derive(Deserialize)]
pub(super) struct ApprovalRequest {
    #[serde(flatten)]
    installation: Installation,
    target_device_id: String,
    capability: String,
    requested_tool: Option<String>,
}

/// 轻量审批状态轮询载荷：仅检查单条待审请求当前状态，避免高开销全量状态查询与排他锁。
#[derive(Deserialize)]
pub(super) struct RequestStatusQuery {
    #[serde(flatten)]
    installation: Installation,
    target_device_id: String,
    capability: String,
    requested_tool: Option<String>,
    #[serde(default)]
    request_id: Option<Uuid>,
}

#[derive(Serialize)]
pub(super) struct Scope {
    pub capability: String,
    pub requested_tool: Option<&'static str>,
}

pub(super) fn scope(capability: &str, tool: Option<&str>) -> ApiResult<Scope> {
    let capability = capability.trim().to_ascii_lowercase();
    validate_capability(&capability)?;
    let tool = tool.map(|value| value.trim().to_ascii_lowercase());
    let requested_tool = match tool.as_deref() {
        None => None,
        Some("ai" | "ai_share") => Some("ai_share"),
        Some("aix_control" | "control_mcp") => Some("aix_control"),
        Some("voice" | "microphone") => Some("microphone"),
        Some(value) => Some(requested_connection_tool(Some(value)).ok_or_else(protocol_required)?),
    };
    Ok(Scope {
        capability,
        requested_tool,
    })
}

// Client headers are opaque credentials; never audit or Debug-print them.
#[derive(Clone, Copy)]
pub(super) struct Identity<'a> {
    id: &'a str,
    proof: &'a str,
}

impl Installation {
    fn identity(&self) -> ApiResult<Identity<'_>> {
        Identity::new(&self.device_id, &self.install_proof).ok_or_else(protocol_required)
    }
}

impl<'a> Identity<'a> {
    fn new(id: &'a str, proof: &'a str) -> Option<Self> {
        validate_device_id(id).ok()?;
        validate_install_proof(proof).ok()?;
        Some(Self { id, proof })
    }

    pub(super) fn for_target(headers: &'a HeaderMap, target: &str) -> ApiResult<Self> {
        Self::from_headers(headers)
            .filter(|identity| identity.id == target)
            .ok_or_else(protocol_required)
    }

    // Only session binding accepts historical AX IDs. The caller still locks
    // the row and verifies its active owner and original installation proof.
    pub(super) fn for_session(headers: &'a HeaderMap, target: &str) -> ApiResult<Self> {
        let (id, proof) = Self::header_parts(headers).ok_or_else(protocol_required)?;
        if id != target || !existing_device_id(id) || validate_install_proof(proof).is_err() {
            return Err(protocol_required());
        }
        Ok(Self { id, proof })
    }

    pub(super) fn from_headers(headers: &'a HeaderMap) -> Option<Self> {
        let (id, proof) = Self::header_parts(headers)?;
        Self::new(id, proof)
    }

    fn header_parts(headers: &'a HeaderMap) -> Option<(&'a str, &'a str)> {
        let read = |name| {
            let all = headers.get_all(name);
            let mut values = all.iter();
            let value = values.next()?.to_str().ok()?;
            values.next().is_none().then_some(value)
        };
        Some((read("x-aixnn-device-id")?, read("x-aixnn-install-proof")?))
    }
}

pub(super) type Tx<'a> = Transaction<'a, Postgres>;
type DeviceRow = (
    String,
    Option<Uuid>,
    String,
    String,
    i64,
    String,
    String,
    Option<String>,
);
pub(super) struct Device(DeviceRow);

impl Device {
    fn id(&self) -> &str {
        &self.0 .0
    }
    pub(super) fn active(&self) -> bool {
        self.0 .2 == "active"
    }
    pub(super) fn owner(&self) -> Option<Uuid> {
        self.0 .1
    }
    pub(super) fn epoch(&self) -> i64 {
        self.0 .4
    }
    fn primary_eligible(&self, account: Uuid) -> bool {
        self.active() && self.owner() == Some(account) && self.0 .5 == "desktop"
    }
    fn verify(&self, account: Uuid, identity: Identity<'_>) -> ApiResult<()> {
        if self.active()
            && self.id() == identity.id
            && self.owner() == Some(account)
            && verify_secret(identity.proof, &self.0 .3)
        {
            Ok(())
        } else {
            Err(protocol_required())
        }
    }
}

pub(super) struct Installations(Vec<Device>);

impl Installations {
    fn get(&self, id: &str) -> Option<&Device> {
        self.0.iter().find(|device| device.id() == id)
    }

    pub(super) async fn lock(
        tx: &mut Tx<'_>,
        account: Uuid,
        source: Option<Identity<'_>>,
        target: &str,
    ) -> ApiResult<Self> {
        // All governance paths acquire device locks in ascending order first. The per-account
        // lock follows; no governance path takes another device row lock after it.
        let rows: Vec<DeviceRow> = sqlx::query_as::query_as(
            "SELECT id,owner_account_id,status,install_proof_hash,installation_epoch,form_factor,display_name,platform \
             FROM devices WHERE id=$1 OR (id=$2 AND owner_account_id=$3) ORDER BY id FOR UPDATE",
        ).bind(target).bind(source.map(|source| source.id)).bind(account).fetch_all(&mut **tx).await.map_err(|_| ApiError::Internal)?;
        Ok(Self(rows.into_iter().map(Device).collect()))
    }

    pub(super) fn target(&self, target: &str) -> ApiResult<&Device> {
        self.get(target)
            .filter(|device| device.active())
            .ok_or(ApiError::Forbidden)
    }

    pub(super) fn authenticated(
        &self,
        account: Uuid,
        identity: Identity<'_>,
    ) -> ApiResult<&Device> {
        let source = self.get(identity.id).ok_or_else(protocol_required)?;
        source.verify(account, identity)?;
        Ok(source)
    }
}

pub(super) async fn lock_account(tx: &mut Tx<'_>, account: Uuid) -> ApiResult<()> {
    sqlx::query::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text,672029))")
        .bind(account)
        .execute(&mut **tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    Ok(())
}

type Primary = (String, i64, i64, bool, Option<String>);
async fn primary(tx: &mut Tx<'_>, account: Uuid) -> ApiResult<Option<Primary>> {
    // Do not lock the primary device row here. Lifecycle transitions hold that row and
    // take the same account lock before revoking sessions.
    sqlx::query_as::query_as(
        "SELECT p.device_id,p.device_epoch,p.generation, \
          COALESCE(d.owner_account_id=p.account_id AND d.installation_epoch=p.device_epoch \
            AND d.status='active' AND d.form_factor='desktop',false), \
          CASE WHEN d.owner_account_id=p.account_id THEN d.display_name END \
         FROM account_primary_devices p LEFT JOIN devices d ON d.id=p.device_id WHERE p.account_id=$1",
    ).bind(account).fetch_optional(&mut **tx).await.map_err(|_| ApiError::Internal)
}

fn active_primary(value: Option<Primary>) -> ApiResult<Primary> {
    let value = value.ok_or(ApiError::ConnectionConflict(REQUIRED))?;
    if value.3 {
        Ok(value)
    } else {
        Err(ApiError::ConnectionConflict(UNAVAILABLE))
    }
}

pub(super) struct Binding {
    pub account: Uuid,
    pub source_id: String,
    pub source_epoch: i64,
    pub target_epoch: i64,
    pub generation: Option<i64>,
    pub request_id: Option<Uuid>,
    pub approved_until: Option<DateTime<Utc>>,
}

// `create` is true only on the explicit preflight endpoint, not on credential presentation.
// All writers hold the account governance lock. Keep live grants individually revocable.
async fn request_capacity(tx: &mut Tx<'_>, account: Uuid, generation: i64) -> ApiResult<bool> {
    sqlx::query_scalar::query_scalar(
        "SELECT count(*)<150 FROM primary_device_requests WHERE account_id=$1 AND generation=$2
           AND state IN ('pending','approved') AND (expires_at IS NULL OR expires_at>clock_timestamp())",
    ).bind(account).bind(generation).fetch_one(&mut **tx).await.map_err(|_| ApiError::Internal)
}

async fn admit(
    tx: &mut Tx<'_>,
    account: Uuid,
    source: &Device,
    target: &Device,
    scope: &Scope,
    create: bool,
) -> ApiResult<Binding> {
    let mut binding = Binding {
        account,
        source_id: source.id().to_string(),
        source_epoch: source.epoch(),
        target_epoch: target.epoch(),
        generation: None,
        request_id: None,
        approved_until: None,
    };
    lock_account(tx, account).await?;
    if source.id() == target.id() {
        return Ok(binding);
    }
    let (_, _, generation, _, _) = active_primary(primary(tx, account).await?)?;
    // A capability representing the entire tool set can only be approved with an exact tool.
    if scope.capability == "device.connect" && scope.requested_tool.is_none() {
        return Err(protocol_required());
    }
    let request: Option<(Uuid, String, Option<DateTime<Utc>>)> = sqlx::query_as::query_as(
        "SELECT id,state,expires_at FROM primary_device_requests WHERE account_id=$1 AND generation=$2 \
           AND source_device_id=$3 AND source_epoch=$4 AND target_device_id=$5 AND target_epoch=$6 \
           AND capability=$7 AND requested_tool=$8 AND (expires_at IS NULL OR expires_at>clock_timestamp()) \
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(account)
    .bind(generation)
    .bind(source.id())
    .bind(source.epoch())
    .bind(target.id())
    .bind(target.epoch())
    .bind(&scope.capability)
    .bind(scope.requested_tool.unwrap_or_default())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    match request {
        Some((id, state, expires_at)) if state == "approved" => {
            binding.generation = Some(generation);
            binding.request_id = Some(id);
            binding.approved_until = expires_at;
            Ok(binding)
        }
        Some((_, state, _)) if state == "pending" => Err(ApiError::ConnectionConflict(PENDING)),
        Some(_) => Err(ApiError::ConnectionConflict(DENIED)),
        None if !create => Err(ApiError::ConnectionConflict(APPROVAL_REQUIRED)),
        None => {
            if !request_capacity(tx, account, generation).await? {
                return Err(ApiError::ConnectionConflict(
                    "primary_approval_limit_reached",
                ));
            }
            let id = Uuid::new_v4();
            sqlx::query::query(
                "INSERT INTO primary_device_requests(id,account_id,generation,source_device_id,source_epoch, \
                 target_device_id,target_epoch,capability,requested_tool,state,created_at,expires_at) \
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'pending',clock_timestamp(),clock_timestamp()+interval '10 minutes')",
            ).bind(id).bind(account).bind(generation).bind(source.id()).bind(source.epoch()).bind(target.id())
                .bind(target.epoch()).bind(&scope.capability).bind(scope.requested_tool.unwrap_or_default())
                .execute(&mut **tx).await.map_err(|_| ApiError::Internal)?;
            audit_tx(
                tx,
                Some(account),
                Some(target.id()),
                "primary_device.approval_requested",
                json!({"request_id":id,"source_device_id":source.id(),"scope":scope}),
            )
            .await?;
            Err(ApiError::ConnectionConflict(PENDING))
        }
    }
}

pub(super) async fn authorize(
    tx: &mut Tx<'_>,
    account: Uuid,
    rows: &Installations,
    identity: Option<Identity<'_>>,
    target: &Device,
    scope: &Scope,
) -> ApiResult<Binding> {
    let source = rows.authenticated(account, identity.ok_or_else(protocol_required)?)?;
    admit(tx, account, source, target, scope, false).await
}

pub(super) async fn request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ApprovalRequest>,
) -> ApiResult<StatusCode> {
    let account = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, account).await?;
    validate_device_id(&input.target_device_id)?;
    rate_limit(
        &state.db,
        "primary-device-request",
        &account.to_string(),
        60,
        Duration::minutes(10),
    )
    .await?;
    let identity = input.installation.identity().ok();
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let rows = Installations::lock(&mut tx, account, identity, &input.target_device_id).await?;
    // Missing, unowned and other-account targets use the existing credential admission path.
    // Do not turn preflight into an ownership oracle for another account's devices.
    let Some(target) = rows
        .get(&input.target_device_id)
        .filter(|target| target.owner() == Some(account))
    else {
        return Ok(StatusCode::NO_CONTENT);
    };
    if !target.active() {
        return Err(ApiError::ConnectionConflict(UNAVAILABLE));
    }
    let source = rows.authenticated(account, identity.ok_or_else(protocol_required)?)?;
    let scope = scope(&input.capability, input.requested_tool.as_deref())?;
    let result = admit(&mut tx, account, source, target, &scope, true).await;
    require_live_account_session(&mut tx, account, &headers).await?;
    // Pending is both the result of creating a row and of finding it. Persist the queue
    // before returning that business error; all other failures simply roll back.
    if result.is_ok() || matches!(result, Err(ApiError::ConnectionConflict(PENDING))) {
        tx.commit().await.map_err(|_| ApiError::Internal)?;
    }
    result.map(|_| StatusCode::NO_CONTENT)
}

/// 只读、无排他锁的单条主设备审批状态查询端点，供客户端在等待主设备审批期间轻量轮询。
pub(super) async fn request_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<RequestStatusQuery>,
) -> ApiResult<Json<Value>> {
    let account = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, account).await?;
    validate_device_id(&input.target_device_id)?;
    let identity = input.installation.identity()?;
    let scope = scope(&input.capability, input.requested_tool.as_deref())?;

    let source: Option<(String, Option<Uuid>, String, i64)> = sqlx::query_as::query_as(
        "SELECT status,owner_account_id,install_proof_hash,installation_epoch FROM devices WHERE id=$1",
    )
    .bind(identity.id)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let Some((source_status, source_owner, source_hash, source_epoch)) = source else {
        return Err(protocol_required());
    };
    if source_status != "active"
        || source_owner != Some(account)
        || !state
            .primary_proof_cache
            .verify(identity.id, identity.proof, &source_hash)
    {
        return Err(protocol_required());
    }

    let target: Option<(String, Option<Uuid>, i64)> = sqlx::query_as::query_as(
        "SELECT status,owner_account_id,installation_epoch FROM devices WHERE id=$1",
    )
    .bind(&input.target_device_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let Some((target_status, target_owner, target_epoch)) = target else {
        return Ok(Json(json!({"request_id": Value::Null, "state": "expired"})));
    };
    if target_status != "active" || target_owner != Some(account) {
        return Ok(Json(json!({"request_id": Value::Null, "state": "expired"})));
    }

    let primary_row: Option<(i64, bool)> = sqlx::query_as::query_as(
        "SELECT p.generation, \
          COALESCE(d.owner_account_id=p.account_id AND d.installation_epoch=p.device_epoch \
            AND d.status='active' AND d.form_factor='desktop',false) \
         FROM account_primary_devices p LEFT JOIN devices d ON d.id=p.device_id WHERE p.account_id=$1",
    )
    .bind(account)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let Some((generation, true)) = primary_row else {
        return Ok(Json(json!({"request_id": Value::Null, "state": "expired"})));
    };

    let row: Option<(Uuid, String)> = sqlx::query_as::query_as(
        "SELECT id,state FROM primary_device_requests \
         WHERE account_id=$1 AND generation=$2 \
           AND source_device_id=$3 AND source_epoch=$4 \
           AND target_device_id=$5 AND target_epoch=$6 \
           AND capability=$7 AND requested_tool=$8 \
           AND ($9::uuid IS NULL OR id=$9) \
           AND (expires_at IS NULL OR expires_at>clock_timestamp()) \
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(account)
    .bind(generation)
    .bind(identity.id)
    .bind(source_epoch)
    .bind(&input.target_device_id)
    .bind(target_epoch)
    .bind(&scope.capability)
    .bind(scope.requested_tool.unwrap_or_default())
    .bind(input.request_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;

    match row {
        Some((id, state)) => Ok(Json(json!({"request_id": id, "state": state}))),
        None => Ok(Json(json!({"request_id": Value::Null, "state": "expired"}))),
    }
}

pub(super) struct Invitation {
    pub source_id: String,
    pub source_name: String,
    pub primary_can_approve: bool,
}

// Custom AI budgets and USB allowlists are per session, not a whole-tool grant.
pub(super) fn can_remember_tool(capability: &str, tool: Option<&str>) -> bool {
    capability == "device.connect"
        && !matches!(
            requested_connection_tool(tool),
            None | Some("ai" | "ai_share" | "usb")
        )
}

pub(super) async fn queue_invitation(
    tx: &mut Tx<'_>,
    account: Uuid,
    rows: &Installations,
    identity: Option<Identity<'_>>,
    target: &Device,
    session: Uuid,
    deadline: DateTime<Utc>,
) -> ApiResult<Option<Invitation>> {
    lock_account(tx, account).await?;
    let Some(selected) = primary(tx, account).await? else {
        return Ok(None);
    };
    let (primary_id, _, generation, _, _) = active_primary(Some(selected))?;
    if primary_id == target.id() && identity.is_none() {
        return Ok(None);
    }
    let source = rows.authenticated(account, identity.ok_or_else(protocol_required)?)?;
    sqlx::query::query(
        "INSERT INTO primary_invitation_confirmations(session_id,account_id,generation,source_id,source_epoch,target_epoch,deadline)
         VALUES($1,$2,$3,$4,$5,$6,$7)",
    ).bind(session).bind(account).bind(generation).bind(source.id()).bind(source.epoch())
        .bind(target.epoch()).bind(deadline).execute(&mut **tx).await.map_err(|_| ApiError::Internal)?;
    Ok(Some(Invitation {
        source_id: source.id().to_owned(),
        source_name: source.0 .6.clone(),
        primary_can_approve: primary_id != target.id(),
    }))
}

// Called only after the target signed "allow_always" on the exact signaling
// connection. The same transaction settles the credential and binds revocation.
// The view rechecks both installations, the primary generation and the deadline.
pub(super) async fn remember_invitation(tx: &mut Tx<'_>, session: Uuid) -> ApiResult<bool> {
    let row: Option<(Uuid, i64, String, i64, String, i64, String)> = sqlx::query_as::query_as(
        "SELECT account_id,generation,source_id,source_epoch,target_id,target_epoch,tool
         FROM live_primary_invitations WHERE session_id=$1 AND accepted IS NULL
         AND source_id<>target_id AND capability='device.connect' AND tool IS NOT NULL",
    )
    .bind(session)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let Some((account, generation, source, source_epoch, target, target_epoch, tool)) = row else {
        return Ok(false);
    };
    if !can_remember_tool("device.connect", Some(&tool)) {
        return Ok(false);
    }
    let Some(tool) = scope("device.connect", Some(&tool))?.requested_tool else {
        return Ok(false);
    };
    let existing: Option<(Uuid, String)> = sqlx::query_as::query_as(
        "SELECT id,state FROM primary_device_requests WHERE account_id=$1 AND generation=$2
         AND source_device_id=$3 AND source_epoch=$4 AND target_device_id=$5 AND target_epoch=$6
         AND capability='device.connect' AND requested_tool=$7
         AND (expires_at IS NULL OR expires_at>clock_timestamp()) ORDER BY created_at DESC LIMIT 1",
    )
    .bind(account)
    .bind(generation)
    .bind(&source)
    .bind(source_epoch)
    .bind(&target)
    .bind(target_epoch)
    .bind(tool)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let id = match existing {
        Some((id, state)) if state == "approved" => id,
        Some((id, state)) if state == "pending" => {
            let changed = sqlx::query::query(
                "UPDATE primary_device_requests SET state='approved',expires_at=NULL
                 WHERE id=$1 AND state='pending' AND expires_at>clock_timestamp()",
            )
            .bind(id)
            .execute(&mut **tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            if changed.rows_affected() != 1 {
                return Ok(false);
            }
            id
        }
        // A late ACK must not undo a denial or revocation.
        Some(_) => return Ok(false),
        None => {
            if !request_capacity(tx, account, generation).await? {
                return Ok(false);
            }
            let id = Uuid::new_v4();
            sqlx::query::query(
                "INSERT INTO primary_device_requests(id,account_id,generation,source_device_id,source_epoch,
                 target_device_id,target_epoch,capability,requested_tool,state,created_at,expires_at)
                 VALUES($1,$2,$3,$4,$5,$6,$7,'device.connect',$8,'approved',clock_timestamp(),NULL)",
            ).bind(id).bind(account).bind(generation).bind(&source).bind(source_epoch).bind(&target)
                .bind(target_epoch).bind(tool).execute(&mut **tx).await.map_err(|_| ApiError::Internal)?;
            id
        }
    };
    sqlx::query::query(
        "UPDATE direct_ctun_sessions SET controller_account_id=$2,controller_device_id=$3,
         controller_epoch=$4,controlled_epoch=$5,primary_generation=$6,primary_request_id=$7,
         primary_requested_tool=$8 WHERE id=$1",
    )
    .bind(session)
    .bind(account)
    .bind(&source)
    .bind(source_epoch)
    .bind(target_epoch)
    .bind(generation)
    .bind(id)
    .bind(tool)
    .execute(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    audit_tx(tx, Some(account), Some(&target), "primary_device.target_approved_invitation",
        json!({"request_id":id,"session_id":session,"source_device_id":source,"requested_tool":tool})).await?;
    Ok(true)
}

pub(super) async fn wait_invitation(db: &PgPool, session: Uuid) -> Result<(), ()> {
    loop {
        let decision: Option<Option<bool>> = sqlx::query_scalar::query_scalar(
            "SELECT accepted FROM live_primary_invitations WHERE session_id=$1",
        )
        .bind(session)
        .fetch_optional(db)
        .await
        .map_err(|_| ())?;
        match decision {
            Some(Some(true)) => return Ok(()),
            Some(None) => tokio::time::sleep(StdDuration::from_millis(500)).await,
            _ => return Err(()),
        }
    }
}

#[derive(Deserialize)]
pub(super) struct StatusRequest {
    #[serde(flatten)]
    installation: Installation,
    #[serde(default)]
    pending_only: bool,
}

pub(super) async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<StatusRequest>,
) -> ApiResult<Json<Value>> {
    let account = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, account).await?;
    let identity = input.installation.identity()?;
    // Avoid a password-hash verification and exclusive device locks on every idle poll.
    // Only the fully verified path below can return installation or request data.
    if input.pending_only {
        let pending: bool = sqlx::query_scalar::query_scalar(
            "SELECT EXISTS (
              SELECT 1 FROM account_primary_devices p WHERE p.account_id=$1 AND (
                (p.device_id=$2 AND EXISTS (SELECT 1 FROM primary_invitation_confirmations c WHERE c.account_id=$1
                  AND c.generation=p.generation AND c.accepted IS NULL AND c.deadline>now()))
                OR EXISTS (SELECT 1 FROM primary_device_requests r WHERE r.account_id=$1
                  AND r.generation=p.generation AND r.state='pending' AND r.expires_at>now()
                  AND (p.device_id=$2 OR r.target_device_id=$2))))",
        )
        .bind(account)
        .bind(identity.id)
        .fetch_one(&state.db)
        .await
        .map_err(|_| ApiError::Internal)?;
        if !pending {
            return Ok(Json(json!({
                "is_primary":false,"eligible":false,"password_configured":false,
                "totp_enabled":false,"devices":[],"requests":[]
            })));
        }
    }
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let rows = Installations::lock(&mut tx, account, Some(identity), identity.id).await?;
    let source = rows.authenticated(account, identity)?;
    lock_account(&mut tx, account).await?;
    let selected = primary(&mut tx, account).await?;
    let is_primary = selected.as_ref().is_some_and(|p| p.3 && p.0 == identity.id);
    let devices: Vec<(String, String, Option<String>)> = sqlx::query_as::query_as(
        "SELECT id,display_name,platform FROM devices WHERE owner_account_id=$1 AND status='active' \
         AND form_factor='desktop' ORDER BY display_name,id",
    ).bind(account).fetch_all(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let factors: (bool, bool) = sqlx::query_as::query_as(
        "SELECT a.password_configured, m.account_id IS NOT NULL FROM accounts a \
         LEFT JOIN account_totp_mfa m ON m.account_id=a.id WHERE a.id=$1",
    )
    .bind(account)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let requests: Vec<(Uuid,String,String,String,String,String,Option<DateTime<Utc>>,String,String)> =
        sqlx::query_as::query_as(
            "SELECT r.id,r.source_device_id,s.display_name,r.target_device_id,t.display_name,r.state,r.expires_at,r.capability,r.requested_tool \
             FROM primary_device_requests r JOIN devices s ON s.id=r.source_device_id JOIN devices t ON t.id=r.target_device_id \
             WHERE r.account_id=$1 AND r.generation=$2 AND (r.expires_at IS NULL OR r.expires_at>clock_timestamp()) \
               AND s.owner_account_id=$1 AND t.owner_account_id=$1 AND s.status='active' AND t.status='active' \
               AND s.installation_epoch=r.source_epoch AND t.installation_epoch=r.target_epoch \
               AND ($3 OR t.id=$4 OR (s.id=$4 AND NOT $5)) AND (NOT $5 OR r.state='pending') ORDER BY CASE r.state WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END,r.created_at DESC LIMIT 200",
        ).bind(account).bind(selected.as_ref().filter(|p| p.3).map(|p| p.2)).bind(is_primary).bind(source.id()).bind(input.pending_only)
            .fetch_all(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let mut invitations: Vec<Value> = if is_primary {
        sqlx::query_scalar::query_scalar(
            "SELECT jsonb_build_object('id',session_id,'source_device_id',source_id,'source_display_name',source_name,
              'target_device_id',target_id,'target_display_name',target_name,'state','pending','expires_at',deadline,
              'one_time',true,'scope',jsonb_build_object('capability',capability,'requested_tool',tool))
             FROM live_primary_invitations WHERE account_id=$1 AND accepted IS NULL AND target_id<>$2 ORDER BY deadline",
        ).bind(account).bind(source.id()).fetch_all(&mut *tx).await.map_err(|_| ApiError::Internal)?
    } else {
        Vec::new()
    };
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    invitations.extend(requests.into_iter().map(|(id, source_id, source_name, target_id, target_name, state, expires, capability, tool)| json!({
            "id":id,"source_device_id":source_id,"source_display_name":source_name,"target_device_id":target_id,
            "target_display_name":target_name,"state":state,"expires_at":expires,"one_time":false,
            "scope":{"capability":capability,"requested_tool":(!tool.is_empty()).then_some(tool)}
        })));
    Ok(Json(json!({
        "primary_device_id": selected.as_ref().map(|p| &p.0),
        "primary_device_name": selected.as_ref().and_then(|p| p.4.as_deref()),
        "is_primary": is_primary, "eligible":source.primary_eligible(account),
        "password_configured":factors.0,"totp_enabled":factors.1,
        "devices":devices.into_iter().map(|(id, name, platform)| json!({"device_id":id,"display_name":name,"platform":platform})).collect::<Vec<_>>(),
        "requests":invitations
    })))
}

pub(super) async fn recent_interactive_session(
    tx: &mut Tx<'_>,
    account: Uuid,
    headers: &HeaderMap,
) -> ApiResult<bool> {
    sqlx::query_scalar::query_scalar(
        "SELECT COALESCE(interactive_authenticated_at>clock_timestamp()-interval '10 minutes',false) \
         FROM sessions WHERE account_id=$1 AND token_hash=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp()",
    ).bind(account).bind(token_hash(bearer(headers)?)).fetch_optional(&mut **tx).await
        .map_err(|_| ApiError::Internal)?.ok_or(ApiError::Unauthorized)
}

pub(super) async fn require_live_account_session(
    tx: &mut Tx<'_>,
    account: Uuid,
    headers: &HeaderMap,
) -> ApiResult<()> {
    recent_interactive_session(tx, account, headers)
        .await
        .map(|_| ())
}

async fn step_up(
    state: &AppState,
    tx: &mut Tx<'_>,
    account: Uuid,
    headers: &HeaderMap,
    factors: &StepUp,
) -> ApiResult<()> {
    sqlx::query::query("SELECT id FROM accounts WHERE id=$1 FOR SHARE")
        .bind(account)
        .execute(&mut **tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    let (password, configured, encrypted, recent): (String, bool, Option<Vec<u8>>, bool) =
        sqlx::query_as::query_as(
            "SELECT a.password_hash,a.password_configured,m.encrypted_secret, \
          COALESCE(s.interactive_authenticated_at>clock_timestamp()-interval '10 minutes',false) \
         FROM accounts a JOIN sessions s ON a.id=s.account_id \
         LEFT JOIN account_totp_mfa m ON m.account_id=a.id \
         WHERE a.id=$1 AND s.token_hash=$2 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()",
        )
        .bind(account)
        .bind(token_hash(bearer(headers)?))
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::Unauthorized)?;
    let valid = if configured {
        factors
            .password
            .as_deref()
            .is_some_and(|value| value.len() <= 1024 && verify_secret(value, &password))
    } else {
        recent
    };
    if !valid
        || if let Some(encrypted) = encrypted {
            !factors
                .totp_code
                .as_deref()
                .is_some_and(|code| code.len() == 6)
                || !verify_totp_code(
                    &decrypt_mfa_secret(&state.mfa_secret_encryption_key, &encrypted)?,
                    factors.totp_code.as_deref().unwrap_or_default(),
                )
        } else {
            false
        }
    {
        return Err(ApiError::ConnectionConflict(if !configured && !recent {
            "recent_signin_required"
        } else {
            "step_up_required"
        }));
    }
    Ok(())
}

pub(super) async fn send_recovery_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<Installation>,
) -> ApiResult<Json<Value>> {
    let account = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, account).await?;
    rate_limit(
        &state.db,
        "primary-recovery-send",
        &account.to_string(),
        5,
        Duration::minutes(15),
    )
    .await?;
    let identity = input.identity()?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let rows = Installations::lock(&mut tx, account, Some(identity), identity.id).await?;
    let source = rows.authenticated(account, identity)?;
    lock_account(&mut tx, account).await?;
    let previous = primary(&mut tx, account)
        .await?
        .ok_or(ApiError::ConnectionConflict(REQUIRED))?;
    if !source.primary_eligible(account) || previous.0 == source.id() {
        return Err(ApiError::Forbidden);
    }
    let email: String = sqlx::query_scalar::query_scalar(
        "SELECT email FROM accounts WHERE id=$1 AND email_verified_at IS NOT NULL",
    )
    .bind(account)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?
    .ok_or(ApiError::Forbidden)?;
    let code = format!("{:06}", OsRng.gen_range(0..1_000_000u32));
    let expires = Utc::now() + Duration::minutes(10);
    sqlx::query::query(
        "INSERT INTO primary_device_recovery(account_id,email,device_id,device_epoch,previous_id,generation,code_hash,expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT(account_id) DO UPDATE SET email=$2,device_id=$3,device_epoch=$4,
         previous_id=$5,generation=$6,code_hash=$7,expires_at=$8,attempts=0",
    ).bind(account).bind(&email).bind(source.id()).bind(source.epoch()).bind(previous.0)
        .bind(previous.2).bind(hash_secret(&code)?).bind(expires)
        .execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    let _preview = state
        .verification_delivery
        .deliver_code(&email, &code, expires, CodePurpose::PrimaryRecovery)
        .await?;
    #[cfg(test)]
    if let Some(code) = _preview {
        return Ok(Json(json!({"verification_code":code})));
    }
    Ok(Json(json!({})))
}

pub(super) async fn set(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<SetRequest>,
) -> ApiResult<StatusCode> {
    let account = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, account).await?;
    rate_limit(
        &state.db,
        "primary-device-set",
        &account.to_string(),
        8,
        Duration::minutes(10),
    )
    .await?;
    let identity = input.installation.identity()?;
    validate_device_id(&input.target_device_id)?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let rows =
        Installations::lock(&mut tx, account, Some(identity), &input.target_device_id).await?;
    let source = rows.authenticated(account, identity)?;
    let target = rows.target(&input.target_device_id)?;
    if !target.primary_eligible(account) {
        return Err(ApiError::Forbidden);
    }
    lock_account(&mut tx, account).await?;
    let selected = primary(&mut tx, account).await?;
    if let Some(code) = &input.recovery_code {
        let invalid = ApiError::ConnectionConflict("primary_recovery_invalid");
        let Some(previous) = selected.as_ref() else {
            return Err(invalid);
        };
        if source.id() != target.id() || previous.0 == source.id() {
            return Err(ApiError::Forbidden);
        }
        require_live_account_session(&mut tx, account, &headers).await?;
        let hash: Option<String> = sqlx::query_scalar::query_scalar(
            "UPDATE primary_device_recovery r SET attempts=attempts+1 FROM accounts a
             WHERE r.account_id=$1 AND r.device_id=$2 AND r.device_epoch=$3
               AND r.previous_id=$4 AND r.generation=$5 AND r.attempts<5 AND r.expires_at>clock_timestamp()
               AND a.id=r.account_id AND a.email=r.email AND a.email_verified_at IS NOT NULL
             RETURNING r.code_hash",
        ).bind(account).bind(source.id()).bind(source.epoch()).bind(&previous.0).bind(previous.2)
            .fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
        if code.len() != 6
            || !code.bytes().all(|b| b.is_ascii_digit())
            || !hash.is_some_and(|h| verify_secret(code, &h))
        {
            tx.commit().await.map_err(|_| ApiError::Internal)?;
            return Err(invalid);
        }
    } else {
        match selected.as_ref() {
            None if source.id() == target.id() => (),
            None => return Err(ApiError::ConnectionConflict(REQUIRED)),
            Some(p) if !p.3 => return Err(ApiError::ConnectionConflict(UNAVAILABLE)),
            Some(p) if p.0 == source.id() => (),
            Some(_) => return Err(ApiError::Forbidden),
        }
        step_up(&state, &mut tx, account, &headers, &input.step_up).await?;
    }
    if selected.as_ref().is_some_and(|p| p.0 == target.id()) {
        return Ok(StatusCode::NO_CONTENT);
    }
    sqlx::query::query("DELETE FROM primary_device_recovery WHERE account_id=$1")
        .bind(account)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    let generation: i64 = sqlx::query_scalar::query_scalar(
        "INSERT INTO account_primary_devices(account_id,device_id,device_epoch,generation) VALUES($1,$2,$3,1) \
         ON CONFLICT(account_id) DO UPDATE SET device_id=EXCLUDED.device_id,device_epoch=EXCLUDED.device_epoch, \
           generation=account_primary_devices.generation+1 RETURNING generation",
    ).bind(account).bind(target.id()).bind(target.epoch()).fetch_one(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let revoked = revoke_sessions(&mut tx, account, None, None, true).await?;
    audit_tx(
        &mut tx,
        Some(account),
        Some(target.id()),
        "primary_device.set",
        json!({"previous_device_id":selected.map(|p| p.0),"generation":generation,"email_recovery":input.recovery_code.is_some()}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    notify(&state, revoked).await;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn decision(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<DecisionRequest>,
) -> ApiResult<StatusCode> {
    let account = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, account).await?;
    let (limit_scope, limit) = match input.decision {
        Decision::Approve | Decision::ApproveAlways | Decision::ApproveOnce => {
            ("primary-device-approve", 10)
        }
        Decision::Deny | Decision::Revoke => ("primary-device-deny-or-revoke", 60),
    };
    rate_limit(
        &state.db,
        limit_scope,
        &account.to_string(),
        limit,
        Duration::minutes(10),
    )
    .await?;
    let identity = input.installation.identity()?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let rows = Installations::lock(&mut tx, account, Some(identity), identity.id).await?;
    let source = rows.authenticated(account, identity)?;
    lock_account(&mut tx, account).await?;
    let (primary_id, _, generation, _, _) = active_primary(primary(&mut tx, account).await?)?;
    let is_primary = primary_id == source.id();
    // Non-primary devices may only decide their own incoming requests. The
    // target proof is checked above and its epoch is checked again in the UPDATE.
    if !is_primary {
        let addressed: bool = sqlx::query_scalar::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM primary_device_requests WHERE id=$1 AND account_id=$2
             AND generation=$3 AND target_device_id=$4 AND target_epoch=$5 AND source_device_id<>$4)",
        ).bind(id).bind(account).bind(generation).bind(source.id()).bind(source.epoch())
            .fetch_one(&mut *tx).await.map_err(|_| ApiError::Internal)?;
        if !addressed || matches!(input.decision, Decision::Approve | Decision::ApproveOnce) {
            return Err(ApiError::Forbidden);
        }
    }
    require_live_account_session(&mut tx, account, &headers).await?;
    let (old_state, new_state) = match input.decision {
        Decision::Approve | Decision::ApproveAlways | Decision::ApproveOnce => {
            ("pending", "approved")
        }
        Decision::Deny => ("pending", "denied"),
        Decision::Revoke => ("approved", "revoked"),
    };
    // Explicit approvals must only touch the matching store, even after expiry or replay.
    if is_primary
        && matches!(
            input.decision,
            Decision::ApproveOnce | Decision::Approve | Decision::Deny
        )
    {
        let invitation = sqlx::query::query(
            "UPDATE primary_invitation_confirmations c SET accepted=$3
             WHERE c.session_id=$1 AND c.account_id=$2 AND c.accepted IS NULL
             AND EXISTS (SELECT 1 FROM live_primary_invitations WHERE session_id=$1)",
        )
        .bind(id)
        .bind(account)
        .bind(new_state == "approved")
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
        if invitation.rows_affected() == 1 {
            audit_tx(
                &mut tx,
                Some(account),
                Some(source.id()),
                "primary_device.invitation_decided",
                json!({"session_id":id,"state":new_state}),
            )
            .await?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
            return Ok(StatusCode::NO_CONTENT);
        }
        if matches!(input.decision, Decision::ApproveOnce) {
            return Err(ApiError::Conflict);
        }
    }
    let changed: Option<String> = sqlx::query_scalar::query_scalar(
        "UPDATE primary_device_requests r SET state=$5,expires_at=CASE WHEN $5='approved' THEN NULL ELSE clock_timestamp()+interval '10 minutes' END \
         FROM devices s,devices t WHERE r.id=$1 AND r.account_id=$2 AND r.generation=$3 AND r.state=$4 \
           AND (r.expires_at IS NULL OR r.expires_at>clock_timestamp()) AND s.id=r.source_device_id AND t.id=r.target_device_id \
           AND s.owner_account_id=$2 AND t.owner_account_id=$2 AND s.status='active' AND t.status='active' \
           AND s.installation_epoch=r.source_epoch AND t.installation_epoch=r.target_epoch
           AND ($6 OR (t.id=$7 AND s.id<>$7)) RETURNING r.target_device_id",
    ).bind(id).bind(account).bind(generation).bind(old_state).bind(new_state).bind(is_primary).bind(source.id())
        .fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let target = changed.ok_or(ApiError::Conflict)?;
    let revoked = if new_state == "revoked" {
        revoke_sessions(&mut tx, account, None, Some(id), false).await?
    } else {
        Vec::new()
    };
    // Only the deciding installation row is locked; recording the other device
    // as a foreign key would invert the device -> account lock order.
    audit_tx(
        &mut tx,
        Some(account),
        Some(source.id()),
        "primary_device.approval_decided",
        json!({"request_id":id,"target_device_id":target,"state":new_state}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    notify(&state, revoked).await;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) type Revocations = Vec<(String, Uuid)>;

async fn revoke_sessions(
    tx: &mut Tx<'_>,
    account: Uuid,
    device: Option<&str>,
    request: Option<Uuid>,
    all_scoped: bool,
) -> ApiResult<Revocations> {
    sqlx::query_as::query_as(
        "UPDATE direct_ctun_sessions SET revoked_at=now() WHERE controller_account_id=$1 \
         AND revoked_at IS NULL AND expires_at>clock_timestamp() AND (($4 AND primary_generation IS NOT NULL) \
           OR controller_device_id=$2 OR device_id=$2 OR primary_request_id=$3) RETURNING device_id,id",
    ).bind(account).bind(device).bind(request).bind(all_scoped).fetch_all(&mut **tx).await.map_err(|_| ApiError::Internal)
}

// Call after locking the transitioning device, before touching any authorization rows.
pub(super) async fn invalidate_device(
    tx: &mut Tx<'_>,
    account: Uuid,
    device: &str,
    protect_active_primary: bool,
) -> ApiResult<Revocations> {
    lock_account(tx, account).await?;
    let selected = primary(tx, account).await?;
    let is_primary = selected.as_ref().is_some_and(|p| p.0 == device);
    if protect_active_primary && is_primary {
        // request_transfer may have staged transfer_pending in this transaction. Treat
        // the same installation as protected until that transaction commits or rolls back.
        let intact: bool = sqlx::query_scalar::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM devices d JOIN account_primary_devices p ON p.device_id=d.id \
             WHERE p.account_id=$1 AND d.owner_account_id=$1 AND d.id=$2 AND d.installation_epoch=p.device_epoch \
               AND d.status IN ('active','transfer_pending') AND d.form_factor='desktop')",
        ).bind(account).bind(device).fetch_one(&mut **tx).await.map_err(|_| ApiError::Internal)?;
        if intact {
            return Err(ApiError::ConnectionConflict(SWITCH_REQUIRED));
        }
    }
    sqlx::query::query(
        "UPDATE primary_device_requests SET state='revoked',expires_at=clock_timestamp()+interval '10 minutes' \
         WHERE account_id=$1 AND ($3 OR source_device_id=$2 OR target_device_id=$2) \
           AND state IN ('pending','approved') AND (expires_at IS NULL OR expires_at>clock_timestamp())",
    ).bind(account).bind(device).bind(is_primary).execute(&mut **tx).await.map_err(|_| ApiError::Internal)?;
    revoke_sessions(tx, account, Some(device), None, is_primary).await
}

pub(super) async fn notify(state: &AppState, revoked: Revocations) {
    for (device, id) in revoked {
        let _ = state
            .signaling
            .send_device(
                &device,
                json!({"type":"direct_revoke","direct_session_id":id}),
            )
            .await;
    }
}

/// Guard a governed direct session without asking the target for proof: only the
/// same controlling installation and account may get fresh endpoints or TURN credentials.
pub(super) async fn renew(
    state: &AppState,
    headers: &HeaderMap,
    session: Uuid,
    target: &str,
) -> ApiResult<()> {
    let account: Option<(Option<Uuid>,)> = sqlx::query_as::query_as(
        "SELECT controller_account_id FROM direct_ctun_sessions WHERE id=$1 AND device_id=$2",
    )
    .bind(session)
    .bind(target)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let Some((Some(account),)) = account else {
        return Ok(());
    };
    if authenticated_account(&state.db, headers).await? != account {
        return Err(ApiError::Forbidden);
    }
    let identity = Identity::from_headers(headers).ok_or_else(protocol_required)?;
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let rows = Installations::lock(&mut tx, account, Some(identity), target).await?;
    let source = rows.authenticated(account, identity)?;
    let target = rows.target(target)?;
    if target.owner() != Some(account) {
        return Err(ApiError::Forbidden);
    }
    lock_account(&mut tx, account).await?;
    require_live_account_session(&mut tx, account, headers).await?;
    let row: Option<(Option<i64>, Option<Uuid>, String, Option<String>)> = sqlx::query_as::query_as(
        "SELECT primary_generation,primary_request_id,capability,primary_requested_tool \
         FROM direct_ctun_sessions WHERE id=$1 AND device_id=$2 AND controller_account_id=$3 AND controller_device_id=$4 \
           AND controller_epoch=$5 AND controlled_epoch=$6 AND revoked_at IS NULL AND expires_at>clock_timestamp()",
    ).bind(session).bind(target.id()).bind(account).bind(source.id()).bind(source.epoch()).bind(target.epoch())
        .fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let (generation, request, capability, tool) = row.ok_or(ApiError::Forbidden)?;
    if source.id() != target.id() {
        let (_, _, active_generation, _, _) = active_primary(primary(&mut tx, account).await?)?;
        if generation != Some(active_generation) {
            return Err(ApiError::ConnectionConflict(APPROVAL_REQUIRED));
        }
        let approved: bool = sqlx::query_scalar::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM primary_device_requests WHERE id=$1 AND account_id=$2 AND generation=$3 \
              AND capability=$4 AND requested_tool=$5 AND state='approved' AND source_device_id=$6 \
              AND target_device_id=$7 AND source_epoch=$8 AND target_epoch=$9 \
              AND (expires_at IS NULL OR expires_at>clock_timestamp()))",
        ).bind(request).bind(account).bind(active_generation).bind(capability).bind(tool.unwrap_or_default())
            .bind(source.id()).bind(target.id()).bind(source.epoch()).bind(target.epoch())
            .fetch_one(&mut *tx).await.map_err(|_| ApiError::Internal)?;
        if !approved {
            return Err(ApiError::ConnectionConflict(APPROVAL_REQUIRED));
        }
    }
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(())
}

/// The formal grant protocol does not carry a verified controlling installation.
pub(super) async fn require_cross_account(
    tx: &mut Tx<'_>,
    account: Uuid,
    target: &str,
) -> ApiResult<()> {
    let owner: Option<(Option<Uuid>,)> =
        sqlx::query_as::query_as("SELECT owner_account_id FROM devices WHERE id=$1 FOR UPDATE")
            .bind(target)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| ApiError::Internal)?;
    if owner == Some((Some(account),)) {
        Err(protocol_required())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    struct Client<'a> {
        app: &'a Router,
        token: &'a str,
    }

    impl Client<'_> {
        async fn post(
            &self,
            path: &str,
            json: Value,
            identity: Option<(&str, &str)>,
        ) -> (u16, Value) {
            let mut req = Request::post(path)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", self.token));
            if let Some((id, proof)) = identity {
                req = req
                    .header("x-aixnn-device-id", id)
                    .header("x-aixnn-install-proof", proof);
            }
            let response = self
                .app
                .clone()
                .oneshot(req.body(Body::from(json.to_string())).unwrap())
                .await
                .unwrap();
            let status = response.status().as_u16();
            let bytes = axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            )
        }

        async fn expect(
            &self,
            path: &str,
            body: Value,
            headers: Option<(&str, &str)>,
            status: u16,
            error: Option<&str>,
        ) -> Value {
            let (actual, response) = self.post(path, body, headers).await;
            assert_eq!(actual, status, "{path}: {response}");
            assert_eq!(
                response.get("error").and_then(Value::as_str),
                error,
                "{path}: {response}"
            );
            response
        }

        async fn invite(&self, target: &str) -> (Uuid, String) {
            let created = self
                .expect(
                    "/v1/device-invitations",
                    json!({"device_id": target}),
                    None,
                    200,
                    None,
                )
                .await;
            assert_eq!(created["supports_explicit_target_confirmation"], true);
            (
                serde_json::from_value(created["access"]["id"].clone()).unwrap(),
                created["credential"].as_str().unwrap().to_owned(),
            )
        }
    }

    #[test]
    fn scope_is_exact_with_canonical_tool_aliases() {
        let scope = |capability, tool| super::scope(capability, tool).unwrap();
        assert_eq!(
            scope(" DEVICE.CONNECT ", Some(" AI ")).requested_tool,
            Some("ai_share")
        );
        assert_eq!(
            scope("device.connect", Some("control_mcp")).requested_tool,
            Some("aix_control")
        );
        assert_eq!(
            scope("device.connect", Some("usb")).requested_tool,
            Some("usb")
        );
        assert_eq!(scope("ssh.terminal", None).requested_tool, None);
        assert!(matches!(
            super::scope("device.connect", Some("unknown")),
            Err(ApiError::ConnectionConflict("approval_protocol_required"))
        ));
    }

    #[test]
    fn proof_cache_hits_and_invalidates_on_hash_rotation() {
        let cache = super::ProofCache::default();
        let proof = "install-proof-secret-value-123456";
        let hash_v1 = hash_secret(proof).unwrap();
        let hash_v2 = hash_secret("different-proof-value-654321").unwrap();
        assert!(cache.verify("dev-1", proof, &hash_v1));
        // Second verification hits the in-memory cache without error.
        assert!(cache.verify("dev-1", proof, &hash_v1));
        // Wrong proof must not hit the cache.
        assert!(!cache.verify("dev-1", "wrong-proof", &hash_v1));
        // Rotating the stored hash invalidates the cached proof immediately.
        assert!(!cache.verify("dev-1", proof, &hash_v2));
    }

    #[tokio::test]
    #[ignore = "requires a disposable DATABASE_URL PostgreSQL with backend migrations applied"]
    async fn email_recovery_after_reinstall() {
        let mut state = crate::tests::test_app_state();
        state.db = PgPool::connect(&std::env::var("DATABASE_URL").unwrap())
            .await
            .unwrap();
        let db = &state.db;
        let account = Uuid::new_v4();
        let token = opaque_token();
        sqlx::query::query("INSERT INTO accounts(id,email,password_hash,email_verified_at,password_configured) VALUES($1,$2,$3,now(),true)")
            .bind(account).bind(format!("{account}@example.test")).bind(hash_secret(&opaque_token()).unwrap()).execute(db).await.unwrap();
        sqlx::query::query("INSERT INTO sessions(token_hash,account_id,expires_at) VALUES($1,$2,now()+interval '1 hour')")
            .bind(token_hash(&token)).bind(account).execute(db).await.unwrap();
        let app = router(state.clone());
        let client = Client {
            app: &app,
            token: &token,
        };
        let make_id = || format!("{:012}", Uuid::new_v4().as_u128() % 1_000_000_000_000);
        let (old, new, other) = (make_id(), make_id(), make_id());
        let proof = opaque_token();
        for id in [&old, &new, &other] {
            sqlx::query::query("INSERT INTO devices(id,owner_account_id,install_proof_hash,status,display_name,platform) VALUES($1,$2,$3,'active','Phone','android')")
                .bind(id).bind(account).bind(hash_secret(if id==&new { &proof } else { &token }).unwrap()).execute(db).await.unwrap();
        }
        sqlx::query::query("INSERT INTO account_primary_devices(account_id,device_id,device_epoch,generation) SELECT $1,id,installation_epoch,1 FROM devices WHERE id=$2")
            .bind(account).bind(&old).execute(db).await.unwrap();
        let send = "/v1/me/primary-device/recovery-code";
        let set = "/v1/me/primary-device/set";
        let installation = json!({"device_id":new,"install_proof":proof});
        let change = |target: &str, code: &str| json!({"device_id":new,"install_proof":proof,"target_device_id":target,"recovery_code":code});
        let response = client
            .expect(send, installation.clone(), None, 200, None)
            .await;
        let code = response["verification_code"].as_str().unwrap();
        assert_eq!(client.post(set, change(&other, code), None).await.0, 403);
        let wrong = if code == "000000" { "111111" } else { "000000" };
        client
            .expect(
                set,
                change(&new, wrong),
                None,
                409,
                Some("primary_recovery_invalid"),
            )
            .await;
        client
            .expect(set, change(&new, code), None, 204, None)
            .await;
        let status = client
            .expect(
                "/v1/me/primary-device/status",
                installation,
                None,
                200,
                None,
            )
            .await;
        assert_eq!(status["is_primary"], true);
        let remaining: i64 = sqlx::query_scalar::query_scalar(
            "SELECT count(*) FROM primary_device_recovery WHERE account_id=$1",
        )
        .bind(account)
        .fetch_one(db)
        .await
        .unwrap();
        assert_eq!(remaining, 0);
    }

    #[tokio::test]
    #[ignore = "requires a disposable DATABASE_URL PostgreSQL with backend migrations applied"]
    async fn policy_integration() {
        const PASS: &str = "test account password";
        const CREDENTIAL: &str = "test-security-code";
        const STATUS: &str = "/v1/me/primary-device/status";
        const SET: &str = "/v1/me/primary-device/set";
        const REQUEST: &str = "/v1/device-control/requests";
        const CONNECT: &str = "/v1/temporary-access/connect";
        const REFRESH: &str = "/v1/temporary-access/endpoint/refresh";
        const TURN: &str = "/v1/temporary-access/turn/credentials";
        let mut state = crate::tests::test_app_state();
        state.db = PgPool::connect(&std::env::var("DATABASE_URL").unwrap())
            .await
            .unwrap();
        state.turn = Some(TurnConfig {
            host: "turn.example.test:3478".into(),
            shared_secret: "local-test-only".into(),
        });
        let db = &state.db;
        let owner = Uuid::new_v4();
        let guest = Uuid::new_v4();
        let owner_token = opaque_token();
        let guest_token = opaque_token();
        let password_hash = hash_secret(PASS).unwrap();
        for (id, token) in [(owner, &owner_token), (guest, &guest_token)] {
            sqlx::query::query("INSERT INTO accounts(id,email,password_hash,email_verified_at) VALUES($1,$2,$3,now())")
                .bind(id).bind(format!("primary-test-{id}@example.test")).bind(&password_hash).execute(db).await.unwrap();
            sqlx::query::query("INSERT INTO sessions(token_hash,account_id,expires_at) VALUES($1,$2,now()+interval '1 hour')")
                .bind(token_hash(token)).bind(id).execute(db).await.unwrap();
        }
        let make_id = || format!("{:012}", Uuid::new_v4().as_u128() % 1_000_000_000_000);
        let (primary, source, target, other) = (make_id(), make_id(), make_id(), make_id());
        let (primary_proof, source_proof, target_proof, other_proof) = (
            opaque_token(),
            opaque_token(),
            opaque_token(),
            opaque_token(),
        );
        for (device, proof, account) in [
            (&primary, &primary_proof, owner),
            (&source, &source_proof, owner),
            (&target, &target_proof, owner),
            (&other, &other_proof, guest),
        ] {
            sqlx::query::query("INSERT INTO devices(id,owner_account_id,install_proof_hash,status,display_name,platform) VALUES($1,$2,$3,'active','Test installation','linux')")
                .bind(device).bind(account).bind(hash_secret(proof).unwrap()).execute(db).await.unwrap();
        }
        sqlx::query::query("INSERT INTO device_endpoint_advertisements(device_id,candidate,certificate_der_b64,certificate_fingerprint,expires_at,candidates) VALUES($1,'127.0.0.1:12345',$2,$3,now()+interval '20 minutes',ARRAY['127.0.0.1:12345'])")
            .bind(&target).bind("x".repeat(64)).bind("a".repeat(64)).execute(db).await.unwrap();
        let (connection, mut rx, _cancel) = authenticate_device_receiver(
            &state,
            &target,
            &target_proof,
            &json!({"supports_finite_session_expiry": true}),
            true,
        )
        .await
        .unwrap();
        let hub = state.signaling.clone();
        let (revoke_tx, mut revoke_rx) = mpsc::unbounded_channel();
        let (held_tx, mut held_rx) = mpsc::unbounded_channel();
        let receiver = tokio::spawn(async move {
            while let Some(Message::Text(msg)) = rx.recv().await {
                let msg: Value = serde_json::from_str(&msg).unwrap();
                match msg["type"].as_str() {
                    Some("direct_offer") => {
                        let id = serde_json::from_value(msg["direct_session_id"].clone()).unwrap();
                        match msg["nonce"].as_str() {
                            Some(
                                "governed-inflight-test-nonce" | "manual-invitation-test-nonce",
                            ) => {
                                held_tx.send((id, msg)).unwrap();
                            }
                            _ => assert!(
                                hub.resolve_direct_offer(connection, id, Ok(OfferConsent::Once))
                                    .await
                            ),
                        }
                    }
                    Some("primary_invitation_approved") => {
                        let id = serde_json::from_value(msg["direct_session_id"].clone()).unwrap();
                        assert!(
                            hub.resolve_direct_offer(connection, id, Ok(OfferConsent::Once))
                                .await
                        );
                    }
                    Some("direct_revoke") => {
                        revoke_tx.send(msg["direct_session_id"].clone()).unwrap();
                    }
                    _ => (),
                }
            }
        });
        let app = router(state.clone());
        let owner_id = owner;
        let owner = Client {
            app: &app,
            token: &owner_token,
        };
        let guest_id = guest;
        let guest = Client {
            app: &app,
            token: &guest_token,
        };
        let status = |id: &str, proof: &str| json!({"device_id":id,"install_proof":proof});
        let set = |id: &str, proof: &str, target: &str, password| json!({"device_id":id,"install_proof":proof,"target_device_id":target,"password":password});
        let request = |id: &str, proof: &str, target: &str, tool| json!({"device_id":id,"install_proof":proof,"target_device_id":target,"capability":"device.connect","requested_tool":tool});
        let decide = |id: &str, proof: &str, decision, password| json!({"device_id":id,"install_proof":proof,"decision":decision,"password":password});
        let connect = |credential: &str,
                       kind: &str,
                       same_account: bool,
                       tool: &str,
                       nonce: &str| json!({"device_id":target,"credential":credential,"credential_kind":kind,"capability":"device.connect","requested_tool":tool,"nonce":nonce,"require_same_account":same_account,"supports_finite_session_expiry":true});
        let renew = |credential: &str, id: &Value, nonce: &str| json!({"device_id":target,"credential":credential,"direct_session_id":id,"capability":"device.connect","nonce":nonce,"supports_finite_session_expiry":true});
        let (_, implicit_invitation) = owner.invite(&target).await;
        let implicit =
            |credential, tool, nonce| connect(credential, "invitation", true, tool, nonce);
        let initial = owner
            .expect(STATUS, status(&primary, &primary_proof), None, 200, None)
            .await;
        assert_eq!(initial["password_configured"], true);
        assert_eq!(initial["totp_enabled"], false);
        assert_eq!(initial["primary_device_id"], Value::Null);

        let issue_code = format!("/v1/devices/{target}/temporary-access");
        let security = |code| json!({"credential":code,"kind":"security_code","purpose":"test","capabilities":["device.connect"],"until_revoked":true});
        owner
            .expect(
                &issue_code,
                security(CREDENTIAL),
                Some((&source, &source_proof)),
                409,
                Some("approval_protocol_required"),
            )
            .await;
        owner
            .expect(
                &issue_code,
                security(CREDENTIAL),
                Some((&target, &target_proof)),
                200,
                None,
            )
            .await;
        let independent_nonce = "independent-security-code-nonce";
        let independent = owner
            .expect(
                CONNECT,
                connect(CREDENTIAL, "auto", false, "terminal", independent_nonce),
                None,
                200,
                None,
            )
            .await;
        assert_eq!(independent["credential_kind"], "security_code");
        let independent_session = &independent["direct_session_id"];
        assert_eq!(
            independent["session_expires_at"],
            json!(v1_credential_expiry(None))
        );
        let scoped: bool = sqlx::query_scalar::query_scalar(
            "SELECT controller_account_id IS NOT NULL FROM direct_ctun_sessions WHERE id=$1",
        )
        .bind(serde_json::from_value::<Uuid>(independent_session.clone()).unwrap())
        .fetch_one(db)
        .await
        .unwrap();
        assert!(!scoped);

        for (kind, modern_origin) in [("password", false), ("one_time_code", true)] {
            let credential_limit = Utc::now() + Duration::minutes(30);
            let issued = owner.expect(&issue_code, json!({"kind":kind,"purpose":"test","capabilities":["device.connect"],"expires_at":credential_limit,"max_uses":1}), Some((&target, &target_proof)), 200, None).await;
            let credential = issued["credential"].as_str().unwrap();
            let nonce = format!("verified-code-nonce-{kind}");
            let mut payload = connect(credential, "auto", false, "terminal", &nonce);
            if !modern_origin {
                payload
                    .as_object_mut()
                    .unwrap()
                    .remove("supports_finite_session_expiry");
            }
            let accepted = owner
                .expect(CONNECT, payload.clone(), None, 200, None)
                .await;
            assert_eq!(accepted["credential_kind"], kind);
            let direct_id =
                serde_json::from_value::<Uuid>(accepted["direct_session_id"].clone()).unwrap();
            let deadline: DateTime<Utc> = sqlx::query_scalar::query_scalar(
                "SELECT expires_at FROM direct_ctun_sessions WHERE id=$1",
            )
            .bind(direct_id)
            .fetch_one(db)
            .await
            .unwrap();
            if modern_origin {
                assert_eq!(accepted["session_expires_at"], json!(deadline));
                assert!(
                    deadline <= credential_limit
                        && credential_limit - deadline < Duration::milliseconds(1)
                );
            } else {
                assert!(accepted.get("session_expires_at").is_none());
                assert!(deadline <= Utc::now() + Duration::minutes(5));
            }
            owner
                .expect(CONNECT, payload, None, 401, Some("credential_unauthorized"))
                .await;
            let session = &accepted["direct_session_id"];
            let refreshed = owner
                .expect(REFRESH, renew(credential, session, &nonce), None, 200, None)
                .await;
            assert_eq!(refreshed["session_expires_at"], json!(deadline));
            let turn = owner
                .expect(TURN, renew(credential, session, &nonce), None, 200, None)
                .await;
            assert!(
                serde_json::from_value::<DateTime<Utc>>(turn["expires_at"].clone()).unwrap()
                    <= deadline
            );
            sqlx::query::query(
                "UPDATE direct_ctun_sessions SET expires_at=clock_timestamp() WHERE id=$1",
            )
            .bind(serde_json::from_value::<Uuid>(session.clone()).unwrap())
            .execute(db)
            .await
            .unwrap();
            owner
                .expect(
                    REFRESH,
                    renew(credential, session, &nonce),
                    None,
                    401,
                    Some("authentication required"),
                )
                .await;
        }

        let (manual_access, manual_credential) = owner.invite(&target).await;
        let manual_nonce = "manual-invitation-test-nonce";
        let manual_app = app.clone();
        let manual_token = owner_token.clone();
        let manual_payload = connect(
            &manual_credential,
            "invitation",
            false,
            "terminal",
            manual_nonce,
        );
        let manual_call = tokio::spawn(async move {
            Client {
                app: &manual_app,
                token: &manual_token,
            }
            .expect(CONNECT, manual_payload, None, 200, None)
            .await
        });
        let (manual_id, offer) = tokio::time::timeout(StdDuration::from_secs(4), held_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!manual_call.is_finished());
        assert_eq!(offer["credential_kind"], "invitation");
        assert_eq!(offer["requires_local_confirmation"], true);
        assert_eq!(offer["same_account"], false);
        assert_eq!(offer["owner_account_id"], Value::Null);
        assert_eq!(offer["requester_account_id"], Value::Null);
        assert_eq!(offer["manual_requester_account_id"], json!(owner_id));
        assert!(
            serde_json::from_value::<DateTime<Utc>>(offer["accept_by"].clone()).unwrap()
                < v1_credential_expiry(None)
        );
        assert!(
            state
                .signaling
                .resolve_direct_offer(connection, manual_id, Ok(OfferConsent::Once))
                .await
        );
        let manual = manual_call.await.unwrap();
        assert_eq!(
            manual["session_expires_at"],
            json!(v1_credential_expiry(None))
        );
        // Model passage of the invitation's admission window without expiring the accepted session.
        sqlx::query::query(
            "UPDATE device_temporary_access SET expires_at=clock_timestamp() WHERE id=$1",
        )
        .bind(manual_access)
        .execute(db)
        .await
        .unwrap();
        let manual_session = &manual["direct_session_id"];
        owner
            .expect(
                REFRESH,
                renew(&manual_credential, manual_session, manual_nonce),
                None,
                200,
                None,
            )
            .await;
        owner
            .expect(
                TURN,
                renew(&manual_credential, manual_session, manual_nonce),
                None,
                200,
                None,
            )
            .await;

        owner
            .expect(
                REQUEST,
                request(&source, &source_proof, &target, "terminal"),
                None,
                409,
                Some(REQUIRED),
            )
            .await;
        owner
            .expect(
                REQUEST,
                request(&target, &target_proof, &target, "terminal"),
                None,
                204,
                None,
            )
            .await;
        owner
            .expect(
                REQUEST,
                request(&target, &source_proof, &target, "terminal"),
                None,
                409,
                Some("approval_protocol_required"),
            )
            .await;
        owner
            .expect(
                SET,
                set(&source, &source_proof, &primary, Some(PASS)),
                None,
                409,
                Some(REQUIRED),
            )
            .await;
        owner
            .expect(
                SET,
                set(&primary, &primary_proof, &primary, None),
                None,
                409,
                Some("step_up_required"),
            )
            .await;
        owner
            .expect(
                SET,
                set(&primary, &primary_proof, &primary, Some(PASS)),
                None,
                204,
                None,
            )
            .await;
        owner
            .expect(
                REQUEST,
                request(&source, &source_proof, &other, "terminal"),
                None,
                204,
                None,
            )
            .await;

        // Either device can settle the shared invitation.
        for (decision, expected) in [
            ("target", 200),
            ("approve_once", 200),
            ("deny", 409),
            ("expire", 409),
            ("target_always", 200),
        ] {
            let (_, credential) = owner.invite(&target).await;
            let payload = connect(
                &credential,
                "invitation",
                false,
                if decision == "target_always" {
                    "desktop"
                } else {
                    "terminal"
                },
                "manual-invitation-test-nonce",
            );
            let call = owner.expect(
                CONNECT,
                payload,
                Some((&source, &source_proof)),
                expected,
                (expected == 409).then_some("connection_not_accepted"),
            );
            let confirm = async {
                let (id, offer) = tokio::time::timeout(StdDuration::from_secs(4), held_rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(offer["same_account"], false);
                assert_eq!(offer["primary_can_approve"], true);
                assert_eq!(offer["remember_device_id"], source);
                let mut poll = status(&primary, &primary_proof);
                poll["pending_only"] = json!(true);
                let pending = owner.expect(STATUS, poll, None, 200, None).await;
                assert_eq!(pending["requests"][0]["one_time"], true);
                assert_eq!(pending["requests"][0]["id"], json!(id));
                if decision == "approve_once" {
                    // A mismatched decision cannot upgrade or consume the invitation.
                    owner
                        .expect(
                            &format!("/v1/me/primary-device/requests/{id}/decision"),
                            decide(&primary, &primary_proof, "approve_always", None),
                            None,
                            409,
                            Some("conflict"),
                        )
                        .await;
                }
                if matches!(decision, "target" | "target_always") {
                    let consent = if decision == "target_always" {
                        OfferConsent::Always
                    } else {
                        OfferConsent::Once
                    };
                    assert!(
                        state
                            .signaling
                            .resolve_direct_offer(connection, id, Ok(consent))
                            .await
                    );
                } else if decision == "expire" {
                    sqlx::query::query("UPDATE primary_invitation_confirmations SET deadline=now() WHERE session_id=$1")
                        .bind(id).execute(db).await.unwrap();
                } else {
                    owner
                        .expect(
                            &format!("/v1/me/primary-device/requests/{id}/decision"),
                            decide(&primary, &primary_proof, decision, None),
                            None,
                            204,
                            None,
                        )
                        .await;
                }
            };
            let (result, _) = tokio::join!(call, confirm);
            if decision == "target_always" {
                let saved = owner
                    .expect(STATUS, status(&target, &target_proof), None, 200, None)
                    .await;
                assert_eq!(saved["is_primary"], false);
                let grant = &saved["requests"][0];
                assert_eq!(grant["state"], "approved");
                assert_eq!(grant["scope"]["requested_tool"], "desktop");
                assert_eq!(grant["source_device_id"], source);
                assert_eq!(grant["target_device_id"], target);
                let id: Uuid = serde_json::from_value(grant["id"].clone()).unwrap();
                let device = Some((source.as_str(), source_proof.as_str()));
                owner
                    .expect(
                        REFRESH,
                        renew(
                            &credential,
                            &result["direct_session_id"],
                            "manual-invitation-test-nonce",
                        ),
                        device,
                        200,
                        None,
                    )
                    .await;
                let (_, next) = owner.invite(&target).await;
                let reopened = owner
                    .expect(
                        CONNECT,
                        connect(
                            &next,
                            "invitation",
                            true,
                            "desktop",
                            "target-authorized-next-session",
                        ),
                        device,
                        200,
                        None,
                    )
                    .await;
                let path = format!("/v1/me/primary-device/requests/{id}/decision");
                owner
                    .expect(
                        &path,
                        decide(&source, &source_proof, "revoke", None),
                        None,
                        403,
                        Some("forbidden"),
                    )
                    .await;
                owner
                    .expect(
                        &path,
                        decide(&target, &target_proof, "revoke", None),
                        None,
                        204,
                        None,
                    )
                    .await;
                // Earlier denials also deliver direct_revoke. Wait for both
                // exact sessions, independent of notification order.
                tokio::time::timeout(StdDuration::from_secs(3), async {
                    let mut waiting =
                        vec![&result["direct_session_id"], &reopened["direct_session_id"]];
                    while !waiting.is_empty() {
                        let revoked = revoke_rx.recv().await.unwrap();
                        waiting.retain(|id| **id != revoked);
                    }
                })
                .await
                .expect("target revocation must close both sessions");
                owner
                    .expect(
                        REQUEST,
                        request(&source, &source_proof, &target, "desktop"),
                        None,
                        409,
                        Some(DENIED),
                    )
                    .await;
                sqlx::query::query("UPDATE primary_device_requests SET expires_at=clock_timestamp() WHERE id=$1 AND state='revoked'")
                    .bind(id).execute(db).await.unwrap();
            }
            let after = owner
                .expect(STATUS, status(&primary, &primary_proof), None, 200, None)
                .await;
            assert_eq!(after["requests"], json!([]));
            if decision == "approve_once" {
                let lookup = owner
                    .expect(
                        "/v1/device-control/requests/status",
                        request(&source, &source_proof, &target, "terminal"),
                        None,
                        200,
                        None,
                    )
                    .await;
                assert_eq!(lookup["state"], "expired");
            }
        }

        // Start the next scenario outside this fixture's invitation/connection
        // windows. The independent test devices keep their own rate limits.
        sqlx::query::query(
            "UPDATE auth_rate_limits SET window_started_at=now()-interval '16 minutes'
             WHERE (scope='device-invitation' AND subject_hash=$1)
                OR (scope='temporary-access-connect' AND subject_hash=$2)",
        )
        .bind(token_hash(&owner_id.to_string()))
        .bind(token_hash(&target))
        .execute(db)
        .await
        .unwrap();

        // Hold the account lock until this request expires. The waiting decision
        // must use wall time *after* obtaining the lock, not transaction start time.
        owner
            .expect(
                REQUEST,
                request(&source, &source_proof, &target, "camera"),
                None,
                409,
                Some(PENDING),
            )
            .await;
        let delayed = owner
            .expect(STATUS, status(&primary, &primary_proof), None, 200, None)
            .await;
        let delayed_id: Uuid =
            serde_json::from_value(delayed["requests"][0]["id"].clone()).unwrap();
        let mut blocker = db.begin().await.unwrap();
        lock_account(&mut blocker, owner_id).await.unwrap();
        let delayed_app = app.clone();
        let delayed_token = owner_token.clone();
        let delayed_body = decide(&primary, &primary_proof, "approve", Some(PASS));
        let delayed_call = tokio::spawn(async move {
            Client {
                app: &delayed_app,
                token: &delayed_token,
            }
            .expect(
                &format!("/v1/me/primary-device/requests/{delayed_id}/decision"),
                delayed_body,
                None,
                409,
                Some("conflict"),
            )
            .await
        });
        tokio::time::timeout(StdDuration::from_secs(10),async {
            loop {
                let waiting: bool = sqlx::query_scalar::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event='advisory' AND query LIKE 'SELECT pg_advisory_xact_lock%')",
                ).fetch_one(db).await.unwrap();
                if waiting { break; }
                tokio::time::sleep(StdDuration::from_millis(25)).await;
            }
        }).await.expect("decision waits on the account lock");
        sqlx::query::query(
            "UPDATE primary_device_requests SET expires_at=clock_timestamp() WHERE id=$1",
        )
        .bind(delayed_id)
        .execute(db)
        .await
        .unwrap();
        blocker.commit().await.unwrap();
        delayed_call.await.unwrap();
        let nonce = "governed-nonce-test-1";
        owner
            .expect(
                CONNECT,
                implicit(&implicit_invitation, "terminal", nonce),
                None,
                409,
                Some("approval_protocol_required"),
            )
            .await;
        owner
            .expect(
                CONNECT,
                implicit(&implicit_invitation, "terminal", nonce),
                Some((&source, &source_proof)),
                409,
                Some(APPROVAL_REQUIRED),
            )
            .await;
        for _ in 0..2 {
            owner
                .expect(
                    REQUEST,
                    request(&source, &source_proof, &target, "terminal"),
                    None,
                    409,
                    Some(PENDING),
                )
                .await;
        }
        let pending = owner
            .expect(STATUS, status(&primary, &primary_proof), None, 200, None)
            .await;
        assert_eq!(pending["is_primary"], true);
        assert_eq!(pending["requests"].as_array().unwrap().len(), 1);
        assert_eq!(pending["requests"][0]["one_time"], false);
        let decision = format!(
            "/v1/me/primary-device/requests/{}/decision",
            pending["requests"][0]["id"].as_str().unwrap()
        );
        owner
            .expect(
                &decision,
                decide(&source, &source_proof, "approve_always", None),
                None,
                403,
                Some("forbidden"),
            )
            .await;
        owner
            .expect(
                &decision,
                decide(&primary, &primary_proof, "approve_once", None),
                None,
                409,
                Some("conflict"),
            )
            .await;
        owner
            .expect(
                &decision,
                decide(&primary, &primary_proof, "approve_always", None),
                None,
                204,
                None,
            )
            .await;
        owner
            .expect(
                CONNECT,
                implicit(&implicit_invitation, "files", nonce),
                Some((&source, &source_proof)),
                409,
                Some(APPROVAL_REQUIRED),
            )
            .await;
        let approved = owner
            .expect(
                CONNECT,
                implicit(&implicit_invitation, "terminal", nonce),
                Some((&source, &source_proof)),
                200,
                None,
            )
            .await;
        let approved_session = &approved["direct_session_id"];
        // The next preflight and reconnect lookup must reuse the same scoped approval.
        owner
            .expect(
                REQUEST,
                request(&source, &source_proof, &target, "terminal"),
                None,
                204,
                None,
            )
            .await;
        let lookup = owner
            .expect(
                "/v1/device-control/requests/status",
                request(&source, &source_proof, &target, "terminal"),
                None,
                200,
                None,
            )
            .await;
        assert_eq!(lookup["state"], "approved");
        assert_eq!(lookup["request_id"], pending["requests"][0]["id"]);
        assert_eq!(
            approved["session_expires_at"],
            json!(v1_credential_expiry(None))
        );
        owner
            .expect(
                REFRESH,
                renew(&implicit_invitation, approved_session, nonce),
                None,
                409,
                Some("approval_protocol_required"),
            )
            .await;
        guest
            .expect(
                TURN,
                renew(&implicit_invitation, approved_session, nonce),
                Some((&source, &source_proof)),
                403,
                Some("forbidden"),
            )
            .await;
        owner
            .expect(
                TURN,
                renew(&implicit_invitation, approved_session, nonce),
                Some((&target, &target_proof)),
                403,
                Some("forbidden"),
            )
            .await;
        owner
            .expect(
                REFRESH,
                renew(&implicit_invitation, approved_session, nonce),
                Some((&source, &source_proof)),
                200,
                None,
            )
            .await;
        owner
            .expect(
                TURN,
                renew(&implicit_invitation, approved_session, nonce),
                Some((&source, &source_proof)),
                200,
                None,
            )
            .await;

        // Revoking while an offer waits for ACK must release its reservation
        // without decrementing remaining uses. This also checks the notification.
        let (access, inflight_invitation) = owner.invite(&target).await;
        let uses_before: i32 = sqlx::query_scalar::query_scalar(
            "SELECT uses FROM device_temporary_access WHERE id=$1",
        )
        .bind(access)
        .fetch_one(db)
        .await
        .unwrap();
        let inflight_app = app.clone();
        let inflight_token = owner_token.clone();
        let inflight_body = implicit(
            &inflight_invitation,
            "terminal",
            "governed-inflight-test-nonce",
        );
        let inflight_source = source.clone();
        let inflight_proof = source_proof.clone();
        let inflight = tokio::spawn(async move {
            Client {
                app: &inflight_app,
                token: &inflight_token,
            }
            .expect(
                CONNECT,
                inflight_body,
                Some((&inflight_source, &inflight_proof)),
                409,
                Some("connection_not_accepted"),
            )
            .await
        });
        let (held, _) = tokio::time::timeout(StdDuration::from_secs(4), held_rx.recv())
            .await
            .unwrap()
            .unwrap();
        owner
            .expect(
                &decision,
                decide(&primary, &primary_proof, "revoke", None),
                None,
                204,
                None,
            )
            .await;

        assert!(
            state
                .signaling
                .resolve_direct_offer(connection, held, Ok(OfferConsent::Once))
                .await
        );
        inflight.await.unwrap();
        let counters: (i32, i32) = sqlx::query_as::query_as(
            "SELECT uses,reserved_uses FROM device_temporary_access WHERE id=$1",
        )
        .bind(access)
        .fetch_one(db)
        .await
        .unwrap();
        assert_eq!(counters, (uses_before, 0));
        tokio::time::timeout(StdDuration::from_secs(2), async {
            while revoke_rx.recv().await.as_ref() != Some(approved_session) {}
        })
        .await
        .unwrap();
        owner
            .expect(
                REFRESH,
                renew(&implicit_invitation, approved_session, nonce),
                Some((&source, &source_proof)),
                401,
                Some("authentication required"),
            )
            .await;
        owner
            .expect(
                CONNECT,
                implicit(&inflight_invitation, "terminal", nonce),
                Some((&source, &source_proof)),
                409,
                Some(DENIED),
            )
            .await;
        let nonce_cross = "cross-account-nonce-test";
        let cross = guest
            .expect(
                CONNECT,
                connect(CREDENTIAL, "security_code", false, "terminal", nonce_cross),
                None,
                200,
                None,
            )
            .await;
        let cross_session = &cross["direct_session_id"];
        guest
            .expect(
                TURN,
                renew(CREDENTIAL, cross_session, nonce_cross),
                None,
                200,
                None,
            )
            .await;
        // Switching revokes other scoped sessions and leaves independent cross-account material alone.
        owner
            .expect(
                REQUEST,
                request(&source, &source_proof, &target, "files"),
                None,
                409,
                Some(PENDING),
            )
            .await;
        let mut poll = status(&target, &target_proof);
        poll["pending_only"] = json!(true);
        let pending = owner.expect(STATUS, poll, None, 200, None).await;
        assert_eq!(pending["is_primary"], false);
        assert_eq!(pending["requests"][0]["target_device_id"], target);
        let mut self_poll = status(&source, &source_proof);
        self_poll["pending_only"] = json!(true);
        assert_eq!(
            owner.expect(STATUS, self_poll, None, 200, None).await["requests"],
            json!([])
        );
        let decision = format!(
            "/v1/me/primary-device/requests/{}/decision",
            pending["requests"][0]["id"].as_str().unwrap()
        );
        owner
            .expect(
                &decision,
                decide(&target, &target_proof, "approve_always", None),
                None,
                204,
                None,
            )
            .await;
        let nonce_switch = "switch-nonce-test-entry";
        let (_, switch_invitation) = owner.invite(&target).await;
        let (_, after_switch_invitation) = owner.invite(&target).await;
        let old = owner
            .expect(
                CONNECT,
                implicit(&switch_invitation, "files", nonce_switch),
                Some((&source, &source_proof)),
                200,
                None,
            )
            .await;
        owner
            .expect(
                SET,
                set(&primary, &primary_proof, &source, Some(PASS)),
                None,
                204,
                None,
            )
            .await;
        tokio::time::timeout(StdDuration::from_secs(2), async {
            while revoke_rx.recv().await.as_ref() != old.get("direct_session_id") {}
        })
        .await
        .unwrap();
        owner
            .expect(
                CONNECT,
                implicit(&after_switch_invitation, "files", nonce_switch),
                Some((&source, &source_proof)),
                409,
                Some(APPROVAL_REQUIRED),
            )
            .await;
        guest
            .expect(
                REFRESH,
                renew(CREDENTIAL, cross_session, nonce_cross),
                None,
                200,
                None,
            )
            .await;
        owner
            .expect(
                REFRESH,
                renew(CREDENTIAL, independent_session, independent_nonce),
                None,
                200,
                None,
            )
            .await;
        owner
            .expect(
                &issue_code,
                security("rotated-test-security-code"),
                Some((&target, &target_proof)),
                200,
                None,
            )
            .await;
        owner
            .expect(
                REFRESH,
                renew(CREDENTIAL, independent_session, independent_nonce),
                None,
                401,
                Some("authentication required"),
            )
            .await;
        // Live approvals cannot fall behind the status history cutoff. Seed the
        // cap directly in the disposable database instead of sending 150 HTTP requests.
        sqlx::query::query("INSERT INTO primary_device_requests(id,account_id,source_device_id,source_epoch,target_device_id,target_epoch,generation,capability,requested_tool,state) \
          SELECT gen_random_uuid(),p.account_id,s.id,s.installation_epoch,t.id,t.installation_epoch,p.generation,'test.' || n,'','approved' \
          FROM account_primary_devices p,devices s,devices t,generate_series(1,150) n WHERE p.account_id=$1 AND s.id=$2 AND t.id=$3")
            .bind(owner_id).bind(&source).bind(&target).execute(db).await.unwrap();
        owner
            .expect(
                REQUEST,
                request(&source, &source_proof, &target, "terminal"),
                None,
                409,
                Some("primary_approval_limit_reached"),
            )
            .await;
        let full = owner
            .expect(STATUS, status(&source, &source_proof), None, 200, None)
            .await;
        let live = full["requests"].as_array().unwrap();
        assert_eq!(live.len(), 150);
        let one = live[0]["id"].as_str().unwrap();
        owner
            .expect(
                &format!("/v1/me/primary-device/requests/{one}/decision"),
                decide(&source, &source_proof, "revoke", None),
                None,
                204,
                None,
            )
            .await;
        owner
            .expect(
                REQUEST,
                request(&source, &source_proof, &target, "terminal"),
                None,
                409,
                Some(PENDING),
            )
            .await;

        // Active-primary lifecycle changes require switching first. A lost or no-longer-owned
        // installation must still fail closed; simulate the loss directly in the local fixture.
        for operation in ["unbind", "isolate", "retire", "transfer"] {
            owner.expect(&format!("/v1/devices/{source}/{operation}"),
                json!({"target_account_id":guest_id,"expires_at":Utc::now()+Duration::hours(1)}),
                None,409,Some(SWITCH_REQUIRED)).await;
        }
        sqlx::query::query(
            "UPDATE devices SET owner_account_id=NULL,status='unclaimed' WHERE id=$1",
        )
        .bind(&source)
        .execute(db)
        .await
        .unwrap();
        owner
            .expect(
                SET,
                set(&primary, &primary_proof, &primary, Some(PASS)),
                None,
                409,
                Some(UNAVAILABLE),
            )
            .await;
        let after = owner
            .expect(STATUS, status(&primary, &primary_proof), None, 200, None)
            .await;
        assert_eq!(after["primary_device_id"], source);
        assert_eq!(after["is_primary"], false);
        owner.expect("/v1/session-grants",json!({"grant_id":Uuid::new_v4(),"device_id":target,"capability":"device.connect","nonce":nonce}),None,409,Some("approval_protocol_required")).await;

        let caps = json!(["ssh.terminal"]);
        let legacy_grant = Uuid::new_v4();
        let legacy_artifact = opaque_token();
        let formal_nonce = "formal-integration-nonce";
        let account_id = owner_id;
        sqlx::query::query("INSERT INTO access_grants(id,issuer_account_id,subject_account_id,device_id,capabilities,requires_local_confirmation,expires_at) VALUES($1,$2,$2,$3,$4,false,now()+interval '1 hour')")
            .bind(legacy_grant).bind(account_id).bind(&target).bind(&caps).execute(db).await.unwrap();
        sqlx::query::query("INSERT INTO session_grants(token_hash,access_grant_id,subject_account_id,device_id,capability,nonce_hash,expires_at) VALUES($1,$2,$3,$4,'ssh.terminal',$5,now()+interval '5 minutes')")
            .bind(token_hash(&legacy_artifact)).bind(legacy_grant).bind(account_id).bind(&target).bind(token_hash(formal_nonce)).execute(db).await.unwrap();
        let formal_body = |session_grant: &str| json!({"device_id":target,"capability":"ssh.terminal","session_grant":session_grant,"nonce":formal_nonce});
        let readiness = format!("/v1/devices/{target}/endpoint/readiness");
        let discovery = format!("/v1/devices/{target}/endpoint/discover");
        for path in [
            &readiness,
            &discovery,
            "/v1/turn/credentials",
            "/v1/session-grants/consume",
        ] {
            owner
                .expect(
                    path,
                    formal_body(&legacy_artifact),
                    None,
                    409,
                    Some("approval_protocol_required"),
                )
                .await;
        }
        let create_formal = |subject: Uuid| json!({"subject_account_id":subject,"capabilities":caps,"requires_local_confirmation":false,"expires_at":Utc::now()+Duration::hours(1)});
        let formal_create_path = format!("/v1/devices/{target}/grants");
        owner
            .expect(
                &formal_create_path,
                create_formal(owner_id),
                None,
                409,
                Some("approval_protocol_required"),
            )
            .await;
        let grant = owner
            .expect(
                &formal_create_path,
                create_formal(guest_id),
                None,
                200,
                None,
            )
            .await;
        let issue = json!({"grant_id":grant["id"],"device_id":target,"capability":"ssh.terminal","nonce":formal_nonce});
        for path in [
            "/v1/session-grants/consume",
            "/v1/turn/credentials",
            discovery.as_str(),
        ] {
            let issued = guest
                .expect("/v1/session-grants", issue.clone(), None, 200, None)
                .await;
            let body = formal_body(issued["session_grant"].as_str().unwrap());
            guest
                .expect(&readiness, body.clone(), None, 200, None)
                .await;
            guest
                .expect(
                    path,
                    body,
                    None,
                    if path.ends_with("consume") { 204 } else { 200 },
                    None,
                )
                .await;
        }

        // An existing email-only bearer must not bootstrap its own step-up factor; only a
        // session newly issued by the interactive flow is eligible, and enabled TOTP still applies.
        sqlx::query::query("UPDATE accounts SET password_configured=false WHERE id=$1")
            .bind(guest_id)
            .execute(db)
            .await
            .unwrap();
        guest
            .expect(
                SET,
                set(&other, &other_proof, &other, None),
                None,
                409,
                Some("recent_signin_required"),
            )
            .await;
        guest
            .expect(
                "/v1/auth/password/initial",
                json!({"password":PASS}),
                None,
                409,
                Some("recent_signin_required"),
            )
            .await;
        let fresh = issue_session(&state, guest_id).await.unwrap();
        let guest_interactive = Client {
            app: &app,
            token: &fresh.access_token,
        };
        let secret = totp_secret();
        sqlx::query::query(
            "INSERT INTO account_totp_mfa(account_id,encrypted_secret) VALUES($1,$2)",
        )
        .bind(guest_id)
        .bind(encrypt_mfa_secret(&state.mfa_secret_encryption_key, &secret).unwrap())
        .execute(db)
        .await
        .unwrap();
        guest_interactive
            .expect(
                SET,
                set(&other, &other_proof, &other, None),
                None,
                409,
                Some("step_up_required"),
            )
            .await;
        let code = format!(
            "{:06}",
            totp_code(&secret, Utc::now().timestamp() / 30).unwrap()
        );
        guest_interactive.expect(SET,json!({"device_id":other,"install_proof":other_proof,"target_device_id":other,"totp_code":code}),None,204,None).await;
        let no_secrets: bool = sqlx::query_scalar::query_scalar("SELECT NOT EXISTS(SELECT 1 FROM audit_events WHERE detail::text LIKE '%' || $1 || '%' OR detail::text LIKE '%' || $2 || '%')")
            .bind(&source_proof).bind(CREDENTIAL).fetch_one(db).await.unwrap();
        assert!(no_secrets);
        receiver.abort();
    }
}
