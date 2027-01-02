//! Account-authorized temporary virtual LAN control plane and encrypted-packet
//! relay. The relay sees only packet routing headers and ciphertext.
use super::*;
use axum::extract::ws::WebSocket;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::sync::mpsc::Sender;
use tokio::sync::watch;

#[derive(Clone, Default)]
pub(super) struct TunnelHub {
    // (network, virtual IP) -> one live device-authenticated connection.
    inner: Arc<Mutex<HashMap<(Uuid, String), TunnelPeer>>>,
    controls: Arc<Mutex<HashMap<(Uuid, String), ControlPeer>>>,
    credential_requests: Arc<Mutex<HashMap<(Uuid, String), tokio::time::Instant>>>,
}
#[derive(Clone)]
struct TunnelPeer {
    connection: Uuid,
    tx: Sender<Message>,
    cancel: watch::Sender<bool>,
    public_key: String,
}

impl TunnelHub {
    pub(super) async fn kick(&self, network: Uuid, ip: &str) {
        let control = self.controls.lock().await.remove(&(network, ip.to_owned()));
        if let Some(peer) = control {
            let _ = peer.cancel.send(true);
            let recipients: Vec<_> = self
                .controls
                .lock()
                .await
                .iter()
                .filter(|((id, _), _)| *id == network)
                .map(|(_, p)| (p.tx.clone(), p.cancel.clone()))
                .collect();
            let event = Message::Text(
                json!({"type":"peer_offline","virtual_ip":ip,"session_id":peer.connection})
                    .to_string(),
            );
            for (tx, cancel) in recipients {
                if tx.try_send(event.clone()).is_err() {
                    let _ = cancel.send(true);
                }
            }
        }
        let removed = self.inner.lock().await.remove(&(network, ip.to_owned()));
        if let Some(peer) = removed {
            let _ = peer.cancel.send(true);
            self.announce_offline(network, ip).await;
        }
    }
    async fn kick_network(&self, network: Uuid) {
        let keys: Vec<_> = self
            .inner
            .lock()
            .await
            .keys()
            .filter(|(id, _)| *id == network)
            .cloned()
            .collect();
        let control_keys: Vec<_> = self
            .controls
            .lock()
            .await
            .keys()
            .filter(|(id, _)| *id == network)
            .cloned()
            .collect();
        for (_, ip) in keys.into_iter().chain(control_keys) {
            self.kick(network, &ip).await;
        }
    }
    async fn announce_offline(&self, network: Uuid, ip: &str) {
        let peers: Vec<_> = self
            .inner
            .lock()
            .await
            .iter()
            .filter(|((id, _), _)| *id == network)
            .map(|(_, peer)| (peer.tx.clone(), peer.cancel.clone()))
            .collect();
        let event = Message::Text(json!({"type":"peer_offline","virtual_ip":ip}).to_string());
        for (tx, cancel) in peers {
            if tx.try_send(event.clone()).is_err() {
                let _ = cancel.send(true);
            }
        }
    }
}

#[derive(Serialize)]
pub(super) struct VirtualLan {
    id: Uuid,
    name: String,
    cidr: String,
    owner_account_id: Uuid,
    permanent: bool,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
    membership_status: String,
}
impl<'r> FromRow<'r, PgRow> for VirtualLan {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            cidr: row.try_get("cidr")?,
            owner_account_id: row.try_get("owner_account_id")?,
            permanent: row.try_get("permanent")?,
            expires_at: row.try_get("expires_at")?,
            created_at: row.try_get("created_at")?,
            membership_status: row.try_get("membership_status")?,
        })
    }
}

#[derive(Serialize)]
pub(super) struct Peer {
    tunnel_connected: Option<bool>,
    device_id: String,
    virtual_ip: String,
    account_id: Uuid,
    display_name: String,
}
impl<'r> FromRow<'r, PgRow> for Peer {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            tunnel_connected: None,
            device_id: row.try_get("device_id")?,
            virtual_ip: row.try_get("virtual_ip")?,
            account_id: row.try_get("account_id")?,
            display_name: row.try_get("display_name")?,
        })
    }
}

#[derive(Deserialize)]
pub(super) struct CreateRequest {
    name: String,
    expires_at: Option<DateTime<Utc>>,
    duration_hours: Option<u16>,
    #[serde(default)]
    permanent: bool,
}

impl CreateRequest {
    fn expiry(&self, now: DateTime<Utc>) -> ApiResult<Option<DateTime<Utc>>> {
        match (self.permanent, self.duration_hours, self.expires_at) {
            (true, None, None) => Ok(None),
            (false, Some(hours @ 1..=720), _) => Ok(Some(now + Duration::hours(i64::from(hours)))),
            (false, None, Some(end))
                if end > now + Duration::minutes(10) && end <= now + Duration::days(30) =>
            {
                Ok(Some(end))
            }
            _ => Err(ApiError::BadRequest("invalid LAN duration")),
        }
    }
}
#[derive(Deserialize)]
pub(super) struct InviteRequest {
    account_id: Uuid,
}
#[derive(Deserialize)]
pub(super) struct JoinRequest {
    device_id: String,
}

// Keep PostgreSQL infinity in the database so all existing expiry guards and
// LEAST(network, session) continue to work. Older clients require an RFC3339 date.
const LAN_SELECT: &str = "SELECT n.id,n.name,n.cidr,n.owner_account_id, \
    n.expires_at='infinity'::timestamptz AS permanent, \
    LEAST(n.expires_at,'9999-12-31 23:59:59+00'::timestamptz) AS expires_at,n.created_at,m.status AS membership_status FROM virtual_lans n JOIN virtual_lan_members m ON m.network_id=n.id";

pub(super) async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateRequest>,
) -> ApiResult<Json<VirtualLan>> {
    let actor = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, actor).await?;
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(ApiError::BadRequest("invalid LAN name"));
    }
    let expires_at = input.expiry(Utc::now())?;
    let id = Uuid::new_v4();
    // 100.96.0.0/11 supplies 8192 distinct /24s. The unique constraint is
    // authoritative; a collision retries rather than using a client IP.
    for _ in 0..32 {
        let mut bytes = [0u8; 2];
        OsRng.fill_bytes(&mut bytes);
        let slot = u16::from_be_bytes(bytes) % 8192;
        let cidr = format!("100.{}.{}.0/24", 96 + slot / 256, slot % 256);
        let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
        // Keep an hour of quarantine after an overlay closes/expires so
        // delayed clients cannot confuse a newly assigned subnet with the
        // previous network. Audit events retain the historical network ID.
        sqlx::query::query("DELETE FROM virtual_lans WHERE cidr=$1 AND (revoked_at<now()-interval '1 hour' OR expires_at<now()-interval '1 hour')")
            .bind(&cidr).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
        let inserted: Option<(Uuid,)> = sqlx::query_as::query_as("INSERT INTO virtual_lans(id,owner_account_id,name,cidr,expires_at) VALUES($1,$2,$3,$4,COALESCE($5,'infinity'::timestamptz)) ON CONFLICT(cidr) DO NOTHING RETURNING id")
            .bind(id).bind(actor).bind(name).bind(&cidr).bind(expires_at)
            .fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
        if inserted.is_none() {
            continue;
        }
        sqlx::query::query("INSERT INTO virtual_lan_members(network_id,account_id,status,accepted_at) VALUES($1,$2,'accepted',now())")
            .bind(id).bind(actor).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
        audit_tx(
            &mut tx,
            Some(actor),
            None,
            "virtual_lan.created",
            json!({"network_id":id}),
        )
        .await?;
        tx.commit().await.map_err(|_| ApiError::Internal)?;
        let row =
            sqlx::query_as::query_as(&format!("{LAN_SELECT} WHERE n.id=$1 AND m.account_id=$2"))
                .bind(id)
                .bind(actor)
                .fetch_one(&state.db)
                .await
                .map_err(|_| ApiError::Internal)?;
        return Ok(Json(row));
    }
    Err(ApiError::Conflict)
}

pub(super) async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<VirtualLan>>> {
    let actor = authenticated_account(&state.db, &headers).await?;
    let rows = sqlx::query_as::query_as(&format!("{LAN_SELECT} WHERE m.account_id=$1 AND n.revoked_at IS NULL AND n.expires_at>now() ORDER BY n.created_at DESC"))
        .bind(actor).fetch_all(&state.db).await.map_err(|_| ApiError::Internal)?;
    Ok(Json(rows))
}

async fn owner(db: &PgPool, id: Uuid, actor: Uuid) -> ApiResult<()> {
    let found: Option<(Uuid,)> = sqlx::query_as::query_as("SELECT id FROM virtual_lans WHERE id=$1 AND owner_account_id=$2 AND revoked_at IS NULL AND expires_at>now()")
        .bind(id).bind(actor).fetch_optional(db).await.map_err(|_| ApiError::Internal)?;
    found.map(|_| ()).ok_or(ApiError::Forbidden)
}

pub(super) async fn invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<InviteRequest>,
) -> ApiResult<StatusCode> {
    let actor = authenticated_account(&state.db, &headers).await?;
    owner(&state.db, id, actor).await?;
    if input.account_id == actor {
        return Err(ApiError::BadRequest("owner is already a member"));
    }
    let verified: Option<(Uuid,)> = sqlx::query_as::query_as(
        "SELECT id FROM accounts WHERE id=$1 AND email_verified_at IS NOT NULL",
    )
    .bind(input.account_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    if verified.is_none() {
        return Err(ApiError::NotFound);
    }
    sqlx::query::query("INSERT INTO virtual_lan_members(network_id,account_id,status) VALUES($1,$2,'invited') ON CONFLICT(network_id,account_id) DO NOTHING")
        .bind(id).bind(input.account_id).execute(&state.db).await.map_err(|_| ApiError::Internal)?;
    audit(
        &state.db,
        Some(actor),
        None,
        "virtual_lan.invited",
        json!({"network_id":id,"account_id":input.account_id}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn accept(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let actor = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, actor).await?;
    let updated = sqlx::query::query("UPDATE virtual_lan_members m SET status='accepted',accepted_at=now() FROM virtual_lans n WHERE m.network_id=$1 AND m.account_id=$2 AND m.status='invited' AND n.id=m.network_id AND n.revoked_at IS NULL AND n.expires_at>now()")
        .bind(id).bind(actor).execute(&state.db).await.map_err(|_| ApiError::Internal)?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::Forbidden);
    }
    audit(
        &state.db,
        Some(actor),
        None,
        "virtual_lan.accepted",
        json!({"network_id":id}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn join_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<JoinRequest>,
) -> ApiResult<Json<Peer>> {
    let actor = authenticated_account(&state.db, &headers).await?;
    if !existing_device_id(&input.device_id) {
        return Err(ApiError::BadRequest("invalid device_id"));
    }
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    // Serialize address allocation with network revocation and concurrent joins.
    let network: Option<(String,)> = sqlx::query_as::query_as("SELECT cidr FROM virtual_lans WHERE id=$1 AND revoked_at IS NULL AND expires_at>now() FOR UPDATE")
        .bind(id).fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let (cidr,) = network.ok_or(ApiError::NotFound)?;
    let member: Option<(Uuid,)> = sqlx::query_as::query_as("SELECT account_id FROM virtual_lan_members WHERE network_id=$1 AND account_id=$2 AND status='accepted' FOR UPDATE")
        .bind(id).bind(actor).fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    if member.is_none() {
        return Err(ApiError::Forbidden);
    }
    let device: Option<(String,)> = sqlx::query_as::query_as(
        "SELECT id FROM devices WHERE id=$1 AND owner_account_id=$2 AND status='active' FOR UPDATE",
    )
    .bind(&input.device_id)
    .bind(actor)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if device.is_none() {
        return Err(ApiError::Forbidden);
    }
    let existing: Option<(String, Uuid)> = sqlx::query_as::query_as("SELECT virtual_ip,account_id FROM virtual_lan_devices WHERE network_id=$1 AND device_id=$2")
        .bind(id).bind(&input.device_id).fetch_optional(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    let ip = if let Some((ip, _)) = existing.as_ref().filter(|(_, account)| *account == actor) {
        ip.clone()
    } else {
        if let Some((stale_ip, _)) = existing {
            sqlx::query::query(
                "DELETE FROM virtual_lan_devices WHERE network_id=$1 AND device_id=$2",
            )
            .bind(id)
            .bind(&input.device_id)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            state.virtual_lan_hub.kick(id, &stale_ip).await;
        }
        let used: Vec<(String,)> = sqlx::query_as::query_as(
            "SELECT virtual_ip FROM virtual_lan_devices WHERE network_id=$1",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
        let prefix = cidr.trim_end_matches("0/24");
        let ip = (2..=254)
            .map(|host| format!("{prefix}{host}"))
            .find(|candidate| !used.iter().any(|(ip,)| ip == candidate))
            .ok_or(ApiError::Conflict)?;
        sqlx::query::query("INSERT INTO virtual_lan_devices(network_id,device_id,account_id,virtual_ip) VALUES($1,$2,$3,$4)")
            .bind(id).bind(&input.device_id).bind(actor).bind(&ip).execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
        ip
    };
    audit_tx(
        &mut tx,
        Some(actor),
        Some(&input.device_id),
        "virtual_lan.device_joined",
        json!({"network_id":id}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    let peer: Peer = sqlx::query_as::query_as("SELECT ld.device_id,ld.virtual_ip,ld.account_id,d.display_name FROM virtual_lan_devices ld JOIN devices d ON d.id=ld.device_id WHERE ld.network_id=$1 AND ld.device_id=$2")
        .bind(id).bind(&input.device_id).fetch_one(&state.db).await.map_err(|_| ApiError::Internal)?;
    debug_assert_eq!(ip, peer.virtual_ip);
    Ok(Json(peer))
}

pub(super) async fn peers(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<Peer>>> {
    let actor = authenticated_account(&state.db, &headers).await?;
    let member: Option<(Uuid,)> = sqlx::query_as::query_as("SELECT m.account_id FROM virtual_lan_members m JOIN virtual_lans n ON n.id=m.network_id WHERE m.network_id=$1 AND m.account_id=$2 AND m.status='accepted' AND n.revoked_at IS NULL AND n.expires_at>now()")
        .bind(id).bind(actor).fetch_optional(&state.db).await.map_err(|_| ApiError::Internal)?;
    if member.is_none() {
        return Err(ApiError::Forbidden);
    }
    let mut rows: Vec<Peer> = sqlx::query_as::query_as("SELECT ld.device_id,ld.virtual_ip,ld.account_id,d.display_name FROM virtual_lan_devices ld JOIN devices d ON d.id=ld.device_id JOIN virtual_lan_members m ON m.network_id=ld.network_id AND m.account_id=ld.account_id WHERE ld.network_id=$1 AND m.status='accepted' AND d.status='active' AND d.owner_account_id=ld.account_id ORDER BY ld.virtual_ip")
        .bind(id).fetch_all(&state.db).await.map_err(|_| ApiError::Internal)?;
    // Device presence and virtual adapter connectivity are independent.
    {
        let controls = state.virtual_lan_hub.controls.lock().await;
        for row in &mut rows {
            row.tunnel_connected = Some(
                controls
                    .get(&(id, row.virtual_ip.clone()))
                    .is_some_and(control_peer_live),
            );
        }
    }
    {
        let tunnels = state.virtual_lan_hub.inner.lock().await;
        for row in &mut rows {
            if tunnels
                .get(&(id, row.virtual_ip.clone()))
                .is_some_and(|peer| !*peer.cancel.borrow() && !peer.tx.is_closed())
            {
                row.tunnel_connected = Some(true);
            }
        }
    }
    Ok(Json(rows))
}

pub(super) async fn leave_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, device_id)): Path<(Uuid, String)>,
) -> ApiResult<StatusCode> {
    let actor = authenticated_account(&state.db, &headers).await?;
    let deleted: Option<(String,)> = sqlx::query_as::query_as("DELETE FROM virtual_lan_devices ld USING virtual_lans n WHERE ld.network_id=$1 AND ld.device_id=$2 AND n.id=ld.network_id AND (ld.account_id=$3 OR n.owner_account_id=$3) RETURNING ld.virtual_ip")
        .bind(id).bind(&device_id).bind(actor).fetch_optional(&state.db).await.map_err(|_| ApiError::Internal)?;
    let (ip,) = deleted.ok_or(ApiError::NotFound)?;
    state.virtual_lan_hub.kick(id, &ip).await;
    audit(
        &state.db,
        Some(actor),
        Some(&device_id),
        "virtual_lan.device_left",
        json!({"network_id":id}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn remove_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, account_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let actor = authenticated_account(&state.db, &headers).await?;
    let mut transaction = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let network_owner: Option<(Uuid,)> = sqlx::query_as::query_as("SELECT owner_account_id FROM virtual_lans WHERE id=$1 AND revoked_at IS NULL AND expires_at>now() FOR UPDATE")
        .bind(id).fetch_optional(&mut *transaction).await.map_err(|_| ApiError::Internal)?;
    let (network_owner,) = network_owner.ok_or(ApiError::NotFound)?;
    if actor != network_owner && actor != account_id {
        return Err(ApiError::Forbidden);
    }
    if account_id == network_owner {
        return Err(ApiError::BadRequest("owner cannot be removed"));
    }
    let ips: Vec<(String,)> = sqlx::query_as::query_as(
        "SELECT virtual_ip FROM virtual_lan_devices WHERE network_id=$1 AND account_id=$2",
    )
    .bind(id)
    .bind(account_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| ApiError::Internal)?;
    let deleted =
        sqlx::query::query("DELETE FROM virtual_lan_members WHERE network_id=$1 AND account_id=$2")
            .bind(id)
            .bind(account_id)
            .execute(&mut *transaction)
            .await
            .map_err(|_| ApiError::Internal)?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    transaction.commit().await.map_err(|_| ApiError::Internal)?;
    for (ip,) in ips {
        state.virtual_lan_hub.kick(id, &ip).await;
    }
    audit(
        &state.db,
        Some(actor),
        None,
        "virtual_lan.member_removed",
        json!({"network_id":id,"account_id":account_id}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let actor = authenticated_account(&state.db, &headers).await?;
    let updated = sqlx::query::query("UPDATE virtual_lans SET revoked_at=now() WHERE id=$1 AND owner_account_id=$2 AND revoked_at IS NULL")
        .bind(id).bind(actor).execute(&state.db).await.map_err(|_| ApiError::Internal)?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    state.virtual_lan_hub.kick_network(id).await;
    audit(
        &state.db,
        Some(actor),
        None,
        "virtual_lan.revoked",
        json!({"network_id":id}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct TunnelHello {
    access_token: String,
    device_id: String,
    install_proof: String,
    public_key: String,
}

pub(super) async fn tunnel(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if std::env::var("AIXNN_VIRTUAL_LAN_PROVIDER").as_deref() == Ok("cloudflare_turn") {
        return StatusCode::GONE.into_response();
    }
    if headers
        .get(ORIGIN)
        .is_some_and(|origin| origin.as_bytes() != BROWSER_ORIGIN)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    ws.max_frame_size(65536)
        .max_message_size(65536)
        .on_upgrade(move |socket| tunnel_socket(state, id, socket))
}

async fn authorized_ip(
    state: &AppState,
    network: Uuid,
    hello: &TunnelHello,
    verify_device_proof: bool,
) -> Option<(String, String)> {
    if !existing_device_id(&hello.device_id) || !is_opaque_token_shape(&hello.access_token) {
        return None;
    }
    let key = BASE64.decode(&hello.public_key).ok()?;
    if key.len() != 32 {
        return None;
    }
    let row: Option<(String, String, String)> = sqlx::query_as::query_as(
        "SELECT ld.virtual_ip,n.cidr,d.install_proof_hash FROM virtual_lan_devices ld \
         JOIN virtual_lan_members m ON m.network_id=ld.network_id AND m.account_id=ld.account_id \
         JOIN virtual_lans n ON n.id=ld.network_id JOIN devices d ON d.id=ld.device_id \
         JOIN sessions s ON s.account_id=ld.account_id \
         WHERE ld.network_id=$1 AND ld.device_id=$2 AND s.token_hash=$3 \
           AND s.revoked_at IS NULL AND s.expires_at>now() AND m.status='accepted' \
           AND n.revoked_at IS NULL AND n.expires_at>now() AND d.status='active' AND d.owner_account_id=ld.account_id")
        .bind(network).bind(&hello.device_id).bind(token_hash(&hello.access_token))
        .fetch_optional(&state.db).await.ok().flatten();
    let (ip, cidr, proof_hash) = row?;
    (!verify_device_proof || verify_secret(&hello.install_proof, &proof_hash)).then_some((ip, cidr))
}

async fn tunnel_socket(state: AppState, network: Uuid, socket: WebSocket) {
    let (mut output, mut input) = socket.split();
    let hello = match tokio::time::timeout(RENDEZVOUS_AUTH_TIMEOUT, input.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str::<TunnelHello>(&text).ok(),
        _ => None,
    };
    let Some(hello) = hello else {
        let _ = tokio::time::timeout(StdDuration::from_secs(5), output.send(Message::Close(None)))
            .await;
        return;
    };
    let Some((ip, cidr)) = authorized_ip(&state, network, &hello, true).await else {
        let _ = tokio::time::timeout(StdDuration::from_secs(5), output.send(Message::Close(None)))
            .await;
        return;
    };
    let (tx, mut rx) = mpsc::channel::<Message>(64);
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let connection = Uuid::new_v4();
    let (other_peers, previous) = {
        let mut peers = state.virtual_lan_hub.inner.lock().await;
        let other_peers = peers
            .iter()
            .filter(|((id, peer_ip), _)| *id == network && *peer_ip != ip)
            .map(|((_, peer_ip), peer)| json!({"virtual_ip":peer_ip,"public_key":peer.public_key}))
            .collect::<Vec<_>>();
        let previous = peers.insert(
            (network, ip.clone()),
            TunnelPeer {
                connection,
                tx: tx.clone(),
                cancel: cancel_tx,
                public_key: hello.public_key.clone(),
            },
        );
        (other_peers, previous)
    };
    if let Some(previous) = previous {
        let _ = previous.cancel.send(true);
    }
    // A membership could be revoked between the first DB authorization and
    // hub registration. Recheck after insertion so that a missed kick cannot
    // produce a ready tunnel. Per-packet checks still require this exact
    // connection ID, and revocations kick registered peers immediately.
    if authorized_ip(&state, network, &hello, false)
        .await
        .as_ref()
        .map(|(current, _)| current != &ip)
        .unwrap_or(true)
    {
        let removed = {
            let mut peers = state.virtual_lan_hub.inner.lock().await;
            if peers
                .get(&(network, ip.clone()))
                .is_some_and(|peer| peer.connection == connection)
            {
                peers.remove(&(network, ip.clone()));
                true
            } else {
                false
            }
        };
        if removed {
            state.virtual_lan_hub.announce_offline(network, &ip).await;
        }
        let _ = tokio::time::timeout(StdDuration::from_secs(5), output.send(Message::Close(None)))
            .await;
        return;
    }
    let ready = if *cancel_rx.borrow() {
        false
    } else {
        tokio::select! {
            biased;
            _ = cancel_rx.changed() => false,
            result = tokio::time::timeout(StdDuration::from_secs(5), output.send(Message::Text(json!({"type":"ready","virtual_ip":ip,"cidr":cidr,"peers":other_peers}).to_string()))) => result.is_ok_and(|result| result.is_ok()),
        }
    };
    if ready {
        let notice = Message::Text(
            json!({"type":"peer_online","peer":{"virtual_ip":ip,"public_key":hello.public_key}})
                .to_string(),
        );
        let recipients: Vec<_> = state
            .virtual_lan_hub
            .inner
            .lock()
            .await
            .iter()
            .filter(|((id, peer_ip), _)| *id == network && *peer_ip != ip)
            .map(|(_, peer)| (peer.tx.clone(), peer.cancel.clone()))
            .collect();
        for (tx, cancel) in recipients {
            if tx.try_send(notice.clone()).is_err() {
                let _ = cancel.send(true);
            }
        }
    }
    let mut recheck = tokio::time::interval(StdDuration::from_secs(2));
    recheck.tick().await;
    if ready {
        loop {
            tokio::select! {
                _ = cancel_rx.changed() => break,
                incoming = input.next() => match incoming {
                    Some(Ok(Message::Binary(packet))) => {
                        // v1 header: version(1), source IPv4(4), destination IPv4(4),
                        // random nonce(12), AEAD ciphertext plus tag. IPv4 is opaque.
                        if packet.len() < 37 || packet.len() > 1600 || packet[0] != 1 || packet[1..5] != ipv4_octets(&ip) { break; }
                        if !state.virtual_lan_hub.inner.lock().await.get(&(network, ip.clone())).is_some_and(|peer| peer.connection == connection) { break; }
                        let dst = std::net::Ipv4Addr::new(packet[5], packet[6], packet[7], packet[8]).to_string();
                        let target = state.virtual_lan_hub.inner.lock().await.get(&(network, dst)).map(|peer| (peer.tx.clone(), peer.cancel.clone()));
                        if let Some((target, cancel)) = target { if target.try_send(Message::Binary(packet)).is_err() { let _ = cancel.send(true); } }
                    }
                    Some(Ok(Message::Ping(ping))) => { if !matches!(tokio::time::timeout(StdDuration::from_secs(5), output.send(Message::Pong(ping))).await, Ok(Ok(()))) { break; } }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => break,
                },
                outbound = rx.recv() => match outbound { Some(frame) => if !matches!(tokio::time::timeout(StdDuration::from_secs(5), output.send(frame)).await, Ok(Ok(()))) { break; }, None => break },
                _ = recheck.tick() => {
                    if authorized_ip(&state, network, &hello, false).await.as_ref().map(|(current, _)| current != &ip).unwrap_or(true) { break; }
                }
            }
        }
    }
    let removed = {
        let mut peers = state.virtual_lan_hub.inner.lock().await;
        if peers
            .get(&(network, ip.clone()))
            .is_some_and(|peer| peer.connection == connection)
        {
            peers.remove(&(network, ip.clone()));
            true
        } else {
            false
        }
    };
    if removed {
        state.virtual_lan_hub.announce_offline(network, &ip).await;
    }
    let _ =
        tokio::time::timeout(StdDuration::from_secs(5), output.send(Message::Close(None))).await;
}

fn ipv4_octets(ip: &str) -> [u8; 4] {
    ip.parse::<std::net::Ipv4Addr>()
        .map(|ip| ip.octets())
        .unwrap_or([0; 4])
}

// Metadata-only control plane. Never share this map with the legacy packet relay.
#[derive(Clone)]
struct ControlPeer {
    connection: Uuid,
    tx: Sender<Message>,
    cancel: watch::Sender<bool>,
    metadata: Value,
}
const CONTROL_LEASE_SECONDS: i64 = 30;
#[derive(Deserialize)]
pub(super) struct ControlHello {
    #[serde(flatten)]
    auth: TunnelHello,
    provider: String,
    endpoint: std::net::SocketAddr,
    #[serde(default)]
    credentials_expires_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
pub(super) struct CredentialRequest {
    access_token: String,
    device_id: String,
    install_proof: String,
}

pub(super) async fn turn_credentials(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(request): Json<CredentialRequest>,
) -> ApiResult<Response> {
    // Credential issuance authenticates a device without publishing a peer key.
    let hello = TunnelHello {
        access_token: request.access_token,
        device_id: request.device_id,
        install_proof: request.install_proof,
        public_key: BASE64.encode([0u8; 32]),
    };
    authorized_ip(&state, id, &hello, true)
        .await
        .ok_or(ApiError::Forbidden)?;
    {
        let mut requests = state.virtual_lan_hub.credential_requests.lock().await;
        requests.retain(|_, at| at.elapsed() < StdDuration::from_secs(60));
        let key = (id, hello.device_id.clone());
        if requests.contains_key(&key) {
            return Err(ApiError::RateLimited);
        }
        requests.insert(key, tokio::time::Instant::now());
    }
    let authorization_expiry = control_expiry(&state, id, &hello)
        .await
        .ok_or(ApiError::Forbidden)?;
    let ttl = (authorization_expiry - Utc::now()).num_seconds().min(600);
    if ttl < 1 {
        return Err(ApiError::Forbidden);
    }
    let credentials = super::cloudflare_turn::issue(ttl).await?;
    // An authorization revoked during the remote API call cannot receive credentials.
    authorized_ip(&state, id, &hello, false)
        .await
        .ok_or(ApiError::Forbidden)?;
    let mut response = Json(credentials).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

pub(super) async fn control(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if headers
        .get(ORIGIN)
        .is_some_and(|origin| origin.as_bytes() != BROWSER_ORIGIN)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    ws.max_frame_size(4096)
        .max_message_size(4096)
        .on_upgrade(move |socket| control_socket(state, id, socket))
}
fn valid_control_endpoint(hello: &ControlHello) -> bool {
    valid_control_endpoint_at(hello, Utc::now())
}
fn valid_control_endpoint_at(hello: &ControlHello, now: DateTime<Utc>) -> bool {
    if hello.provider != super::cloudflare_turn::PROVIDER
        || hello.endpoint.port() == 0
        || hello
            .credentials_expires_at
            .is_some_and(|expiry| expiry <= now)
    {
        return false;
    }
    match hello.endpoint.ip() {
        std::net::IpAddr::V4(ip) => {
            let o = ip.octets();
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_private()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !ip.is_broadcast()
                && o[0] != 0
                && o[0] < 224
                && !(o[0] == 100 && (64..=127).contains(&o[1]))
                && !(o[0] == 198 && (18..=19).contains(&o[1]))
                && !(o[0] == 192 && o[1] == 0 && o[2] == 0)
        }
        std::net::IpAddr::V6(ip) => {
            let s = ip.segments();
            // TURN relay endpoints are global unicast; disallow mapped/local/reserved space.
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && s[1] == 0x0db8)
                && !(s[0] == 0x2001 && s[1] < 0x0200)
        }
    }
}
fn control_peer_live(peer: &ControlPeer) -> bool {
    !*peer.cancel.borrow()
        && peer.metadata["lease_expires_at"]
            .as_str()
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .is_some_and(|expires_at| expires_at > Utc::now())
}
async fn control_broadcast(state: &AppState, network: Uuid, except: &str, event: Value) {
    // Enqueue online metadata while holding the source-session lock. Revocation
    // cannot enqueue offline first and then have a stale online resurrect it.
    let peers = state.virtual_lan_hub.controls.lock().await;
    if event["type"] == "peer_online"
        && !peers.get(&(network, except.to_owned())).is_some_and(|p| {
            json!(p.connection) == event["peer"]["session_id"] && control_peer_live(p)
        })
    {
        return;
    }
    let frame = Message::Text(event.to_string());
    for (_, peer) in peers
        .iter()
        .filter(|((id, ip), _)| *id == network && ip != except)
    {
        if peer.tx.try_send(frame.clone()).is_err() {
            let _ = peer.cancel.send(true);
        }
    }
}
async fn control_expiry(
    state: &AppState,
    network: Uuid,
    hello: &TunnelHello,
) -> Option<DateTime<Utc>> {
    let row: Option<(DateTime<Utc>,)> = sqlx::query_as::query_as("SELECT LEAST(n.expires_at,s.expires_at) FROM virtual_lans n JOIN sessions s ON s.token_hash=$2 WHERE n.id=$1 AND n.revoked_at IS NULL AND s.revoked_at IS NULL")
        .bind(network).bind(token_hash(&hello.access_token)).fetch_optional(&state.db).await.ok().flatten();
    row.map(|(expiry,)| expiry)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlReallocate {
    #[serde(rename = "type")]
    kind: String,
    endpoint: std::net::SocketAddr,
    public_key: String,
}
fn record_server_credential_expiry(hello: &mut ControlHello, expiry: DateTime<Utc>) {
    // Renewal expiry comes from our issuer, never the reallocation message.
    hello.credentials_expires_at = Some(expiry);
}
async fn control_socket(state: AppState, network: Uuid, socket: WebSocket) {
    let (mut output, mut input) = socket.split();
    let hello = match tokio::time::timeout(RENDEZVOUS_AUTH_TIMEOUT, input.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str::<ControlHello>(&text)
            .ok()
            .filter(valid_control_endpoint),
        _ => None,
    };
    let Some(mut hello) = hello else {
        let _ = tokio::time::timeout(StdDuration::from_secs(5), output.send(Message::Close(None)))
            .await;
        return;
    };
    let Some((ip, cidr)) = authorized_ip(&state, network, &hello.auth, true).await else {
        let _ = tokio::time::timeout(StdDuration::from_secs(5), output.send(Message::Close(None)))
            .await;
        return;
    };
    let Some(authorization_expiry) = control_expiry(&state, network, &hello.auth).await else {
        return;
    };
    let mut connection = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel(256);
    let (cancel, mut cancel_rx) = watch::channel(false);
    let metadata = json!({"device_id":hello.auth.device_id,"virtual_ip":ip,"public_key":hello.auth.public_key,"session_id":connection,"provider":hello.provider,"endpoint":hello.endpoint.to_string(),"lease_expires_at":(Utc::now()+Duration::seconds(CONTROL_LEASE_SECONDS)).min(authorization_expiry)});
    let (others, previous) = {
        let mut peers = state.virtual_lan_hub.controls.lock().await;
        let others: Vec<_> = peers
            .iter()
            .filter(|((id, peer_ip), peer)| {
                *id == network && peer_ip != &ip && control_peer_live(peer)
            })
            .map(|(_, peer)| peer.metadata.clone())
            .collect();
        let previous = peers.insert(
            (network, ip.clone()),
            ControlPeer {
                connection,
                tx,
                cancel,
                metadata: metadata.clone(),
            },
        );
        (others, previous)
    };
    if let Some(previous) = previous {
        let _ = previous.cancel.send(true);
    }
    let mut ready = authorized_ip(&state, network, &hello.auth, false)
        .await
        .is_some()
        && !*cancel_rx.borrow();
    if ready {
        ready = matches!(tokio::time::timeout(StdDuration::from_secs(5), output.send(Message::Text(json!({"type":"ready","virtual_ip":ip,"cidr":cidr,"session_id":connection,"lease_expires_at":metadata["lease_expires_at"],"peers":others}).to_string()))).await, Ok(Ok(())));
    }
    if ready {
        control_broadcast(
            &state,
            network,
            &ip,
            json!({"type":"peer_online","peer":metadata}),
        )
        .await;
    }
    let mut recheck = tokio::time::interval(StdDuration::from_secs(2));
    recheck.tick().await;
    let mut last_lease = tokio::time::Instant::now();
    let initial_refresh = hello
        .credentials_expires_at
        .map(|expiry| {
            (expiry - Utc::now())
                .num_seconds()
                .saturating_sub(120)
                .clamp(0, 300)
        })
        .unwrap_or(300);
    let mut credentials_refresh_at =
        tokio::time::Instant::now() + StdDuration::from_secs(initial_refresh as u64);
    let mut last_reallocate: Option<tokio::time::Instant> = None;
    let mut pending_reallocation: Option<tokio::time::Instant> = None;
    if ready {
        loop {
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => break,
                incoming = input.next() => match incoming {
                    Some(Ok(Message::Ping(ping))) => if !matches!(tokio::time::timeout(StdDuration::from_secs(5), output.send(Message::Pong(ping))).await, Ok(Ok(()))) { break; },
                    Some(Ok(Message::Text(text))) => {
                        let Ok(update) = serde_json::from_str::<ControlReallocate>(&text) else { break; };
                        if update.kind != "reallocate" || last_reallocate.is_some_and(|at| at.elapsed() < StdDuration::from_secs(60)) { break; }
                        hello.endpoint = update.endpoint;
                        hello.auth.public_key = update.public_key;
                        if !valid_control_endpoint(&hello) || authorized_ip(&state, network, &hello.auth, true).await.as_ref().map(|(current, _)| current != &ip).unwrap_or(true) { break; }
                        let next = Uuid::new_v4();
                        let expires_at = (Utc::now()+Duration::seconds(CONTROL_LEASE_SECONDS)).min(authorization_expiry);
                        let metadata = json!({"device_id":hello.auth.device_id,"virtual_ip":ip,"public_key":hello.auth.public_key,"session_id":next,"provider":hello.provider,"endpoint":hello.endpoint.to_string(),"lease_expires_at":expires_at});
                        let others = {
                            let mut peers = state.virtual_lan_hub.controls.lock().await;
                            let Some(peer) = peers.get_mut(&(network, ip.clone())).filter(|p| p.connection == connection) else { break; };
                            peer.connection = next;
                            peer.metadata = metadata.clone();
                            peers.iter().filter(|((id, peer_ip), peer)| *id == network && peer_ip != &ip && control_peer_live(peer)).map(|(_, peer)| peer.metadata.clone()).collect::<Vec<_>>()
                        };
                        connection = next;
                        if !matches!(tokio::time::timeout(StdDuration::from_secs(5), output.send(Message::Text(json!({"type":"reallocated","virtual_ip":ip,"cidr":cidr,"session_id":connection,"lease_expires_at":expires_at,"peers":others}).to_string()))).await, Ok(Ok(()))) { break; }
                        control_broadcast(&state, network, &ip, json!({"type":"peer_online","peer":metadata})).await;
                        last_reallocate = Some(tokio::time::Instant::now());
                        pending_reallocation = None;
                        last_lease = tokio::time::Instant::now();
                    }
                    // Business binary and arbitrary text are prohibited.
                    _ => break,
                },
                outbound = rx.recv() => match outbound {
                    Some(mut frame) => {
                        // A reallocated snapshot may overtake previously queued metadata.
                        // Send only the current session and freshest lease for online events.
                        if let Message::Text(text) = &frame {
                            if let Ok(mut event) = serde_json::from_str::<Value>(text) {
                                if event["type"] == "peer_online" {
                                    let Some(peer_ip) = event["peer"]["virtual_ip"].as_str() else { continue; };
                                    let peers = state.virtual_lan_hub.controls.lock().await;
                                    let Some(peer) = peers.get(&(network, peer_ip.to_owned())).filter(|p| json!(p.connection) == event["peer"]["session_id"] && control_peer_live(p)) else { continue; };
                                    event["peer"] = peer.metadata.clone();
                                    frame = Message::Text(event.to_string());
                                }
                            }
                        }
                        if !matches!(tokio::time::timeout(StdDuration::from_secs(5), output.send(frame)).await, Ok(Ok(()))) { break; }
                    },
                    None => break,
                },
                _ = recheck.tick() => {
                    if pending_reallocation.is_some_and(|at| at.elapsed() > StdDuration::from_secs(30)) { break; }
                    if authorized_ip(&state, network, &hello.auth, false).await.as_ref().map(|(current, _)| current != &ip).unwrap_or(true) { break; }
                    if tokio::time::Instant::now() >= credentials_refresh_at {
                        let ttl = (authorization_expiry - Utc::now()).num_seconds().min(600);
                        if ttl < 1 { break; }
                        let Ok(credentials) = super::cloudflare_turn::issue(ttl).await else { break; };
                        if authorized_ip(&state, network, &hello.auth, false).await.is_none() || *cancel_rx.borrow() { break; }
                        let issued_expiry = credentials.expires_at;
                        let Ok(mut event) = serde_json::to_value(credentials) else { break; };
                        event["type"] = json!("turn_credentials");
                        if !matches!(tokio::time::timeout(StdDuration::from_secs(5), output.send(Message::Text(event.to_string()))).await, Ok(Ok(()))) { break; }
                        record_server_credential_expiry(&mut hello, issued_expiry);
                        credentials_refresh_at = tokio::time::Instant::now() + StdDuration::from_secs(300);
                        pending_reallocation = Some(tokio::time::Instant::now());
                    }
                    if last_lease.elapsed() >= StdDuration::from_secs(10) {
                        let expires_at = (Utc::now()+Duration::seconds(CONTROL_LEASE_SECONDS)).min(authorization_expiry);
                        let mut peers = state.virtual_lan_hub.controls.lock().await;
                        let Some(peer) = peers.get_mut(&(network, ip.clone())).filter(|p| p.connection == connection) else { break; };
                        peer.metadata["lease_expires_at"] = json!(expires_at);
                        let metadata = peer.metadata.clone();
                        drop(peers);
                        if !matches!(tokio::time::timeout(StdDuration::from_secs(5), output.send(Message::Text(json!({"type":"lease","session_id":connection,"lease_expires_at":expires_at}).to_string()))).await, Ok(Ok(()))) { break; }
                        control_broadcast(&state, network, &ip, json!({"type":"peer_online","peer":metadata})).await;
                        last_lease = tokio::time::Instant::now();
                    }
                }
            }
        }
    }
    let removed = {
        let mut peers = state.virtual_lan_hub.controls.lock().await;
        if peers
            .get(&(network, ip.clone()))
            .is_some_and(|p| p.connection == connection)
        {
            peers.remove(&(network, ip.clone()));
            true
        } else {
            false
        }
    };
    if removed {
        control_broadcast(
            &state,
            network,
            &ip,
            json!({"type":"peer_offline","virtual_ip":ip,"session_id":connection}),
        )
        .await;
    }
    let _ =
        tokio::time::timeout(StdDuration::from_secs(5), output.send(Message::Close(None))).await;
}

#[cfg(test)]
mod control_tests {
    use super::*;
    #[test]
    fn lan_accepts_current_and_retained_device_ids() {
        assert!(existing_device_id("012345678912"));
        assert!(existing_device_id("AX-legacy_1"));
        assert!(!existing_device_id("AX-../bad"));
        assert!(!existing_device_id("123"));
    }

    #[test]
    fn lan_duration_respects_server_clock_and_legacy_expiry() {
        let now = Utc::now();
        let mut request = CreateRequest {
            name: "临时局域网".into(),
            expires_at: Some(now + Duration::days(31)),
            duration_hours: Some(168),
            permanent: false,
        };
        assert_eq!(request.expiry(now).unwrap(), Some(now + Duration::days(7)));
        request.duration_hours = Some(720);
        assert_eq!(request.expiry(now).unwrap(), Some(now + Duration::days(30)));
        for hours in [Some(0), Some(721), None] {
            request.duration_hours = hours;
            assert!(request.expiry(now).is_err());
        }
        request.expires_at = Some(now + Duration::hours(1));
        assert_eq!(request.expiry(now).unwrap(), Some(now + Duration::hours(1)));
        request.permanent = true;
        assert!(request.expiry(now).is_err());
        request.expires_at = None;
        assert_eq!(request.expiry(now).unwrap(), None);
        request.duration_hours = Some(1);
        assert!(request.expiry(now).is_err());
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL DATABASE_URL"]
    async fn lan_device_deletion_integration() {
        let mut state = crate::tests::test_app_state();
        state.db = PgPool::connect(&std::env::var("DATABASE_URL").unwrap())
            .await
            .unwrap();
        let db = &state.db;
        sqlx::migrate::Migrator::new(std::path::Path::new("./migrations"))
            .await
            .unwrap()
            .run(db)
            .await
            .unwrap();
        let owner = Uuid::new_v4();
        let other = Uuid::new_v4();
        let id = format!("{:012}", owner.as_u128() % 1_000_000_000_000);
        let proof = opaque_token();
        for account in [owner, other] {
            sqlx::query::query("INSERT INTO accounts(id,email,password_hash,email_verified_at) VALUES ($1,$2,'test',now())")
                .bind(account).bind(format!("{account}@example.test")).execute(db).await.unwrap();
        }
        let mut headers = Vec::new();
        for account in [owner, owner, other] {
            let token = issue_session(&state, account).await.unwrap().access_token;
            let mut header = HeaderMap::new();
            header.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
            headers.push(header);
        }
        sqlx::query::query("INSERT INTO devices(id,install_proof_hash,owner_account_id,status) VALUES ($1,$2,$3,'active')")
            .bind(&id).bind(hash_secret(&proof).unwrap()).bind(owner).execute(db).await.unwrap();
        headers[0].insert("x-aixnn-device-id", id.parse().unwrap());
        headers[0].insert("x-aixnn-install-proof", proof.parse().unwrap());
        bind_device_session(State(state.clone()), headers[0].clone(), Path(id.clone()))
            .await
            .unwrap();
        let lan = create(
            State(state.clone()),
            headers[0].clone(),
            Json(CreateRequest {
                name: "中".repeat(80),
                duration_hours: Some(168),
                permanent: false,
                expires_at: None,
            }),
        )
        .await
        .unwrap()
        .0;
        let _ = join_device(
            State(state.clone()),
            headers[0].clone(),
            Path(lan.id),
            Json(JoinRequest {
                device_id: id.clone(),
            }),
        )
        .await
        .unwrap();
        sqlx::query::query("INSERT INTO device_presence(device_id,expires_at) VALUES($1,now()+interval '5 minutes')")
            .bind(&id).execute(db).await.unwrap();
        let grant = Uuid::new_v4();
        sqlx::query::query("INSERT INTO access_grants(id,issuer_account_id,subject_account_id,device_id,capabilities,expires_at) VALUES($1,$2,$3,$4,jsonb_build_array('ssh.terminal'::text),now()+interval '1 hour')")
            .bind(grant).bind(owner).bind(other).bind(&id).execute(db).await.unwrap();
        sqlx::query::query("INSERT INTO direct_ctun_sessions(id,access_grant_id,device_id,capability,nonce_hash,expires_at) VALUES($1,$2,$3,'ssh.terminal','test',now()+interval '5 minutes')")
            .bind(Uuid::new_v4()).bind(grant).bind(&id).execute(db).await.unwrap();
        assert!(matches!(
            delete_device(State(state.clone()), headers[2].clone(), Path(id.clone())).await,
            Err(ApiError::NotFound)
        ));
        delete_device(State(state.clone()), headers[1].clone(), Path(id.clone()))
            .await
            .unwrap();
        assert!(authenticated_account(db, &headers[0]).await.is_err());
        assert_eq!(authenticated_account(db, &headers[1]).await.unwrap(), owner);
        let gone: bool = sqlx::query_scalar::query_scalar("SELECT NOT EXISTS(SELECT FROM devices WHERE id=$1) AND NOT EXISTS(SELECT FROM virtual_lan_devices WHERE device_id=$1) AND NOT EXISTS(SELECT FROM device_presence WHERE device_id=$1) AND EXISTS(SELECT FROM audit_events WHERE device_id=$1 AND kind='device.deleted')")
            .bind(id).fetch_one(db).await.unwrap();
        assert!(gone);
    }

    #[test]
    fn endpoint_is_a_provider_scoped_unicast_address() {
        let make = |endpoint: &str, provider: &str| ControlHello {
            auth: TunnelHello {
                access_token: String::new(),
                device_id: String::new(),
                install_proof: String::new(),
                public_key: String::new(),
            },
            endpoint: endpoint.parse().unwrap(),
            provider: provider.into(),
            credentials_expires_at: None,
        };
        assert!(valid_control_endpoint(&make(
            "1.1.1.1:40000",
            "cloudflare_turn"
        )));
        for endpoint in [
            "0.0.0.0:40000",
            "127.0.0.1:40000",
            "224.0.0.1:40000",
            "10.0.0.1:40000",
            "100.96.0.1:40000",
            "203.0.113.1:40000",
            "255.255.255.255:40000",
            "1.1.1.1:0",
        ] {
            assert!(!valid_control_endpoint(&make(endpoint, "cloudflare_turn")));
        }
        assert!(!valid_control_endpoint(&make("1.1.1.1:40000", "backend")));
    }
    #[test]
    fn repeated_renewal_uses_latest_server_expiry_after_initial_credentials_expire() {
        let start = Utc::now();
        let mut hello = ControlHello {
            auth: TunnelHello {
                access_token: String::new(),
                device_id: String::new(),
                install_proof: String::new(),
                public_key: String::new(),
            },
            provider: super::super::cloudflare_turn::PROVIDER.into(),
            endpoint: "1.1.1.1:40000".parse().unwrap(),
            credentials_expires_at: Some(start + Duration::seconds(600)),
        };
        assert!(!valid_control_endpoint_at(
            &hello,
            start + Duration::seconds(601)
        ));
        // The first issued renewal at t=300 remains valid after the original TTL.
        record_server_credential_expiry(&mut hello, start + Duration::seconds(900));
        assert!(valid_control_endpoint_at(
            &hello,
            start + Duration::seconds(601)
        ));
        assert!(!valid_control_endpoint_at(
            &hello,
            start + Duration::seconds(901)
        ));
        // A second renewal must also replace the deadline, rather than retaining
        // either the initial hello deadline or the first renewed deadline.
        record_server_credential_expiry(&mut hello, start + Duration::seconds(1200));
        assert!(valid_control_endpoint_at(
            &hello,
            start + Duration::seconds(901)
        ));
        assert!(!valid_control_endpoint_at(
            &hello,
            start + Duration::seconds(1200)
        ));
    }
    #[test]
    fn snapshots_exclude_cancelled_or_expired_peers() {
        let (tx, _) = mpsc::channel(1);
        let (cancel, _) = watch::channel(false);
        let mut peer = ControlPeer {
            connection: Uuid::new_v4(),
            tx,
            cancel,
            metadata: json!({"lease_expires_at": Utc::now()+Duration::seconds(30)}),
        };
        assert!(control_peer_live(&peer));
        peer.metadata["lease_expires_at"] = json!(Utc::now() - Duration::seconds(1));
        assert!(!control_peer_live(&peer));
        peer.metadata["lease_expires_at"] = json!(Utc::now() + Duration::seconds(30));
        peer.cancel.send_replace(true);
        assert!(!control_peer_live(&peer));
    }
    #[tokio::test]
    async fn revocation_cancels_control_peer_and_notifies_other_devices() {
        let hub = TunnelHub::default();
        let network = Uuid::new_v4();
        let session = Uuid::new_v4();
        let (tx, _) = mpsc::channel(2);
        let (cancel, cancelled) = watch::channel(false);
        hub.controls.lock().await.insert(
            (network, "100.96.0.1".into()),
            ControlPeer {
                connection: session,
                tx,
                cancel,
                metadata: json!({}),
            },
        );
        let (tx, mut other_rx) = mpsc::channel(2);
        let (cancel, _) = watch::channel(false);
        hub.controls.lock().await.insert(
            (network, "100.96.0.2".into()),
            ControlPeer {
                connection: Uuid::new_v4(),
                tx,
                cancel,
                metadata: json!({}),
            },
        );
        hub.kick(network, "100.96.0.1").await;
        assert!(*cancelled.borrow());
        let Message::Text(event) = other_rx.recv().await.unwrap() else {
            panic!("metadata required")
        };
        let event: Value = serde_json::from_str(&event).unwrap();
        assert_eq!(event["session_id"], json!(session));
        assert_eq!(event["type"], "peer_offline");
        assert!(hub.inner.lock().await.is_empty());
        hub.kick_network(network).await;
        assert!(hub.controls.lock().await.is_empty());
    }
}
