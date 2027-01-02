//! Account-owned opaque relays. Enrollment and liveness use separate bearer
//! tokens, neither of which grants account access or other relay credentials.
use super::*;

const DEFAULT_PERSONAL_NAME: &str = "个人中继";
const DEFAULT_PERSONAL_PORT: u16 = 8443;

#[derive(Deserialize, Default)]
pub(super) struct Create {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    ip: Option<std::net::Ipv4Addr>,
    #[serde(default)]
    port: Option<std::num::NonZeroU16>,
}

fn validate_label(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 80 || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn parse_personal_address(raw: &str) -> (Option<std::net::Ipv4Addr>, u16) {
    let Some((host, port_str)) = raw.rsplit_once(':') else {
        return (None, DEFAULT_PERSONAL_PORT);
    };
    let port = port_str.parse::<u16>().unwrap_or(DEFAULT_PERSONAL_PORT);
    let ip = if host == "pending" {
        None
    } else {
        host.parse::<std::net::Ipv4Addr>().ok()
    };
    (ip, port)
}

fn public(ip: std::net::Ipv4Addr) -> bool {
    is_public_endpoint_candidate((ip, 19443).into())
        && !ip.is_documentation()
        && !matches!(
            ip.octets(),
            [0 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [192, 0, 0, _]
                | [192, 88, 99, _]
                | [198, 18 | 19, ..]
        )
}

fn registration_key(state: &AppState, id: Uuid, key_ref: &str) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(&state.personal_relay_secret).expect("HMAC key");
    mac.update(id.as_bytes());
    mac.update(key_ref.as_bytes());
    mac.finalize().into_bytes().into()
}

pub(super) fn node_key(state: &AppState, node: &Node) -> ApiResult<[u8; 32]> {
    if node.key_ref.starts_with("personal:") {
        return Ok(registration_key(state, node.id, &node.key_ref));
    }
    state
        .relay_registry
        .keys
        .get(&node.key_ref)
        .copied()
        .ok_or(ApiError::ServiceUnavailable("relay key is unavailable"))
}

pub(super) async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let owner = authenticated_account(&state.db, &headers).await?;
    let row: Option<(
        Uuid,
        String,
        String,
        bool,
        bool,
        bool,
        i64,
        Option<String>,
        Option<Value>,
        Option<i32>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<i32>,
    )> = sqlx::query_as::query_as(
        "SELECT id,name,personal_address,enabled,heartbeat_hash IS NOT NULL,
         COALESCE(reachable_until>now(),false),
         (SELECT count(*) FROM device_endpoint_advertisements WHERE relay_node_id=n.id AND expires_at>now()),
         split_part(wss_url,'/pinned/',2), personal_environment, personal_latency_ms,
         wss_url, cf_hostname, cf_dns_record_id, cf_public_port
         FROM relay_servers n WHERE personal_owner=$1",
    )
    .bind(owner)
    .fetch_optional(&state.db)
    .await
    .map_err(sql_error)?;
    Ok(Json(
        row.map(
            |(
                id,
                name,
                address,
                enabled,
                installed,
                online,
                devices,
                certificate,
                environment,
                latency_ms,
                wss_url,
                cf_hostname,
                cf_dns_record_id,
                cf_public_port,
            )| {
                let certificate = certificate.filter(|c| !c.is_empty());
                let (ip, port) = parse_personal_address(&address);
                let orca_endpoint = wss_url
                    .as_deref()
                    .and_then(|url| derive_relay_ws_url(url, "/ws/orca"));
                json!({
                    "id": id,
                    "name": name,
                    "address": address,
                    "ip": ip.map(|v4| v4.to_string()),
                    "port": port,
                    "enabled": enabled,
                    "installed": installed,
                    "online": online,
                    "devices": devices,
                    "certificate": certificate,
                    "environment": environment,
                    "latency_ms": latency_ms,
                    "orca_endpoint": orca_endpoint,
                    "cloudflare_tls": cf_dns_record_id.is_some(),
                    "hostname": cf_hostname,
                    "public_port": cf_public_port,
                })
            },
        )
        .unwrap_or(Value::Null),
    ))
}

pub(super) async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Json<Value>> {
    let owner = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, owner).await?;
    // Allow zero-form creation (empty body, JSON null, or `{}`) so the user can
    // copy the install command immediately and auto-detect IP/hostname on enrollment.
    let trimmed = std::str::from_utf8(&body)
        .map_err(|_| ApiError::BadRequest("invalid JSON body"))?
        .trim();
    let input: Create = if trimmed.is_empty() || trimmed == "null" {
        Create::default()
    } else {
        serde_json::from_str(trimmed)
            .map_err(|_| ApiError::BadRequest("invalid personal relay input"))?
    };
    let name = match input.name {
        Some(raw) if !raw.trim().is_empty() => {
            validate_label(&raw).ok_or(ApiError::BadRequest("invalid personal relay name"))?
        }
        _ => DEFAULT_PERSONAL_NAME.to_owned(),
    };
    if let Some(ip) = input.ip {
        if !public(ip) {
            return Err(ApiError::BadRequest("expected a public IPv4 address"));
        }
    }
    let id = Uuid::new_v4();
    let code = opaque_token();
    // Default to 8443, a native Cloudflare HTTPS port requiring no Origin Rule.
    let port = input.port.map_or(DEFAULT_PERSONAL_PORT, |p| p.get());
    let personal_address = match input.ip {
        Some(ip) => format!("{ip}:{port}"),
        None => format!("pending:{port}"),
    };
    sqlx::query::query("INSERT INTO relay_servers(id,name,region,udp_address,priority,enabled,key_ref,personal_owner,personal_address,enrollment_hash,enrollment_until)
      VALUES($1,$2,'personal',$3,0,true,$3,$4,$5,$6,now()+interval '10 minutes')")
        .bind(id).bind(&name).bind(format!("personal:{id}")).bind(owner).bind(&personal_address)
        .bind(token_hash(&code)).execute(&state.db).await.map_err(sql_error)?;
    Ok(Json(json!({"id":id,"code":code,"name":name,"port":port})))
}

#[derive(Deserialize)]
pub(super) struct UpdateInput {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    ip: Option<std::net::Ipv4Addr>,
    #[serde(default)]
    port: Option<std::num::NonZeroU16>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Action {
    Enable,
    Disable,
    Reissue,
    ChangePort(std::num::NonZeroU16),
    Update(UpdateInput),
    Remove,
}

pub(super) async fn change(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(action): Json<Action>,
) -> ApiResult<Json<Value>> {
    let owner = authenticated_account(&state.db, &headers).await?;
    let mut tx = state.db.begin().await.map_err(sql_error)?;
    let row: Option<(String, String, bool, Option<String>, Option<String>)> =
        sqlx::query_as::query_as(
            "SELECT name, personal_address, heartbeat_hash IS NOT NULL, cf_dns_record_id, cf_origin_rule_id
             FROM relay_servers WHERE id=$1 AND personal_owner=$2 FOR UPDATE",
        )
        .bind(id)
        .bind(owner)
        .fetch_optional(&mut *tx)
        .await
        .map_err(sql_error)?;
    let (current_name, current_address, installed, cf_dns_record_id, cf_origin_rule_id) =
        row.ok_or(ApiError::NotFound)?;
    let (current_ip, current_port) = parse_personal_address(&current_address);
    let mut cleanup_dns = false;
    let mut cleanup_rule_only = false;
    let mut sync_dns_target: Option<(std::net::Ipv4Addr, u16)> = None;
    let mut result = json!({"id":id});
    match action {
        Action::Reissue => {
            if installed {
                return Err(ApiError::Conflict);
            }
            let code = opaque_token();
            sqlx::query::query("UPDATE relay_servers SET enrollment_hash=$2,enrollment_until=now()+interval '10 minutes' WHERE id=$1")
                .bind(id).bind(token_hash(&code)).execute(&mut *tx).await.map_err(sql_error)?;
            result["code"] = json!(code);
        }
        Action::Update(input) => {
            let next_name = match input.name {
                Some(raw) => validate_label(&raw)
                    .ok_or(ApiError::BadRequest("invalid personal relay name"))?,
                None => current_name.clone(),
            };
            if let Some(ip) = input.ip {
                if !public(ip) {
                    return Err(ApiError::BadRequest("expected a public IPv4 address"));
                }
            }
            let next_ip = input.ip.or(current_ip);
            let next_port = input.port.map_or(current_port, |p| p.get());
            let next_address = match next_ip {
                Some(ip) => format!("{ip}:{next_port}"),
                None => format!("pending:{next_port}"),
            };
            if next_port != current_port {
                // Changing port requires rotating relay credentials and re-running the installer.
                sqlx::query::query("UPDATE device_endpoint_advertisements SET relay_node_id=NULL,relay_route=NULL,relay_candidate=NULL WHERE relay_node_id=$1")
                    .bind(id).execute(&mut *tx).await.map_err(sql_error)?;
                sqlx::query::query("DELETE FROM relay_assignments WHERE relay_node_id=$1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(sql_error)?;
                let next_key = Uuid::new_v4();
                let code = opaque_token();
                cleanup_rule_only = cf_origin_rule_id.is_some();
                sqlx::query::query(
                    "UPDATE relay_servers SET name=$2, key_ref=$3, udp_address=$3,
                     personal_address=$4, enrollment_hash=$5,
                     enrollment_until=now()+interval '10 minutes', heartbeat_hash=NULL,
                     probe_after=NULL, reachable_until=NULL, wss_url=NULL,
                     cf_origin_rule_id=NULL, cf_public_port=NULL,
                     personal_latency_ms=NULL, personal_environment=NULL WHERE id=$1",
                )
                .bind(id)
                .bind(&next_name)
                .bind(format!("personal:{next_key}"))
                .bind(&next_address)
                .bind(token_hash(&code))
                .execute(&mut *tx)
                .await
                .map_err(sql_error)?;
                result = json!({"id":id,"code":code,"name":next_name,"port":next_port});
            } else if next_address != current_address {
                // Updating only IP preserves credentials and refreshes Cloudflare DNS in place.
                if installed {
                    sqlx::query::query(
                        "UPDATE relay_servers SET name=$2, personal_address=$3, udp_address=$3 WHERE id=$1",
                    )
                    .bind(id)
                    .bind(&next_name)
                    .bind(&next_address)
                    .execute(&mut *tx)
                    .await
                    .map_err(sql_error)?;
                    if let Some(ipv4) = next_ip {
                        sync_dns_target = Some((ipv4, next_port));
                    }
                } else {
                    sqlx::query::query(
                        "UPDATE relay_servers SET name=$2, personal_address=$3 WHERE id=$1",
                    )
                    .bind(id)
                    .bind(&next_name)
                    .bind(&next_address)
                    .execute(&mut *tx)
                    .await
                    .map_err(sql_error)?;
                }
                result = json!({"id":id,"name":next_name,"address":next_address,"port":next_port});
            } else {
                sqlx::query::query("UPDATE relay_servers SET name=$2 WHERE id=$1")
                    .bind(id)
                    .bind(&next_name)
                    .execute(&mut *tx)
                    .await
                    .map_err(sql_error)?;
                result = json!({"id":id,"name":next_name,"address":next_address,"port":next_port});
            }
        }
        Action::Enable | Action::Disable | Action::Remove | Action::ChangePort(_) => {
            if !matches!(action, Action::Enable) {
                // Do not let the FK's SET NULL turn a private route into a legacy route.
                sqlx::query::query("UPDATE device_endpoint_advertisements SET relay_node_id=NULL,relay_route=NULL,relay_candidate=NULL WHERE relay_node_id=$1")
                    .bind(id).execute(&mut *tx).await.map_err(sql_error)?;
                sqlx::query::query("DELETE FROM relay_assignments WHERE relay_node_id=$1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(sql_error)?;
            }
            if let Action::ChangePort(port) = action {
                // Rotate registration credentials while keeping the DNS record ID for reuse.
                let next = Uuid::new_v4();
                let code = opaque_token();
                cleanup_rule_only = cf_origin_rule_id.is_some();
                sqlx::query::query(
                    "UPDATE relay_servers SET key_ref=$2, udp_address=$2,
                  personal_address=split_part(personal_address,':',1)||':'||$3, enrollment_hash=$4,
                  enrollment_until=now()+interval '10 minutes', heartbeat_hash=NULL,
                  probe_after=NULL, reachable_until=NULL, wss_url=NULL,
                  cf_origin_rule_id=NULL, cf_public_port=NULL,
                  personal_latency_ms=NULL, personal_environment=NULL WHERE id=$1",
                )
                .bind(id)
                .bind(format!("personal:{next}"))
                .bind(port.to_string())
                .bind(token_hash(&code))
                .execute(&mut *tx)
                .await
                .map_err(sql_error)?;
                result = json!({"id":id,"code":code});
            } else if matches!(action, Action::Remove) {
                // Revoke all issued Orca links tied to the deleted relay node.
                sqlx::query::query(
                    "UPDATE orca_links SET revoked_at=COALESCE(revoked_at, now())
                     WHERE relay_node_id=$1",
                )
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(sql_error)?;
                sqlx::query::query("DELETE FROM relay_servers WHERE id=$1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(sql_error)?;
                cleanup_dns = true;
            } else {
                sqlx::query::query("UPDATE relay_servers SET enabled=$2 WHERE id=$1")
                    .bind(id)
                    .bind(matches!(action, Action::Enable))
                    .execute(&mut *tx)
                    .await
                    .map_err(sql_error)?;
            }
        }
    }
    tx.commit().await.map_err(sql_error)?;
    if let Some(cf) = &state.cloudflare_dns {
        if cleanup_dns {
            cf.remove_personal_relay(id, cf_dns_record_id.as_deref(), cf_origin_rule_id.as_deref())
                .await;
        } else if cleanup_rule_only {
            cf.remove_personal_relay(id, Some(""), cf_origin_rule_id.as_deref())
                .await;
        } else if let Some((ipv4, port)) = sync_dns_target {
            if let Ok(route) = cf
                .ensure_personal_relay(
                    id,
                    ipv4,
                    port,
                    cf_dns_record_id.as_deref(),
                    cf_origin_rule_id.as_deref(),
                )
                .await
            {
                let _ = sqlx::query::query(
                    "UPDATE relay_servers
                     SET wss_url=$2, cf_hostname=$3, cf_dns_record_id=$4, cf_origin_rule_id=$5, cf_public_port=$6
                     WHERE id=$1",
                )
                .bind(id)
                .bind(&route.wss_url)
                .bind(&route.hostname)
                .bind(&route.dns_record_id)
                .bind(&route.origin_rule_id)
                .bind(i32::from(route.public_port))
                .execute(&state.db)
                .await;
            }
        }
    }
    Ok(Json(result))
}

#[derive(Deserialize)]
pub(super) struct Enrollment {
    id: Uuid,
    certificate: String,
    environment: Option<Environment>,
    #[serde(default)]
    ip: Option<std::net::Ipv4Addr>,
    #[serde(default)]
    hostname: Option<String>,
}

#[derive(Deserialize, serde::Serialize)]
struct Environment {
    os: String,
    release: String,
    arch: String,
}

impl Environment {
    fn valid(&self) -> bool {
        [&self.os, &self.release, &self.arch]
            .into_iter()
            .all(|value| {
                !value.is_empty() && value.len() <= 80 && !value.chars().any(char::is_control)
            })
    }
}

pub(super) async fn enroll(
    State(state): State<AppState>,
    peer: Option<Extension<axum::extract::ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(input): Json<Enrollment>,
) -> ApiResult<Json<Value>> {
    let code = bearer(&headers)?;
    let id = input.id;
    let pin = input.certificate;
    if !(128..=1800).contains(&pin.len()) || URL_SAFE_NO_PAD.decode(&pin).is_err() {
        return Err(ApiError::BadRequest("invalid relay certificate"));
    }
    let environment = input
        .environment
        .filter(Environment::valid)
        .map(|value| serde_json::to_value(value).expect("relay environment serializes"));
    let heartbeat = opaque_token();
    let url = format!("wss://urelay-{id}.tun.aixnn.com:");
    // Consume the single-use enrollment token inside a transaction so we can roll
    // back if a zero-form node cannot resolve a public IPv4 address.
    let mut tx = state.db.begin().await.map_err(sql_error)?;
    let row: Option<(String, String, String, Option<String>, Option<String>)> =
        sqlx::query_as::query_as(
            "UPDATE relay_servers SET enrollment_hash=NULL,enrollment_until=NULL,heartbeat_hash=$2,
             wss_url=$4 || split_part(personal_address,':',2) || '/v1/relay/ws/pinned/' || $5,
             personal_environment=$6, personal_latency_ms=NULL
             WHERE enrollment_hash=$1 AND enrollment_until>now() AND personal_owner IS NOT NULL AND id=$3
             RETURNING name,personal_address,key_ref,cf_dns_record_id,cf_origin_rule_id",
        )
        .bind(token_hash(code))
        .bind(token_hash(&heartbeat))
        .bind(id)
        .bind(url)
        .bind(&pin)
        .bind(environment)
        .fetch_optional(&mut *tx)
        .await
        .map_err(sql_error)?;
    let (current_name, mut address, key_ref, existing_record_id, existing_rule_id) =
        row.ok_or(ApiError::Unauthorized)?;

    if let Some(port_str) = address.strip_prefix("pending:") {
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|p| *p >= 1)
            .ok_or(ApiError::Internal)?;
        let peer_ip = signin_region::client_ip(peer.map(|Extension(c)| c.0), &headers).and_then(
            |ip| match ip {
                std::net::IpAddr::V4(v4) if public(v4) => Some(v4),
                _ => None,
            },
        );
        let detected_ip = peer_ip
            .or_else(|| input.ip.filter(|v4| public(*v4)))
            .ok_or(ApiError::BadRequest(
                "could not detect public IPv4 address; edit node IP in settings",
            ))?;
        address = format!("{detected_ip}:{port}");
        let next_name = if current_name == DEFAULT_PERSONAL_NAME {
            input
                .hostname
                .as_deref()
                .and_then(validate_label)
                .unwrap_or(current_name)
        } else {
            current_name
        };
        sqlx::query::query("UPDATE relay_servers SET personal_address=$2, name=$3 WHERE id=$1")
            .bind(id)
            .bind(&address)
            .bind(&next_name)
            .execute(&mut *tx)
            .await
            .map_err(sql_error)?;
    }
    tx.commit().await.map_err(sql_error)?;

    let parsed_addr = address
        .parse::<SocketAddr>()
        .map_err(|_| ApiError::Internal)?;
    let port = parsed_addr.port();

    // When Cloudflare DNS provisioning is configured, bind a proxied single-level
    // subdomain with trusted Universal SSL so official Orca mobile clients connect
    // without manual self-signed cert installation.
    if let (Some(cf), std::net::IpAddr::V4(ipv4)) = (&state.cloudflare_dns, parsed_addr.ip()) {
        if let Ok(route) = cf
            .ensure_personal_relay(
                id,
                ipv4,
                port,
                existing_record_id.as_deref(),
                existing_rule_id.as_deref(),
            )
            .await
        {
            let _ = sqlx::query::query(
                "UPDATE relay_servers
                 SET wss_url=$2, cf_hostname=$3, cf_dns_record_id=$4, cf_origin_rule_id=$5, cf_public_port=$6
                 WHERE id=$1 AND heartbeat_hash=$7",
            )
            .bind(id)
            .bind(&route.wss_url)
            .bind(&route.hostname)
            .bind(&route.dns_record_id)
            .bind(&route.origin_rule_id)
            .bind(i32::from(route.public_port))
            .bind(token_hash(&heartbeat))
            .execute(&state.db)
            .await;
        } else {
            tracing_message("personal relay Cloudflare DNS provisioning deferred to heartbeat");
        }
    }

    Ok(Json(json!({
        "registration": URL_SAFE_NO_PAD.encode(registration_key(&state, id, &key_ref)),
        "heartbeat": heartbeat,
        "port": port,
    })))
}

async fn load_revoked_orca_ids(db: &PgPool, node_id: Uuid) -> ApiResult<Vec<Uuid>> {
    let rows: Vec<(Uuid,)> = sqlx::query_as::query_as(
        "SELECT id FROM orca_links
         WHERE relay_node_id=$1 AND revoked_at IS NOT NULL
         AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(node_id)
    .fetch_all(db)
    .await
    .map_err(sql_error)?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

pub(super) async fn heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let token = bearer(&headers)?;
    let row: Option<(Uuid, String, String, Option<String>, Option<String>)> =
        sqlx::query_as::query_as(
            "UPDATE relay_servers SET probe_after=now()+interval '25 seconds'
             WHERE heartbeat_hash=$1 AND personal_owner IS NOT NULL
               AND (probe_after IS NULL OR probe_after<=now())
             RETURNING id,personal_address,key_ref,cf_dns_record_id,cf_origin_rule_id",
        )
        .bind(token_hash(token))
        .fetch_optional(&state.db)
        .await
        .map_err(sql_error)?;
    let (id, address, key_ref, cf_dns_record_id, cf_origin_rule_id) =
        row.ok_or(ApiError::Unauthorized)?;
    let (packet, ack) = build_probe_packet(
        &registration_key(&state, id, &key_ref),
        &Uuid::new_v4().to_string(),
    )
    .ok_or(ApiError::Internal)?;
    let probe = probe_udp_transport(&address, &packet, &ack, StdDuration::from_secs(3)).await;
    if probe.status != "ok" {
        return Err(ApiError::ServiceUnavailable("relay UDP port unreachable"));
    }
    sqlx::query::query("UPDATE relay_servers SET reachable_until=now()+interval '100 seconds',udp_address=personal_address,personal_latency_ms=$3 WHERE id=$1 AND heartbeat_hash=$2")
        .bind(id).bind(token_hash(token)).bind(probe.latency_ms.and_then(|ms| i32::try_from(ms).ok())).execute(&state.db).await.map_err(sql_error)?;

    // Upgrade previously deployed personal relays transparently on their next heartbeat.
    if cf_dns_record_id.is_none() {
        if let (Some(cf), Ok(parsed_addr)) =
            (&state.cloudflare_dns, address.parse::<SocketAddr>())
        {
            if let std::net::IpAddr::V4(ipv4) = parsed_addr.ip() {
                if public(ipv4) {
                    if let Ok(route) = cf
                        .ensure_personal_relay(
                            id,
                            ipv4,
                            parsed_addr.port(),
                            None,
                            cf_origin_rule_id.as_deref(),
                        )
                        .await
                    {
                        let _ = sqlx::query::query(
                            "UPDATE relay_servers
                             SET wss_url=$2, cf_hostname=$3, cf_dns_record_id=$4, cf_origin_rule_id=$5, cf_public_port=$6
                             WHERE id=$1 AND heartbeat_hash=$7",
                        )
                        .bind(id)
                        .bind(&route.wss_url)
                        .bind(&route.hostname)
                        .bind(&route.dns_record_id)
                        .bind(&route.origin_rule_id)
                        .bind(i32::from(route.public_port))
                        .bind(token_hash(token))
                        .execute(&state.db)
                        .await;
                    }
                }
            }
        }
    }

    let revoked_orca_ids = load_revoked_orca_ids(&state.db, id).await?;
    Ok(Json(json!({
        "online": true,
        "revoked_orca_ids": revoked_orca_ids,
    })))
}

/// Authenticated pull endpoint used by standalone personal relays to sync
/// manually revoked Orca link IDs quickly (outside the UDP heartbeat cadence).
pub(super) async fn orca_revocations(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let token = bearer(&headers)?;
    let row: Option<(Uuid,)> = sqlx::query_as::query_as(
        "SELECT id FROM relay_servers WHERE heartbeat_hash=$1 AND personal_owner IS NOT NULL",
    )
    .bind(token_hash(token))
    .fetch_optional(&state.db)
    .await
    .map_err(sql_error)?;
    let (id,) = row.ok_or(ApiError::Unauthorized)?;
    let revoked_orca_ids = load_revoked_orca_ids(&state.db, id).await?;
    Ok(Json(json!({ "revoked_orca_ids": revoked_orca_ids })))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_public_ipv4() {
        for invalid in [
            "127.0.0.1",
            "10.1.2.3",
            "100.100.1.1",
            "169.254.169.254",
            "0.1.2.3",
            "198.18.1.1",
            "240.1.2.3",
            "255.255.255.255",
        ] {
            assert!(!public(invalid.parse().unwrap()));
        }
        assert!(public("1.1.1.1".parse().unwrap()));
    }
}
