//! OAuth 2.0 direct login endpoints for `aixnn-cli`:
//! - RFC 8628 Device Authorization Grant (`POST /v1/oauth/device/code`,
//!   `GET /v1/oauth/device/info`, `POST /v1/oauth/device/approve`) for headless/SSH servers.
//! - OAuth 2.0 Authorization Code + PKCE S256 (`POST /v1/oauth/authorize`) with
//!   strict loopback redirect URI validation for local CLI browser sign-in.
//! - Unified token exchange (`POST /v1/oauth/token`) returning standard Bearer
//!   account session tokens stored in `sessions`.

use crate::{
    audit, audit_tx, authenticated_account, opaque_token, rate_limit, require_verified,
    signin_region, token_hash, ApiError, ApiResult, AppState,
};
use sqlx::transaction::Transaction;
use sqlx_postgres::Postgres;
use axum::{
    extract::{ConnectInfo, Query, State},
    http::{header::CACHE_CONTROL, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Extension, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Duration, Utc};
use rand::{rngs::OsRng, Rng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use uuid::Uuid;

const ALLOWED_CLIENT_ID: &str = "aixnn-cli";
const DEFAULT_SCOPE: &str = "cli:full";
const ALLOWED_SCOPES: &[&str] = &["cli:full", "cli:serve", "cli:ssh", "cli:files"];
const DEVICE_CODE_TTL_SECONDS: i64 = 600;
const AUTH_CODE_TTL_SECONDS: i64 = 120;
const DEFAULT_POLL_INTERVAL_SECONDS: i32 = 5;
const NO_STORE: [(axum::http::header::HeaderName, &str); 1] = [(CACHE_CONTROL, "no-store")];

// Omit ambiguous characters (0/O/1/I) so headless users can transcribe user codes reliably.
const USER_CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/oauth/device/code", post(create_device_code))
        .route("/v1/oauth/device/info", get(device_code_info))
        .route("/v1/oauth/device/approve", post(approve_device_code))
        .route("/v1/oauth/authorize", post(authorize_pkce_code))
        .route("/v1/oauth/token", post(exchange_oauth_token))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceCodeRequest {
    client_id: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    client_name: Option<String>,
}

#[derive(Serialize)]
struct DeviceCodeResponse {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: String,
    expires_in: i64,
    interval: i32,
}

// Optional so unauthenticated route probes without query params fail with 401 before 400.
#[derive(Deserialize)]
struct DeviceInfoQuery {
    #[serde(default)]
    user_code: Option<String>,
}

#[derive(Serialize)]
struct DeviceInfoResponse {
    user_code: String,
    client_id: String,
    client_name: Option<String>,
    scope: String,
    status: String,
    expires_at: DateTime<Utc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceApproveRequest {
    user_code: String,
    decision: String,
}

#[derive(Serialize)]
struct DeviceApproveResponse {
    status: String,
    client_name: Option<String>,
    scope: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizeRequest {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    code_challenge_method: String,
    #[serde(default)]
    scope: Option<String>,
    state: String,
}

#[derive(Serialize)]
struct AuthorizeResponse {
    code: String,
    state: String,
    redirect_uri: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenExchangeRequest {
    grant_type: String,
    client_id: String,
    #[serde(default)]
    device_code: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
}

#[derive(Serialize)]
struct OAuthTokenSuccess {
    token_type: &'static str,
    access_token: String,
    account_id: Uuid,
    email: Option<String>,
    expires_at: DateTime<Utc>,
    expires_in: i64,
    scope: String,
}

#[derive(Serialize)]
struct OAuthErrorBody {
    error: &'static str,
    error_description: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    interval: Option<i32>,
}

fn oauth_error(
    error: &'static str,
    error_description: &'static str,
    interval: Option<i32>,
) -> axum::response::Response {
    (
        StatusCode::BAD_REQUEST,
        NO_STORE,
        Json(OAuthErrorBody {
            error,
            error_description,
            interval,
        }),
    )
        .into_response()
}

fn validate_client_id(client_id: &str) -> ApiResult<()> {
    if client_id == ALLOWED_CLIENT_ID {
        Ok(())
    } else {
        Err(ApiError::BadRequest("unsupported client_id"))
    }
}

fn validate_scope(scope: Option<&str>) -> ApiResult<String> {
    let raw = scope.map(str::trim).filter(|s| !s.is_empty());
    let value = raw.unwrap_or(DEFAULT_SCOPE);
    if value.len() > 128 {
        return Err(ApiError::BadRequest("invalid scope"));
    }
    for part in value.split_whitespace() {
        if !ALLOWED_SCOPES.contains(&part) {
            return Err(ApiError::BadRequest("invalid scope"));
        }
    }
    Ok(value.split_whitespace().collect::<Vec<_>>().join(" "))
}

fn sanitize_client_name(name: Option<&str>) -> ApiResult<Option<String>> {
    let Some(raw) = name.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.chars().count() > 120 || raw.chars().any(char::is_control) {
        return Err(ApiError::BadRequest("invalid client_name"));
    }
    Ok(Some(raw.to_owned()))
}

fn rate_limit_subject(peer: Option<Extension<ConnectInfo<SocketAddr>>>, headers: &HeaderMap) -> String {
    signin_region::client_ip(peer.map(|p| p.0 .0), headers)
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Formats an 8-character random string using `USER_CODE_ALPHABET` as `XXXX-XXXX`.
pub(crate) fn generate_user_code() -> String {
    let mut raw = [0u8; 8];
    for slot in &mut raw {
        let idx = OsRng.gen_range(0..USER_CODE_ALPHABET.len());
        *slot = USER_CODE_ALPHABET[idx];
    }
    let prefix = std::str::from_utf8(&raw[..4]).expect("ascii alphabet");
    let suffix = std::str::from_utf8(&raw[4..]).expect("ascii alphabet");
    format!("{prefix}-{suffix}")
}

/// Normalizes user input (spaces, lowercase, optional hyphen) into `XXXX-XXXX`.
pub(crate) fn normalize_user_code(input: &str) -> Result<String, &'static str> {
    let cleaned: String = input
        .trim()
        .chars()
        .filter(|ch| *ch != '-' && !ch.is_whitespace())
        .map(|ch| ch.to_ascii_uppercase())
        .collect();
    if cleaned.len() != 8
        || !cleaned
            .bytes()
            .all(|byte| USER_CODE_ALPHABET.contains(&byte))
    {
        return Err("invalid user_code");
    }
    Ok(format!("{}-{}", &cleaned[..4], &cleaned[4..]))
}

/// Enforces RFC 8252 loopback HTTP callback URIs (`http://127.0.0.1:<port>/callback`,
/// `http://localhost:<port>/callback`, or `http://[::1]:<port>/callback`) so authorization
/// codes cannot be redirected to remote origins or arbitrary paths.
pub(crate) fn validate_loopback_redirect_uri(raw: &str) -> Result<String, &'static str> {
    if raw.len() > 256 {
        return Err("invalid redirect_uri");
    }
    let parsed = reqwest::Url::parse(raw).map_err(|_| "invalid redirect_uri")?;
    if parsed.scheme() != "http"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/callback"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("invalid redirect_uri");
    }
    let Some(host) = parsed.host_str() else {
        return Err("invalid redirect_uri");
    };
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !is_loopback || parsed.port().is_none() {
        return Err("invalid redirect_uri");
    }
    Ok(parsed.to_string())
}

fn is_url_safe_token(value: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}

/// Computes `BASE64URL_NO_PAD(SHA256(verifier))` and compares in constant time
/// against the stored PKCE S256 `code_challenge`.
pub(crate) fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> bool {
    if !is_url_safe_token(verifier, 43, 128) || !is_url_safe_token(expected_challenge, 43, 128) {
        return false;
    }
    let digest = Sha256::digest(verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(digest);
    if computed.len() != expected_challenge.len() {
        return false;
    }
    // Constant-time equality check to avoid timing side channels on PKCE challenges.
    let mut diff = 0u8;
    for (a, b) in computed.bytes().zip(expected_challenge.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

async fn create_device_code(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(input): Json<DeviceCodeRequest>,
) -> ApiResult<impl IntoResponse> {
    validate_client_id(&input.client_id)?;
    let scope = validate_scope(input.scope.as_deref())?;
    let client_name = sanitize_client_name(input.client_name.as_deref())?;
    let subject = rate_limit_subject(peer, &headers);
    rate_limit(
        &state.db,
        "cli-oauth-device-code",
        &subject,
        30,
        Duration::minutes(15),
    )
    .await?;

    // Bounded cleanup of long-expired records prevents unbounded table growth under load.
    let _ = sqlx::query::query(
        "DELETE FROM cli_oauth_device_codes WHERE id IN ( \
         SELECT id FROM cli_oauth_device_codes WHERE expires_at < now() - interval '1 hour' LIMIT 256 \
         )",
    )
    .execute(&state.db)
    .await;

    let device_code = opaque_token();
    let device_hash = token_hash(&device_code);
    let expires_at = Utc::now() + Duration::seconds(DEVICE_CODE_TTL_SECONDS);

    // Retry rare user_code collisions cleanly against the UNIQUE index.
    let mut user_code = String::new();
    for attempt in 0..5 {
        let candidate = generate_user_code();
        let inserted = sqlx::query::query(
            "INSERT INTO cli_oauth_device_codes(id,client_id,device_code_hash,user_code,scope,client_name,status,interval_seconds,expires_at) \
             VALUES($1,$2,$3,$4,$5,$6,'pending',$7,$8)",
        )
        .bind(Uuid::new_v4())
        .bind(&input.client_id)
        .bind(&device_hash)
        .bind(&candidate)
        .bind(&scope)
        .bind(&client_name)
        .bind(DEFAULT_POLL_INTERVAL_SECONDS)
        .bind(expires_at)
        .execute(&state.db)
        .await;
        match inserted {
            Ok(_) => {
                user_code = candidate;
                break;
            }
            Err(_) if attempt < 4 => continue,
            Err(_) => return Err(ApiError::Internal),
        }
    }

    let origin = state.device_enrollment_origin.trim_end_matches('/');
    let verification_uri = format!("{origin}/cli-auth/");
    let verification_uri_complete = format!("{verification_uri}?user_code={user_code}");
    audit(
        &state.db,
        None,
        None,
        "oauth.device_code_created",
        json!({"client_id": input.client_id, "scope": scope}),
    )
    .await?;

    Ok((
        // RFC 8628 Section 3.2 specifies HTTP 200 OK for the device authorization response.
        StatusCode::OK,
        NO_STORE,
        Json(DeviceCodeResponse {
            device_code,
            user_code,
            verification_uri,
            verification_uri_complete,
            expires_in: DEVICE_CODE_TTL_SECONDS,
            interval: DEFAULT_POLL_INTERVAL_SECONDS,
        }),
    ))
}

async fn device_code_info(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<DeviceInfoQuery>,
) -> ApiResult<impl IntoResponse> {
    let account = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, account).await?;
    // Per-account rate limit prevents enumerating active 8-char user_codes.
    rate_limit(
        &state.db,
        "cli-oauth-device-lookup",
        &account.to_string(),
        30,
        Duration::minutes(15),
    )
    .await?;
    let raw_code = query
        .user_code
        .as_deref()
        .ok_or(ApiError::BadRequest("missing user_code"))?;
    let user_code = normalize_user_code(raw_code).map_err(ApiError::BadRequest)?;
    // Once resolved, only the approving/denying account may inspect the record.
    let row: Option<(String, Option<String>, String, String, DateTime<Utc>)> = sqlx::query_as::query_as(
        "SELECT client_id,client_name,scope,status,expires_at FROM cli_oauth_device_codes \
         WHERE user_code=$1 AND expires_at>now() AND (status='pending' OR account_id=$2)",
    )
    .bind(&user_code)
    .bind(account)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (client_id, client_name, scope, status, expires_at) = row.ok_or(ApiError::NotFound)?;
    Ok((
        StatusCode::OK,
        NO_STORE,
        Json(DeviceInfoResponse {
            user_code,
            client_id,
            client_name,
            scope,
            status,
            expires_at,
        }),
    ))
}

async fn approve_device_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<DeviceApproveRequest>,
) -> ApiResult<impl IntoResponse> {
    let account = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, account).await?;
    rate_limit(
        &state.db,
        "cli-oauth-device-approve",
        &account.to_string(),
        30,
        Duration::minutes(15),
    )
    .await?;
    let user_code = normalize_user_code(&input.user_code).map_err(ApiError::BadRequest)?;
    let next_status = match input.decision.as_str() {
        "approve" => "approved",
        "deny" => "denied",
        _ => return Err(ApiError::BadRequest("decision must be approve or deny")),
    };

    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    let updated: Option<(Option<String>, String)> = sqlx::query_as::query_as(
        "UPDATE cli_oauth_device_codes \
         SET status=$1, account_id=$2, approved_at=now() \
         WHERE user_code=$3 AND status='pending' AND expires_at>now() \
         RETURNING client_name, scope",
    )
    .bind(next_status)
    .bind(account)
    .bind(&user_code)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let (client_name, scope) = updated.ok_or(ApiError::Conflict)?;
    let event_kind = if next_status == "approved" {
        "oauth.device_approved"
    } else {
        "oauth.device_denied"
    };
    audit_tx(
        &mut tx,
        Some(account),
        None,
        event_kind,
        json!({"scope": scope, "client_name": client_name}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;

    Ok((
        StatusCode::OK,
        NO_STORE,
        Json(DeviceApproveResponse {
            status: next_status.to_owned(),
            client_name,
            scope,
        }),
    ))
}

async fn authorize_pkce_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<AuthorizeRequest>,
) -> ApiResult<impl IntoResponse> {
    let account = authenticated_account(&state.db, &headers).await?;
    require_verified(&state.db, account).await?;
    // Per-account rate limit bounds authorization-code issuance volume.
    rate_limit(
        &state.db,
        "cli-oauth-authorize",
        &account.to_string(),
        30,
        Duration::minutes(15),
    )
    .await?;
    validate_client_id(&input.client_id)?;
    let redirect_uri = validate_loopback_redirect_uri(&input.redirect_uri)
        .map_err(ApiError::BadRequest)?;
    if input.code_challenge_method != "S256" {
        return Err(ApiError::BadRequest("code_challenge_method must be S256"));
    }
    if input.code_challenge.len() != 43 || !is_url_safe_token(&input.code_challenge, 43, 43) {
        return Err(ApiError::BadRequest("invalid code_challenge"));
    }
    if !is_url_safe_token(&input.state, 8, 128) {
        return Err(ApiError::BadRequest("invalid state"));
    }
    let scope = validate_scope(input.scope.as_deref())?;

    // Bounded cleanup of stale PKCE codes keeps the table compact.
    let _ = sqlx::query::query(
        "DELETE FROM cli_oauth_auth_codes WHERE id IN ( \
         SELECT id FROM cli_oauth_auth_codes WHERE expires_at < now() - interval '1 hour' LIMIT 256 \
         )",
    )
    .execute(&state.db)
    .await;

    let code = opaque_token();
    let expires_at = Utc::now() + Duration::seconds(AUTH_CODE_TTL_SECONDS);
    let mut tx = state.db.begin().await.map_err(|_| ApiError::Internal)?;
    sqlx::query::query(
        "INSERT INTO cli_oauth_auth_codes(id,client_id,code_hash,account_id,redirect_uri,code_challenge,code_challenge_method,scope,expires_at) \
         VALUES($1,$2,$3,$4,$5,$6,'S256',$7,$8)",
    )
    .bind(Uuid::new_v4())
    .bind(&input.client_id)
    .bind(token_hash(&code))
    .bind(account)
    .bind(&redirect_uri)
    .bind(&input.code_challenge)
    .bind(&scope)
    .bind(expires_at)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    audit_tx(
        &mut tx,
        Some(account),
        None,
        "oauth.code_issued",
        json!({"client_id": input.client_id, "scope": scope}),
    )
    .await?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;

    Ok((
        StatusCode::OK,
        NO_STORE,
        Json(AuthorizeResponse {
            code,
            state: input.state,
            redirect_uri,
        }),
    ))
}

async fn exchange_oauth_token(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(input): Json<TokenExchangeRequest>,
) -> axum::response::Response {
    let subject = rate_limit_subject(peer, &headers);
    if rate_limit(
        &state.db,
        "cli-oauth-token",
        &subject,
        120,
        Duration::minutes(15),
    )
    .await
    .is_err()
    {
        return oauth_error(
            "slow_down",
            "Too many token requests; slow down polling.",
            Some(10),
        );
    }
    if validate_client_id(&input.client_id).is_err() {
        return oauth_error("invalid_client", "Unsupported OAuth client_id.", None);
    }

    match input.grant_type.as_str() {
        "urn:ietf:params:oauth:grant-type:device_code" => {
            exchange_device_code(&state, &input).await
        }
        "authorization_code" => exchange_authorization_code(&state, &input).await,
        _ => oauth_error("unsupported_grant_type", "Unsupported OAuth grant_type.", None),
    }
}

async fn exchange_device_code(
    state: &AppState,
    input: &TokenExchangeRequest,
) -> axum::response::Response {
    let Some(device_code) = input.device_code.as_deref().filter(|s| !s.is_empty()) else {
        return oauth_error("invalid_request", "Missing device_code.", None);
    };
    let Ok(mut tx) = state.db.begin().await else {
        return ApiError::Internal.into_response();
    };
    let row: Option<(
        Uuid,
        String,
        String,
        Option<Uuid>,
        i32,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
    )> = match sqlx::query_as::query_as(
        "SELECT id,status,scope,account_id,interval_seconds,last_polled_at,expires_at \
         FROM cli_oauth_device_codes \
         WHERE device_code_hash=$1 AND client_id=$2 FOR UPDATE",
    )
    .bind(token_hash(device_code))
    .bind(&input.client_id)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(row) => row,
        Err(_) => return ApiError::Internal.into_response(),
    };
    let Some((id, status, scope, account_id, interval_seconds, last_polled_at, expires_at)) = row
    else {
        return oauth_error("invalid_grant", "Device code is invalid.", None);
    };
    let now = Utc::now();
    if expires_at <= now {
        return oauth_error("expired_token", "Device code has expired.", None);
    }
    match status.as_str() {
        "denied" => oauth_error("access_denied", "Authorization was denied by user.", None),
        "consumed" => oauth_error("invalid_grant", "Device code has already been used.", None),
        "pending" => {
            // Enforce polling interval so tight polling backs off cleanly per RFC 8628.
            let too_fast = last_polled_at.is_some_and(|prev| {
                now - prev < Duration::seconds((interval_seconds - 1).max(1) as i64)
            });
            let next_interval = if too_fast {
                (interval_seconds + 2).min(15)
            } else {
                interval_seconds
            };
            if sqlx::query::query(
                "UPDATE cli_oauth_device_codes SET last_polled_at=now(), interval_seconds=$2 WHERE id=$1",
            )
            .bind(id)
            .bind(next_interval)
            .execute(&mut *tx)
            .await
            .is_err()
                || tx.commit().await.is_err()
            {
                return ApiError::Internal.into_response();
            }
            if too_fast {
                oauth_error(
                    "slow_down",
                    "Polling too frequently; increase interval.",
                    Some(next_interval),
                )
            } else {
                oauth_error(
                    "authorization_pending",
                    "Authorization is pending user approval.",
                    None,
                )
            }
        }
        "approved" => {
            let Some(account_id) = account_id else {
                return ApiError::Internal.into_response();
            };
            let consumed = sqlx::query::query(
                "UPDATE cli_oauth_device_codes SET status='consumed', consumed_at=now() \
                 WHERE id=$1 AND status='approved'",
            )
            .bind(id)
            .execute(&mut *tx)
            .await;
            if !matches!(consumed, Ok(res) if res.rows_affected() == 1) {
                return oauth_error("invalid_grant", "Device code is no longer valid.", None);
            }
            // Issue the session inside the same transaction so a transient DB failure
            // rolls back consumption rather than burning the user's approval.
            issue_oauth_session_in_tx(state, tx, account_id, scope, "device_code").await
        }
        _ => oauth_error("invalid_grant", "Device code is in an invalid state.", None),
    }
}

async fn exchange_authorization_code(
    state: &AppState,
    input: &TokenExchangeRequest,
) -> axum::response::Response {
    let Some(code) = input.code.as_deref().filter(|s| !s.is_empty()) else {
        return oauth_error("invalid_request", "Missing authorization code.", None);
    };
    let Some(redirect_uri) = input.redirect_uri.as_deref() else {
        return oauth_error("invalid_request", "Missing redirect_uri.", None);
    };
    let Ok(redirect_uri) = validate_loopback_redirect_uri(redirect_uri) else {
        return oauth_error("invalid_grant", "Invalid redirect_uri.", None);
    };
    let Some(code_verifier) = input.code_verifier.as_deref() else {
        return oauth_error("invalid_request", "Missing code_verifier.", None);
    };

    let Ok(mut tx) = state.db.begin().await else {
        return ApiError::Internal.into_response();
    };
    let row: Option<(Uuid, Uuid, String, String, DateTime<Utc>, Option<DateTime<Utc>>)> =
        match sqlx::query_as::query_as(
            "SELECT id,account_id,code_challenge,scope,expires_at,consumed_at \
             FROM cli_oauth_auth_codes \
             WHERE code_hash=$1 AND client_id=$2 AND redirect_uri=$3 FOR UPDATE",
        )
        .bind(token_hash(code))
        .bind(&input.client_id)
        .bind(&redirect_uri)
        .fetch_optional(&mut *tx)
        .await
        {
            Ok(row) => row,
            Err(_) => return ApiError::Internal.into_response(),
        };
    let Some((id, account_id, code_challenge, scope, expires_at, consumed_at)) = row else {
        return oauth_error("invalid_grant", "Authorization code is invalid.", None);
    };
    if consumed_at.is_some() || expires_at <= Utc::now() {
        return oauth_error("invalid_grant", "Authorization code is expired or used.", None);
    }
    if !verify_pkce_s256(code_verifier, &code_challenge) {
        return oauth_error("invalid_grant", "PKCE verification failed.", None);
    }
    let consumed = sqlx::query::query(
        "UPDATE cli_oauth_auth_codes SET consumed_at=now() WHERE id=$1 AND consumed_at IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await;
    if !matches!(consumed, Ok(res) if res.rows_affected() == 1) {
        return oauth_error("invalid_grant", "Authorization code was already consumed.", None);
    }
    issue_oauth_session_in_tx(state, tx, account_id, scope, "authorization_code").await
}

async fn issue_oauth_session_in_tx(
    state: &AppState,
    mut tx: Transaction<'_, Postgres>,
    account_id: Uuid,
    scope: String,
    grant_type: &'static str,
) -> axum::response::Response {
    let access_token = opaque_token();
    let expires_at = Utc::now() + state.session_ttl;
    if sqlx::query::query(
        "INSERT INTO sessions(token_hash,account_id,expires_at,trusted_client_id) VALUES($1,$2,$3,NULL)",
    )
    .bind(token_hash(&access_token))
    .bind(account_id)
    .bind(expires_at)
    .execute(&mut *tx)
    .await
    .is_err()
    {
        return ApiError::Internal.into_response();
    }
    if audit_tx(&mut tx, Some(account_id), None, "account.login", json!({}))
        .await
        .is_err()
        || audit_tx(
            &mut tx,
            Some(account_id),
            None,
            "oauth.token_issued",
            json!({"grant_type": grant_type, "scope": scope}),
        )
        .await
        .is_err()
    {
        return ApiError::Internal.into_response();
    }
    let email: Option<String> = sqlx::query_scalar::query_scalar("SELECT email FROM accounts WHERE id=$1")
        .bind(account_id)
        .fetch_optional(&mut *tx)
        .await
        .ok()
        .flatten();
    if tx.commit().await.is_err() {
        return ApiError::Internal.into_response();
    }
    let expires_in = (expires_at - Utc::now()).num_seconds().max(0);
    (
        StatusCode::OK,
        NO_STORE,
        Json(OAuthTokenSuccess {
            token_type: "Bearer",
            access_token,
            account_id,
            email,
            expires_at,
            expires_in,
            scope,
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_code_generation_uses_unambiguous_alphabet() {
        let code = generate_user_code();
        assert_eq!(code.len(), 9);
        assert_eq!(&code[4..5], "-");
        let normalized = normalize_user_code(&code.to_lowercase()).unwrap();
        assert_eq!(normalized, code);
        assert!(normalize_user_code("0000-1111").is_err());
        assert!(normalize_user_code("ABCD EFGH").is_ok());
    }

    #[test]
    fn loopback_redirect_uri_allows_only_loopback_http_callback() {
        assert_eq!(
            validate_loopback_redirect_uri("http://127.0.0.1:43123/callback").unwrap(),
            "http://127.0.0.1:43123/callback"
        );
        assert!(validate_loopback_redirect_uri("http://localhost:8080/callback").is_ok());
        assert!(validate_loopback_redirect_uri("http://[::1]:5555/callback").is_ok());

        // Reject remote origins, HTTPS, missing port, wrong path, and query/fragment smuggling.
        assert!(validate_loopback_redirect_uri("https://127.0.0.1:8080/callback").is_err());
        assert!(validate_loopback_redirect_uri("http://example.com:8080/callback").is_err());
        assert!(validate_loopback_redirect_uri("http://127.0.0.1/callback").is_err());
        assert!(validate_loopback_redirect_uri("http://127.0.0.1:8080/other").is_err());
        assert!(validate_loopback_redirect_uri("http://127.0.0.1:8080/callback?a=1").is_err());
        assert!(validate_loopback_redirect_uri("http://127.0.0.1:8080/callback#frag").is_err());
    }

    #[test]
    fn pkce_s256_verification_matches_rfc7636_and_rejects_mismatch() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert!(verify_pkce_s256(verifier, &challenge));
        assert!(!verify_pkce_s256(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl",
            &challenge
        ));
        assert!(!verify_pkce_s256("too-short", &challenge));
    }

    #[test]
    fn scope_client_id_and_client_name_validation_enforce_bounds() {
        assert!(validate_client_id("aixnn-cli").is_ok());
        assert!(validate_client_id("other-client").is_err());

        assert_eq!(validate_scope(None).unwrap(), "cli:full");
        assert_eq!(validate_scope(Some("  cli:ssh   cli:files ")).unwrap(), "cli:ssh cli:files");
        assert!(validate_scope(Some("cli:admin")).is_err());
        assert!(validate_scope(Some(&"cli:ssh ".repeat(30))).is_err());

        assert_eq!(sanitize_client_name(Some("  prod-host  ")).unwrap().as_deref(), Some("prod-host"));
        assert_eq!(sanitize_client_name(Some("   ")).unwrap(), None);
        assert!(sanitize_client_name(Some("bad\nname")).is_err());
        assert!(sanitize_client_name(Some(&"a".repeat(121))).is_err());
    }
}
