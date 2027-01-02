use crate::{
    audit_tx, authenticated_account, hash_secret, opaque_token, require_verified, signin_region,
    token_hash, verify_secret, ApiError, AppState,
};
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, FromRequest, Request, State},
    http::{header::CACHE_CONTROL, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Extension, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{row::Row, transaction::Transaction};
use sqlx_postgres::{PgPool, Postgres};
use std::net::{IpAddr, SocketAddr};
use uuid::Uuid;

const MAX_LABEL_BYTES: usize = 96;

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct EnrollmentErrorBody {
    code: &'static str,
}

/// Structured HTTP error type for device enrollment endpoints, keeping the
/// wire error codes stable after retiring the shared `agent_mesh` module.
#[derive(Debug)]
enum EnrollmentError {
    InvalidRequest,
    Unauthorized,
    Forbidden,
    // 保留该变体以维持设备注册端点的 `409 / "conflict"` 协议错误映射稳定性。
    #[allow(dead_code)]
    Conflict,
    DuplicatePublicKey,
    PayloadTooLarge,
    RateLimited,
    Internal,
}

impl IntoResponse for EnrollmentError {
    fn into_response(self) -> Response {
        use StatusCode as Status;
        let (status, code) = match self {
            Self::InvalidRequest => (Status::BAD_REQUEST, "invalid_request"),
            Self::Unauthorized => (Status::UNAUTHORIZED, "unauthorized"),
            Self::Forbidden => (Status::FORBIDDEN, "forbidden"),
            Self::Conflict => (Status::CONFLICT, "conflict"),
            Self::DuplicatePublicKey => (Status::CONFLICT, "duplicate_public_key"),
            Self::PayloadTooLarge => (Status::PAYLOAD_TOO_LARGE, "payload_too_large"),
            Self::RateLimited => (Status::TOO_MANY_REQUESTS, "rate_limited"),
            Self::Internal => (Status::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        (status, Json(EnrollmentErrorBody { code })).into_response()
    }
}

impl From<sqlx::error::Error> for EnrollmentError {
    fn from(_: sqlx::error::Error) -> Self {
        Self::Internal
    }
}

impl From<ApiError> for EnrollmentError {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::Unauthorized => Self::Unauthorized,
            ApiError::Forbidden => Self::Forbidden,
            _ => Self::Internal,
        }
    }
}

fn body_error(status: StatusCode) -> EnrollmentError {
    if status == StatusCode::PAYLOAD_TOO_LARGE {
        EnrollmentError::PayloadTooLarge
    } else {
        EnrollmentError::InvalidRequest
    }
}

async fn json_request<T: DeserializeOwned>(
    request: Request,
    state: &AppState,
) -> Result<T, EnrollmentError> {
    Json::<T>::from_request(request, state)
        .await
        .map(|Json(value)| value)
        .map_err(|rejection| body_error(rejection.status()))
}

fn canonical_uuid(value: &str) -> Result<Uuid, EnrollmentError> {
    let parsed = Uuid::parse_str(value).map_err(|_| EnrollmentError::InvalidRequest)?;
    if parsed.to_string() != value {
        return Err(EnrollmentError::InvalidRequest);
    }
    Ok(parsed)
}

fn valid_label(label: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&label.len())
        && label.trim() == label
        && !label.chars().any(char::is_control)
}

fn fixed_base64<const LENGTH: usize>(value: &str) -> Result<[u8; LENGTH], EnrollmentError> {
    if value.len() != (LENGTH * 8).div_ceil(6) {
        return Err(EnrollmentError::Unauthorized);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| EnrollmentError::Unauthorized)?;
    bytes.try_into().map_err(|_| EnrollmentError::Unauthorized)
}

fn digest_bytes(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}

fn proof_message(fields: &[&[u8]]) -> Vec<u8> {
    let mut message = Vec::new();
    for field in fields {
        let length = u32::try_from(field.len()).expect("bounded enrollment proof field");
        message.extend_from_slice(&length.to_be_bytes());
        message.extend_from_slice(field);
    }
    message
}

fn verify_proof(public_key: &[u8], message: &[u8], signature: &str) -> Result<(), EnrollmentError> {
    let public_key = public_key
        .try_into()
        .map_err(|_| EnrollmentError::Unauthorized)?;
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| EnrollmentError::Unauthorized)?;
    let signature = Signature::from_bytes(&fixed_base64::<64>(signature)?);
    key.verify_strict(message, &signature)
        .map_err(|_| EnrollmentError::Unauthorized)
}

fn redemption_source(peer: Option<SocketAddr>, headers: &HeaderMap) -> String {
    signin_region::client_source_ip(peer, headers)
        .or_else(|| peer.map(|peer| peer.ip()))
        .map(|ip| ip.to_canonical().to_string())
        .unwrap_or_else(|| "unknown".into())
}

// Reuses auth_rate_limits with database-clock windows for device enrollment throttling.
async fn enrollment_rate_limit(
    db: &PgPool,
    scope: &str,
    subject: &str,
    limit: i32,
) -> Result<(), EnrollmentError> {
    sqlx::query::query(crate::AUTH_RATE_LIMIT_CLEANUP_SQL)
        .execute(db)
        .await?;
    let (attempts,): (i32,) = sqlx::query_as::query_as(
        "INSERT INTO auth_rate_limits(scope, subject_hash, window_started_at)
         VALUES ($1, $2, statement_timestamp())
         ON CONFLICT (scope, subject_hash) DO UPDATE SET
           attempts = CASE
             WHEN auth_rate_limits.window_started_at <= EXCLUDED.window_started_at - interval '5 minutes'
             THEN 1 ELSE LEAST(auth_rate_limits.attempts, $3) + 1 END,
           window_started_at = CASE
             WHEN auth_rate_limits.window_started_at <= EXCLUDED.window_started_at - interval '5 minutes'
             THEN EXCLUDED.window_started_at ELSE auth_rate_limits.window_started_at END
         RETURNING attempts",
    )
    .bind(scope)
    .bind(token_hash(subject))
    .bind(limit)
    .fetch_one(db)
    .await?;
    if attempts > limit {
        return Err(EnrollmentError::RateLimited);
    }
    Ok(())
}

pub(crate) const DEFAULT_ORIGIN: &str = "https://aixnn.com";
const PROOF_DOMAIN: &[u8] = b"aixnn-device-enroll-v1";
const CREATE_ACCOUNT_LIMIT: i32 = 5;
const CREATE_SOURCE_LIMIT: i32 = 10;
const CLAIM_SOURCE_LIMIT: i32 = 30;
const NO_STORE: [(axum::http::header::HeaderName, &str); 1] = [(CACHE_CONTROL, "no-store")];

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/device-enrollments", post(create_device_enrollment))
        .route(
            "/v1/device-enrollments/challenge",
            post(challenge_device_enrollment),
        )
        .route(
            "/v1/device-enrollments/redeem",
            post(redeem_device_enrollment),
        )
        .layer(DefaultBodyLimit::max(4096))
}

pub(crate) fn canonical_origin(
    value: &str,
    allow_loopback_http: bool,
) -> Result<String, &'static str> {
    const INVALID: &str = "AIXNN_DEVICE_ENROLLMENT_ORIGIN must be an HTTPS origin";
    let url = reqwest::Url::parse(value).map_err(|_| INVALID)?;
    let host = url.host_str().ok_or(INVALID)?;
    let loopback = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !(url.scheme() == "https" || allow_loopback_http && url.scheme() == "http" && loopback)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(INVALID);
    }
    Ok(url.origin().ascii_serialization())
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum EnrollmentFormFactor {
    LinuxHeadless,
    AndroidWireless,
}

impl EnrollmentFormFactor {
    fn as_str(self) -> &'static str {
        match self {
            Self::LinuxHeadless => "linux_headless",
            Self::AndroidWireless => "android_wireless",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {
    form_factor: EnrollmentFormFactor,
}

#[derive(Serialize)]
struct Created {
    enrollment_code: String,
    expires_at: DateTime<Utc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeRequest {
    enrollment_code: String,
    public_key_b64: String,
}

#[derive(Serialize)]
struct Challenge {
    challenge_id: Uuid,
    nonce: String,
    expires_at: DateTime<Utc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RedeemRequest {
    enrollment_code: String,
    challenge_id: String,
    public_key_b64: String,
    signature_b64: String,
    install_proof: String,
    display_alias: String,
    form_factor: EnrollmentFormFactor,
}

#[derive(Serialize)]
struct Redeemed {
    device_id: String,
    owner_account_id: Uuid,
    form_factor: EnrollmentFormFactor,
}

struct Enrollment {
    id: Uuid,
    account_id: Uuid,
    form_factor: String,
    device_id: Option<String>,
}

impl Enrollment {
    async fn lock(tx: &mut Transaction<'_, Postgres>, code: &str) -> Result<Self, EnrollmentError> {
        let id = enrollment_id(code)?;
        let row = sqlx::query::query(
            "SELECT account_id, form_factor, device_id FROM device_enrollments
             WHERE id=$1 AND code_hash=$2 FOR UPDATE",
        )
        .bind(id)
        .bind(digest_bytes(code.as_bytes()).as_slice())
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(EnrollmentError::Unauthorized)?;
        Ok(Self {
            id,
            account_id: row.try_get("account_id")?,
            form_factor: row.try_get("form_factor")?,
            device_id: row.try_get("device_id")?,
        })
    }

    async fn recovery_verifier(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        public_key: &[u8; 32],
    ) -> Result<Option<String>, EnrollmentError> {
        let Some(device_id) = &self.device_id else {
            return Ok(None);
        };
        let (verifier,): (String,) = sqlx::query_as::query_as(
            "SELECT install_proof_hash FROM devices
             WHERE id=$1 AND status='active' AND owner_account_id=$2
               AND form_factor=$3 AND receiver_public_key=$4 FOR UPDATE",
        )
        .bind(device_id)
        .bind(self.account_id)
        .bind(&self.form_factor)
        .bind(public_key.as_slice())
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(EnrollmentError::Unauthorized)?;
        Ok(Some(verifier))
    }
}

fn enrollment_id(code: &str) -> Result<Uuid, EnrollmentError> {
    let mut fields = code.split('.');
    match (fields.next(), fields.next(), fields.next(), fields.next()) {
        (Some("DN1"), Some(id), Some(secret), None) => {
            fixed_base64::<32>(secret)?;
            canonical_uuid(id).map_err(|_| EnrollmentError::Unauthorized)
        }
        _ => Err(EnrollmentError::Unauthorized),
    }
}

fn redeem_message(
    origin: &str,
    enrollment_id: Uuid,
    input: &RedeemRequest,
    nonce: &[u8],
    public_key: &[u8; 32],
) -> Vec<u8> {
    proof_message(&[
        PROOF_DOMAIN,
        origin.as_bytes(),
        enrollment_id.to_string().as_bytes(),
        input.challenge_id.as_bytes(),
        nonce,
        public_key,
        input.form_factor.as_str().as_bytes(),
        &digest_bytes(input.install_proof.as_bytes()),
    ])
}

async fn create_device_enrollment(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    request: Request,
) -> Result<impl IntoResponse, EnrollmentError> {
    let account_id = authenticated_account(&state.db, request.headers()).await?;
    require_verified(&state.db, account_id).await?;
    let source = redemption_source(peer.map(|peer| peer.0 .0), request.headers());
    enrollment_rate_limit(
        &state.db,
        "device-enrollment-create-source",
        &source,
        CREATE_SOURCE_LIMIT,
    )
    .await?;
    enrollment_rate_limit(
        &state.db,
        "device-enrollment-create-account",
        &account_id.to_string(),
        CREATE_ACCOUNT_LIMIT,
    )
    .await?;
    let input: CreateRequest = json_request(request, &state).await?;
    let id = Uuid::new_v4();
    let enrollment_code = format!("DN1.{id}.{}", opaque_token());

    let mut tx = state.db.begin().await?;
    sqlx::query::query(
        "WITH expired AS (
            SELECT id FROM device_enrollments WHERE expires_at <= statement_timestamp()
            ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
         ) DELETE FROM device_enrollments e USING expired WHERE e.id=expired.id",
    )
    .execute(&mut *tx)
    .await?;
    let (expires_at,): (DateTime<Utc>,) = sqlx::query_as::query_as(
        "INSERT INTO device_enrollments(id, account_id, form_factor, code_hash, created_at, expires_at)
         VALUES ($1,$2,$3,$4,statement_timestamp(),statement_timestamp()+interval '300 seconds')
         RETURNING expires_at",
    )
    .bind(id)
    .bind(account_id)
    .bind(input.form_factor.as_str())
    .bind(digest_bytes(enrollment_code.as_bytes()).as_slice())
    .fetch_one(&mut *tx)
    .await?;
    audit_tx(
        &mut tx,
        Some(account_id),
        None,
        "device.enrollment_code.created",
        json!({
            "form_factor": input.form_factor,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        NO_STORE,
        Json(Created {
            enrollment_code,
            expires_at,
        }),
    ))
}

async fn challenge_device_enrollment(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    request: Request,
) -> Result<impl IntoResponse, EnrollmentError> {
    let source = redemption_source(peer.map(|peer| peer.0 .0), request.headers());
    enrollment_rate_limit(
        &state.db,
        "device-enrollment-claim-source",
        &source,
        CLAIM_SOURCE_LIMIT,
    )
    .await?;
    let input: ChallengeRequest = json_request(request, &state).await?;
    let key = fixed_base64::<32>(&input.public_key_b64)?;
    let mut tx = state.db.begin().await?;
    let enrollment = Enrollment::lock(&mut tx, &input.enrollment_code).await?;
    enrollment.recovery_verifier(&mut tx, &key).await?;
    let challenge_id = Uuid::new_v4();
    let mut nonce = [0_u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let (expires_at,): (DateTime<Utc>,) = sqlx::query_as::query_as(
        "INSERT INTO device_enrollment_challenges(id, enrollment_id, public_key, nonce, expires_at)
         SELECT $1,id,$2,$3,expires_at FROM device_enrollments
         WHERE id=$4 AND expires_at > statement_timestamp() RETURNING expires_at",
    )
    .bind(challenge_id)
    .bind(key.as_slice())
    .bind(nonce.as_slice())
    .bind(enrollment.id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(EnrollmentError::Unauthorized)?;
    tx.commit().await?;
    Ok((
        NO_STORE,
        Json(Challenge {
            challenge_id,
            nonce: URL_SAFE_NO_PAD.encode(nonce),
            expires_at,
        }),
    ))
}

// Generate 12-digit numeric device IDs without a leading zero using unbiased rejection sampling.
fn random_twelve_digit_device_id() -> String {
    const RANGE: u64 = 900_000_000_000;
    const LIMIT: u64 = u64::MAX - (u64::MAX % RANGE);
    loop {
        let value = OsRng.next_u64();
        if value < LIMIT {
            return (100_000_000_000 + (value % RANGE)).to_string();
        }
    }
}

async fn redeem_device_enrollment(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    request: Request,
) -> Result<impl IntoResponse, EnrollmentError> {
    let source = redemption_source(peer.map(|peer| peer.0 .0), request.headers());
    enrollment_rate_limit(
        &state.db,
        "device-enrollment-claim-source",
        &source,
        CLAIM_SOURCE_LIMIT,
    )
    .await?;
    let input: RedeemRequest = json_request(request, &state).await?;
    if !valid_label(&input.display_alias) {
        return Err(EnrollmentError::InvalidRequest);
    }
    let challenge_id = canonical_uuid(&input.challenge_id)?;
    let key = fixed_base64::<32>(&input.public_key_b64)?;
    fixed_base64::<32>(&input.install_proof)?;
    let mut tx = state.db.begin().await?;
    let enrollment = Enrollment::lock(&mut tx, &input.enrollment_code).await?;
    if enrollment.form_factor != input.form_factor.as_str() {
        return Err(EnrollmentError::Unauthorized);
    }
    let (nonce,): (Vec<u8>,) = sqlx::query_as::query_as(
        "SELECT nonce FROM device_enrollment_challenges
         WHERE id=$1 AND enrollment_id=$2 AND public_key=$3
           AND consumed_at IS NULL AND expires_at > statement_timestamp()",
    )
    .bind(challenge_id)
    .bind(enrollment.id)
    .bind(key.as_slice())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(EnrollmentError::Unauthorized)?;
    verify_proof(
        &key,
        &redeem_message(
            &state.device_enrollment_origin,
            enrollment.id,
            &input,
            &nonce,
            &key,
        ),
        &input.signature_b64,
    )?;

    let verifier = enrollment.recovery_verifier(&mut tx, &key).await?;
    let proof = input.install_proof;
    let proof_hash = tokio::task::spawn_blocking(move || match verifier {
        Some(verifier) if verify_secret(&proof, &verifier) => Ok(None),
        Some(_) => Err(EnrollmentError::Unauthorized),
        None => hash_secret(&proof).map(Some).map_err(EnrollmentError::from),
    })
    .await
    .map_err(|_| EnrollmentError::Internal)??;

    // The code row serializes all its challenges. Recheck expiry after any
    // lock and password-hash wait. A successful first redemption invalidates
    // every previously issued challenge, including those for the same key.
    let consumed = sqlx::query::query(
        "UPDATE device_enrollment_challenges SET consumed_at=statement_timestamp()
         WHERE id=$1 AND consumed_at IS NULL AND expires_at > statement_timestamp()
           AND EXISTS(SELECT 1 FROM device_enrollments e WHERE e.id=enrollment_id
                      AND e.expires_at > statement_timestamp())",
    )
    .bind(challenge_id)
    .execute(&mut *tx)
    .await?;
    if consumed.rows_affected() != 1 {
        return Err(EnrollmentError::Unauthorized);
    }
    let (status, device_id) = match (enrollment.device_id, proof_hash) {
        (Some(id), None) => (StatusCode::OK, id),
        (None, Some(hash)) => {
            let id = random_twelve_digit_device_id();
            let inserted = sqlx::query::query(
                "INSERT INTO devices(id, install_proof_hash, display_name, owner_account_id,
                                     status, claimed_at, form_factor, receiver_public_key)
                 VALUES ($1,$2,$3,$4,'active',statement_timestamp(),$5,$6)
                 ON CONFLICT (receiver_public_key) DO NOTHING",
            )
            .bind(&id)
            .bind(hash)
            .bind(&input.display_alias)
            .bind(enrollment.account_id)
            .bind(&enrollment.form_factor)
            .bind(key.as_slice())
            .execute(&mut *tx)
            .await?;
            if inserted.rows_affected() != 1 {
                return Err(EnrollmentError::DuplicatePublicKey);
            }
            let redeemed = sqlx::query::query(
                "UPDATE device_enrollments SET redeemed_at=statement_timestamp(), device_id=$2
                 WHERE id=$1 AND redeemed_at IS NULL AND expires_at > statement_timestamp()",
            )
            .bind(enrollment.id)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
            if redeemed.rows_affected() != 1 {
                return Err(EnrollmentError::Unauthorized);
            }
            sqlx::query::query("DELETE FROM device_enrollment_challenges WHERE enrollment_id=$1")
                .bind(enrollment.id)
                .execute(&mut *tx)
                .await?;
            audit_tx(
                &mut tx,
                Some(enrollment.account_id),
                Some(&id),
                "device.enrolled",
                json!({
                    "form_factor": input.form_factor,
                }),
            )
            .await?;
            (StatusCode::CREATED, id)
        }
        _ => return Err(EnrollmentError::Internal),
    };
    tx.commit().await?;
    Ok((
        status,
        NO_STORE,
        Json(Redeemed {
            device_id,
            owner_account_id: enrollment.account_id,
            form_factor: input.form_factor,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn canonical_origin_is_trusted_configuration() {
        assert_eq!(
            canonical_origin("https://AIXNN.example:443/", false).unwrap(),
            "https://aixnn.example"
        );
        assert_eq!(
            canonical_origin("http://127.0.0.1:8999", true).unwrap(),
            "http://127.0.0.1:8999"
        );
        for invalid in [
            "http://127.0.0.1:8999",
            "https://host.test/api",
            "https://host.test/?x=1",
            "https://host.test/#fragment",
            "https://user:password@host.test",
        ] {
            assert!(canonical_origin(invalid, false).is_err());
        }
        assert!(canonical_origin("http://host.test", true).is_err());
    }

    #[test]
    fn shared_device_enrollment_signature_vector() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/device-enrollment.json")).unwrap();
        let input: RedeemRequest = serde_json::from_value(vector["request"].clone()).unwrap();
        let nonce = fixed_base64::<32>(vector["challenge"]["nonce"].as_str().unwrap()).unwrap();
        let decoded_key = fixed_base64::<32>(&input.public_key_b64).unwrap();
        let id = enrollment_id(&input.enrollment_code).unwrap();
        let message = redeem_message(
            vector["canonical_origin"].as_str().unwrap(),
            id,
            &input,
            &nonce,
            &decoded_key,
        );
        let hex: String = message.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, vector["message_hex"].as_str().unwrap());
        let mut seed = [0_u8; 32];
        for (byte, chars) in seed.iter_mut().zip(
            vector["seed_hex"]
                .as_str()
                .unwrap()
                .as_bytes()
                .chunks_exact(2),
        ) {
            *byte = u8::from_str_radix(std::str::from_utf8(chars).unwrap(), 16).unwrap();
        }
        let key = SigningKey::from_bytes(&seed);
        assert_eq!(key.verifying_key().as_bytes(), &decoded_key);
        assert_eq!(
            URL_SAFE_NO_PAD.encode(key.sign(&message).to_bytes()),
            input.signature_b64
        );
        verify_proof(&decoded_key, &message, &input.signature_b64).unwrap();
        let wrong_origin =
            redeem_message("https://wrong.example", id, &input, &nonce, &decoded_key);
        assert!(verify_proof(&decoded_key, &wrong_origin, &input.signature_b64).is_err());
        assert!(enrollment_id(&input.enrollment_code.replacen("DN1.", "MX1.", 1)).is_err());
    }

    #[test]
    fn random_twelve_digit_device_id_has_twelve_digits_without_leading_zero() {
        for _ in 0..64 {
            let id = random_twelve_digit_device_id();
            assert_eq!(id.len(), 12);
            assert!(id.bytes().all(|b| b.is_ascii_digit()));
            assert!(!id.starts_with('0'));
        }
    }
}
