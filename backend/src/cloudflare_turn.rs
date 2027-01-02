//! Cloudflare is a replaceable credential provider, never a backend packet relay.
use super::*;

pub(super) const PROVIDER: &str = "cloudflare_turn";

/// Validate only the selected provider; errors name variables, never their values.
pub(super) fn validate_config<F>(value: &F) -> Result<(), &'static str>
where
    F: Fn(&str) -> Option<String>,
{
    match value("AIXNN_VIRTUAL_LAN_PROVIDER").as_deref() {
        None | Some("legacy_wss") => return Ok(()),
        Some(PROVIDER) => {}
        _ => return Err("AIXNN_VIRTUAL_LAN_PROVIDER must be cloudflare_turn or legacy_wss"),
    }
    let key_id = value("CLOUDFLARE_TURN_KEY_ID").ok_or("CLOUDFLARE_TURN_KEY_ID is required")?;
    if key_id.is_empty()
        || key_id.len() > 128
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("CLOUDFLARE_TURN_KEY_ID must be a valid identifier");
    }
    let token = value("CLOUDFLARE_TURN_KEY_API_TOKEN")
        .ok_or("CLOUDFLARE_TURN_KEY_API_TOKEN is required")?;
    if token.trim().is_empty()
        || reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")).is_err()
    {
        return Err("CLOUDFLARE_TURN_KEY_API_TOKEN must be a nonempty valid bearer token");
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
pub(super) struct IceServer {
    urls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential: Option<String>,
}
#[derive(Deserialize)]
struct CloudflareResponse {
    #[serde(rename = "iceServers")]
    ice_servers: Vec<IceServer>,
}
#[derive(Serialize)]
pub(super) struct Credentials {
    provider: &'static str,
    ice_servers: Vec<IceServer>,
    pub(super) expires_at: DateTime<Utc>,
}

pub(super) async fn issue(ttl: i64) -> ApiResult<Credentials> {
    let key_id = std::env::var("CLOUDFLARE_TURN_KEY_ID")
        .map_err(|_| ApiError::ServiceUnavailable("TURN provider is not configured"))?;
    let secret = std::env::var("CLOUDFLARE_TURN_KEY_API_TOKEN")
        .map_err(|_| ApiError::ServiceUnavailable("TURN provider is not configured"))?;
    if key_id.is_empty()
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || secret.trim().is_empty()
    {
        return Err(ApiError::ServiceUnavailable(
            "TURN provider is not configured",
        ));
    }
    // Record before the request: advertised expiry must never overstate TTL.
    let expires_at = Utc::now() + Duration::seconds(ttl);
    let client = reqwest::Client::builder()
        .user_agent(concat!("aixnn-control-plane/", env!("CARGO_PKG_VERSION")))
        .timeout(StdDuration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| ApiError::ServiceUnavailable("TURN provider is unavailable"))?;
    let response = client.post(format!("https://rtc.live.cloudflare.com/v1/turn/keys/{key_id}/credentials/generate-ice-servers"))
        .bearer_auth(secret).header(reqwest::header::ACCEPT, "application/json").json(&json!({"ttl": ttl})).send().await.map_err(|_| ApiError::ServiceUnavailable("TURN provider is unavailable"))?;
    if !response.status().is_success() {
        return Err(ApiError::ServiceUnavailable("TURN provider is unavailable"));
    }
    let body: CloudflareResponse = response
        .json()
        .await
        .map_err(|_| ApiError::ServiceUnavailable("TURN provider is unavailable"))?;
    if !body.ice_servers.iter().any(|s| {
        s.username.is_some()
            && s.credential.is_some()
            && s.urls
                .iter()
                .any(|u| u.starts_with("turn:") || u.starts_with("turns:"))
    }) {
        return Err(ApiError::ServiceUnavailable("TURN provider is unavailable"));
    }
    Ok(Credentials {
        provider: PROVIDER,
        ice_servers: body.ice_servers,
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check(values: &[(&str, &str)]) -> Result<(), &'static str> {
        validate_config(&|key| {
            values
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| value.to_string())
        })
    }
    #[test]
    fn selected_provider_requires_credentials_and_rejects_unknown_provider() {
        assert!(check(&[]).is_ok());
        assert!(check(&[("AIXNN_VIRTUAL_LAN_PROVIDER", "legacy_wss")]).is_ok());
        assert!(check(&[("AIXNN_VIRTUAL_LAN_PROVIDER", "unknown")])
            .unwrap_err()
            .contains("AIXNN_VIRTUAL_LAN_PROVIDER"));
        assert!(check(&[("AIXNN_VIRTUAL_LAN_PROVIDER", PROVIDER)])
            .unwrap_err()
            .contains("CLOUDFLARE_TURN_KEY_ID"));
        let base = [
            ("AIXNN_VIRTUAL_LAN_PROVIDER", PROVIDER),
            ("CLOUDFLARE_TURN_KEY_ID", "test_key-1"),
        ];
        assert!(check(&base)
            .unwrap_err()
            .contains("CLOUDFLARE_TURN_KEY_API_TOKEN"));
        let mut values = base.to_vec();
        values.push(("CLOUDFLARE_TURN_KEY_API_TOKEN", "test-token"));
        assert!(check(&values).is_ok());
        values[1].1 = "invalid/key";
        assert!(check(&values)
            .unwrap_err()
            .contains("CLOUDFLARE_TURN_KEY_ID"));
        values[1].1 = "test_key-1";
        for token in ["", "  ", "invalid\nheader"] {
            values[2].1 = token;
            let error = check(&values).unwrap_err();
            assert!(error.contains("CLOUDFLARE_TURN_KEY_API_TOKEN"));
            assert!(!error.contains("invalid\nheader"));
        }
    }

    /// Opt-in test: scoped TURN secrets are injected by the caller, never loaded
    /// from .env or printed. Issued credentials are revoked before assertions.
    #[tokio::test]
    #[ignore = "requires scoped Cloudflare TURN credentials in process environment"]
    async fn cf_turn_issuer_live() {
        let before = Utc::now();
        let credentials = issue(180)
            .await
            .expect("live TURN credential issuance failed");
        let after = Utc::now();
        let valid_provider = credentials.provider == PROVIDER;
        // issue() records its clock between these two observations.
        let valid_expiry = credentials.expires_at > after
            && credentials.expires_at >= before + Duration::seconds(180)
            && credentials.expires_at <= after + Duration::seconds(180);
        let valid_ice = credentials.ice_servers.iter().any(|server| {
            server
                .username
                .as_ref()
                .is_some_and(|value| !value.is_empty())
                && server
                    .credential
                    .as_ref()
                    .is_some_and(|value| !value.is_empty())
                && server
                    .urls
                    .iter()
                    .any(|url| url.starts_with("turn:") || url.starts_with("turns:"))
        });
        let usernames: std::collections::HashSet<_> = credentials
            .ice_servers
            .iter()
            .filter_map(|server| server.username.as_deref())
            .collect();
        let key_id =
            std::env::var("CLOUDFLARE_TURN_KEY_ID").expect("CLOUDFLARE_TURN_KEY_ID is required");
        let secret = std::env::var("CLOUDFLARE_TURN_KEY_API_TOKEN")
            .expect("CLOUDFLARE_TURN_KEY_API_TOKEN is required");
        let client = reqwest::Client::builder()
            .user_agent(concat!("aixnn-control-plane/", env!("CARGO_PKG_VERSION")))
            .timeout(StdDuration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| panic!("TURN revocation client initialization failed"));
        let mut cleanup_ok = true;
        for username in usernames {
            let mut url = reqwest::Url::parse("https://rtc.live.cloudflare.com/").unwrap();
            url.path_segments_mut().unwrap().extend([
                "v1",
                "turn",
                "keys",
                &key_id,
                "credentials",
                username,
                "revoke",
            ]);
            // Do not expose reqwest errors: they can contain a credential URL.
            let response = client
                .post(url)
                .bearer_auth(&secret)
                .header(reqwest::header::ACCEPT, "application/json")
                .send()
                .await;
            cleanup_ok &= response.is_ok_and(|value| value.status() == StatusCode::NO_CONTENT);
        }
        assert!(cleanup_ok, "live TURN credential revocation failed");
        assert!(valid_provider, "unexpected TURN provider");
        assert!(
            valid_expiry,
            "TURN credential expiration is outside requested TTL"
        );
        assert!(valid_ice, "TURN ICE servers lack usable relay credentials");
    }
}
