//! Versioned, metadata-only quick-network configuration.
//!
//! This DTO is intentionally not a transport credential.  It contains enough
//! information to render a safe setup summary, but never accepts endpoint
//! candidates, certificates, tokens, commands, or arbitrary socket targets.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const CURRENT_SCHEMA_VERSION: u16 = 1;
const MAX_CONFIG_BYTES: usize = 32 * 1024;
const MAX_CAPABILITIES: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CandidatePolicy {
    LocalPrivateIpv4,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TransportPolicy {
    DirectQuic,
    OpaqueRelay,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuickNetworkConfig {
    pub schema_version: u16,
    pub control_plane_origin: String,
    pub account_id: String,
    pub endpoint_id: String,
    pub endpoint_label: String,
    pub requested_capabilities: Vec<String>,
    pub requires_local_confirmation: bool,
    #[serde(default)]
    pub starts_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub max_uses: Option<u32>,
    pub candidate_policy: CandidatePolicy,
    pub transport_policy: TransportPolicy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct QuickNetworkConfigSummary {
    pub schema_version: u16,
    pub control_plane_origin: String,
    pub account_id: String,
    pub endpoint_id: String,
    pub endpoint_label: String,
    pub requested_capabilities: Vec<String>,
    pub requires_local_confirmation: bool,
    pub starts_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub max_uses: Option<u32>,
    pub candidate_policy: CandidatePolicy,
    pub transport_policy: TransportPolicy,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum QuickNetworkConfigError {
    #[error("configuration is too large")]
    TooLarge,
    #[error("configuration JSON is invalid")]
    InvalidJson,
    #[error("unsupported configuration schema version")]
    UnsupportedSchema,
    #[error("configuration contains an invalid field")]
    InvalidField,
    #[error("configuration contains duplicate capabilities")]
    DuplicateCapability,
    #[error("configuration has expired")]
    Expired,
    #[error("relay transport must be explicitly enabled")]
    RelayDisabled,
}

pub fn encode(config: &QuickNetworkConfig) -> Result<String, QuickNetworkConfigError> {
    validate(config, Utc::now())?;
    serde_json::to_string_pretty(config).map_err(|_| QuickNetworkConfigError::InvalidJson)
}

pub fn encode_toml(config: &QuickNetworkConfig) -> Result<String, QuickNetworkConfigError> {
    validate(config, Utc::now())?;
    toml::to_string_pretty(config).map_err(|_| QuickNetworkConfigError::InvalidJson)
}

pub fn decode(
    input: &str,
    now: DateTime<Utc>,
) -> Result<QuickNetworkConfig, QuickNetworkConfigError> {
    if input.len() > MAX_CONFIG_BYTES {
        return Err(QuickNetworkConfigError::TooLarge);
    }
    let config: QuickNetworkConfig =
        serde_json::from_str(input).map_err(|_| QuickNetworkConfigError::InvalidJson)?;
    validate(&config, now)?;
    Ok(config)
}

pub fn decode_toml(
    input: &str,
    now: DateTime<Utc>,
) -> Result<QuickNetworkConfig, QuickNetworkConfigError> {
    if input.len() > MAX_CONFIG_BYTES {
        return Err(QuickNetworkConfigError::TooLarge);
    }
    let config: QuickNetworkConfig =
        toml::from_str(input).map_err(|_| QuickNetworkConfigError::InvalidJson)?;
    validate(&config, now)?;
    Ok(config)
}

pub fn summary(config: &QuickNetworkConfig) -> QuickNetworkConfigSummary {
    QuickNetworkConfigSummary {
        schema_version: config.schema_version,
        control_plane_origin: config.control_plane_origin.clone(),
        account_id: config.account_id.clone(),
        endpoint_id: config.endpoint_id.clone(),
        endpoint_label: config.endpoint_label.clone(),
        requested_capabilities: config.requested_capabilities.clone(),
        requires_local_confirmation: config.requires_local_confirmation,
        starts_at: config.starts_at,
        expires_at: config.expires_at,
        max_uses: config.max_uses,
        candidate_policy: config.candidate_policy.clone(),
        transport_policy: config.transport_policy.clone(),
    }
}

fn validate(
    config: &QuickNetworkConfig,
    now: DateTime<Utc>,
) -> Result<(), QuickNetworkConfigError> {
    if config.schema_version != CURRENT_SCHEMA_VERSION {
        return Err(QuickNetworkConfigError::UnsupportedSchema);
    }
    if !safe_origin(&config.control_plane_origin)
        || !safe_token(&config.account_id, 1, 128)
        || !safe_token(&config.endpoint_id, 1, 128)
        || !safe_label(&config.endpoint_label)
        || config.requested_capabilities.is_empty()
        || config.requested_capabilities.len() > MAX_CAPABILITIES
        || config.max_uses.is_some_and(|uses| uses == 0)
    {
        return Err(QuickNetworkConfigError::InvalidField);
    }
    let mut seen = std::collections::HashSet::new();
    for capability in &config.requested_capabilities {
        if !safe_token(capability, 1, 64) || !known_capability(capability) {
            return Err(QuickNetworkConfigError::InvalidField);
        }
        if !seen.insert(capability) {
            return Err(QuickNetworkConfigError::DuplicateCapability);
        }
    }
    if config.expires_at <= now
        || config
            .starts_at
            .is_some_and(|starts_at| starts_at >= config.expires_at)
    {
        return Err(QuickNetworkConfigError::Expired);
    }
    if matches!(config.transport_policy, TransportPolicy::OpaqueRelay)
        && std::env::var_os("AIXNN_OPAQUE_RELAY_ADDRESS").is_none()
    {
        return Err(QuickNetworkConfigError::RelayDisabled);
    }
    Ok(())
}

fn is_loopback_origin(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    let host = authority
        .rsplit_once(':')
        .map_or(authority, |(host, _)| host);
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn safe_origin(value: &str) -> bool {
    if value.len() > 512 || value.chars().any(char::is_whitespace) {
        return false;
    }
    if is_loopback_origin(value) {
        return true;
    }
    let Some(authority) = value
        .strip_prefix("https://")
        .and_then(|rest| rest.split('/').next())
    else {
        return false;
    };
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = authority
        .rsplit_once(':')
        .map_or(authority, |(host, port)| {
            if port.is_empty() || port.parse::<u16>().is_err() {
                ""
            } else {
                host
            }
        });
    !host.is_empty()
        && host != "localhost"
        && host
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '-'))
}

fn known_capability(value: &str) -> bool {
    matches!(
        value,
        "view_status"
            | "request_session"
            | "ssh_bootstrap"
            | "remote_control"
            | "file_transfer"
            | "terminal"
            | "ssh_terminal"
            | "sftp_read"
            | "sftp_write"
            | "port_forward"
            | "network_proxy"
            | "usb_view"
            | "usb_control"
            | "usb_debug_execute"
            | "screen_share"
            | "desktop_control"
            | "ai_mcp_generate"
            | "ssh_key_manage"
    )
}

fn safe_token(value: &str, min: usize, max: usize) -> bool {
    value.len() >= min
        && value.len() <= max
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
}

fn safe_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 160
        && !value.chars().any(|c| c == '\0' || c == '\n' || c == '\r')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(transport_policy: TransportPolicy) -> QuickNetworkConfig {
        QuickNetworkConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            control_plane_origin: "https://aixnn.example".into(),
            account_id: "account-1".into(),
            endpoint_id: "AX-123456".into(),
            endpoint_label: "Office Mac".into(),
            requested_capabilities: vec!["view_status".into(), "sftp_read".into()],
            requires_local_confirmation: true,
            starts_at: None,
            expires_at: DateTime::parse_from_rfc3339("2030-01-01T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            max_uses: Some(1),
            candidate_policy: CandidatePolicy::LocalPrivateIpv4,
            transport_policy,
        }
    }

    #[test]
    fn round_trip_is_metadata_only() {
        let encoded = encode(&config(TransportPolicy::DirectQuic)).unwrap();
        assert!(!encoded.contains("token"));
        assert!(!encoded.contains("raw_candidate_list"));
        assert_eq!(
            decode(&encoded, Utc::now()).unwrap(),
            config(TransportPolicy::DirectQuic)
        );
        let toml = encode_toml(&config(TransportPolicy::DirectQuic)).unwrap();
        assert_eq!(
            decode_toml(&toml, Utc::now()).unwrap(),
            config(TransportPolicy::DirectQuic)
        );
    }

    #[test]
    fn unknown_sensitive_fields_and_duplicate_scopes_are_rejected() {
        let mut encoded = encode(&config(TransportPolicy::DirectQuic)).unwrap();
        encoded = encoded
            .replace('\n', "")
            .replace('}', ",\"install_proof\":\"secret\"}");
        assert_eq!(
            decode(&encoded, Utc::now()),
            Err(QuickNetworkConfigError::InvalidJson)
        );
        let mut duplicate = config(TransportPolicy::DirectQuic);
        duplicate.requested_capabilities.push("sftp_read".into());
        assert_eq!(
            encode(&duplicate),
            Err(QuickNetworkConfigError::DuplicateCapability)
        );
    }

    #[test]
    fn public_http_and_expired_configs_are_rejected() {
        let mut value = config(TransportPolicy::DirectQuic);
        value.control_plane_origin = "http://203.0.113.10".into();
        assert_eq!(encode(&value), Err(QuickNetworkConfigError::InvalidField));
        value.control_plane_origin = "https://aixnn.example".into();
        value.expires_at = Utc::now() - chrono::Duration::seconds(1);
        assert_eq!(encode(&value), Err(QuickNetworkConfigError::Expired));
    }

    #[test]
    fn scheduled_start_must_precede_expiry() {
        let mut value = config(TransportPolicy::DirectQuic);
        value.starts_at = Some(value.expires_at);
        assert_eq!(encode(&value), Err(QuickNetworkConfigError::Expired));
    }
}
