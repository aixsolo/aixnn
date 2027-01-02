//! Automatic Cloudflare DNS, TLS/WebSocket settings, and Origin Rule provisioning
//! for account-owned personal relays. Using a single-level subdomain
//! (`urelay-<id>.<domain>`) proxied through Cloudflare lets official mobile Orca
//! clients trust Cloudflare's Universal SSL certificate without self-signed certs.
use reqwest::{header, Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::RwLock;
use uuid::Uuid;

/// Ports natively proxied over HTTPS by Cloudflare without requiring an Origin Rule.
pub const CLOUDFLARE_HTTPS_PORTS: &[u16] = &[443, 2053, 2083, 2087, 2096, 8443];

const DEFAULT_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const RULE_DESCRIPTION_PREFIX: &str = "aixnn-personal-relay:";

pub fn is_native_https_port(port: u16) -> bool {
    CLOUDFLARE_HTTPS_PORTS.contains(&port)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvisionedRelayRoute {
    pub hostname: String,
    pub dns_record_id: String,
    pub origin_rule_id: Option<String>,
    pub public_port: u16,
    pub wss_url: String,
}

#[derive(Clone)]
pub struct CloudflareDnsClient {
    inner: Arc<Inner>,
}

struct Inner {
    http: Client,
    api_base: String,
    api_token: String,
    domain: String,
    zone_id: RwLock<Option<String>>,
    zone_ready: AtomicBool,
}

#[derive(Deserialize)]
struct CfEnvelope<T> {
    success: bool,
    result: Option<T>,
    #[serde(default)]
    errors: Vec<CfError>,
}

#[derive(Deserialize)]
struct CfError {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct CfZone {
    id: String,
}

#[derive(Deserialize)]
struct CfSetting {
    value: Value,
}

#[derive(Deserialize, Serialize, Clone)]
struct CfDnsRecord {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    proxied: bool,
}

#[derive(Deserialize)]
struct CfRuleset {
    #[serde(default)]
    rules: Vec<Value>,
}

impl CloudflareDnsClient {
    /// Build an optional Cloudflare DNS client from process environment values.
    /// Returns `Ok(None)` when `CLOUDFLARE_API_TOKEN` is absent so offline tests
    /// and minimal self-hosted deployments keep falling back to pinned URLs.
    pub fn from_values<F>(value: &F) -> Result<Option<Self>, &'static str>
    where
        F: Fn(&str) -> Option<String>,
    {
        let Some(token) = value("CLOUDFLARE_API_TOKEN")
            .map(|raw| raw.trim().to_owned())
            .filter(|raw| !raw.is_empty())
        else {
            return Ok(None);
        };
        if header::HeaderValue::from_str(&format!("Bearer {token}")).is_err() {
            return Err("CLOUDFLARE_API_TOKEN must be a valid bearer token");
        }
        let domain = value("AIXNN_DOMAIN")
            .map(|raw| raw.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|raw| !raw.is_empty())
            .unwrap_or_else(|| "aixnn.com".to_owned());
        let zone_id = value("CLOUDFLARE_ZONE_ID")
            .map(|raw| raw.trim().to_owned())
            .filter(|raw| !raw.is_empty());
        let api_base = value("AIXNN_CLOUDFLARE_API_BASE")
            .map(|raw| raw.trim().trim_end_matches('/').to_owned())
            .filter(|raw| !raw.is_empty())
            .unwrap_or_else(|| DEFAULT_API_BASE.to_owned());
        // Never allow redirects so bearer tokens cannot leak to unexpected hosts.
        let http = Client::builder()
            .user_agent(concat!("aixnn-control-plane/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "failed to build Cloudflare API client")?;

        Ok(Some(Self {
            inner: Arc::new(Inner {
                http,
                api_base,
                api_token: token,
                domain,
                zone_id: RwLock::new(zone_id),
                zone_ready: AtomicBool::new(false),
            }),
        }))
    }

    /// Single-level hostname covered by Cloudflare Universal SSL (`*.<domain>`).
    pub fn personal_hostname(&self, node_id: Uuid) -> String {
        format!("urelay-{node_id}.{}", self.inner.domain)
    }

    /// Public WSS relay URL returned to clients and used to derive `/ws/orca`.
    pub fn public_wss_url(&self, node_id: Uuid, public_port: u16) -> String {
        let host = self.personal_hostname(node_id);
        if public_port == 443 {
            format!("wss://{host}/v1/relay/ws")
        } else {
            format!("wss://{host}:{public_port}/v1/relay/ws")
        }
    }

    fn rule_description(node_id: Uuid) -> String {
        format!("{RULE_DESCRIPTION_PREFIX}{node_id}")
    }

    fn format_errors(errors: &[CfError]) -> String {
        if errors.is_empty() {
            return "unknown Cloudflare API error".to_owned();
        }
        errors
            .iter()
            .map(|err| format!("{} ({})", err.message, err.code))
            .collect::<Vec<_>>()
            .join("; ")
    }

    async fn send_raw(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(StatusCode, String), String> {
        let url = format!("{}{}", self.inner.api_base, path);
        let mut req = self
            .inner
            .http
            .request(method, url)
            .bearer_auth(&self.inner.api_token)
            .header(header::ACCEPT, "application/json");
        if let Some(payload) = body {
            req = req.json(payload);
        }
        // Avoid propagating raw reqwest errors that might echo URLs or request headers.
        let response = req
            .send()
            .await
            .map_err(|_| "Cloudflare API request failed".to_owned())?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|_| "Cloudflare API response unreadable".to_owned())?;
        Ok((status, text))
    }

    async fn request<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, String> {
        let (status, text) = self.send_raw(method, path, body).await?;
        let parsed: CfEnvelope<T> = serde_json::from_str(&text)
            .map_err(|_| format!("Cloudflare API returned HTTP {status} with invalid JSON"))?;
        if !status.is_success() || !parsed.success {
            return Err(format!(
                "Cloudflare API HTTP {status}: {}",
                Self::format_errors(&parsed.errors)
            ));
        }
        parsed
            .result
            .ok_or_else(|| format!("Cloudflare API HTTP {status} missing result"))
    }

    async fn resolve_zone_id(&self) -> Result<String, String> {
        if let Some(id) = self.inner.zone_id.read().await.clone() {
            return Ok(id);
        }
        let path = format!("/zones?name={}", self.inner.domain);
        let zones: Vec<CfZone> = self.request(Method::GET, &path, None).await?;
        let zone = zones
            .into_iter()
            .next()
            .ok_or_else(|| format!("Cloudflare zone not found for {}", self.inner.domain))?;
        let mut guard = self.inner.zone_id.write().await;
        *guard = Some(zone.id.clone());
        Ok(zone.id)
    }

    /// Ensure WebSocket proxying and Full TLS mode once per process so proxied
    /// personal relay subdomains terminate trusted edge TLS and reach self-signed
    /// origin certificates over HTTPS.
    async fn ensure_zone_settings(&self, zone_id: &str) -> Result<(), String> {
        if self.inner.zone_ready.load(Ordering::Acquire) {
            return Ok(());
        }
        let ws_path = format!("/zones/{zone_id}/settings/websockets");
        let ws: CfSetting = self.request(Method::GET, &ws_path, None).await?;
        if ws.value.as_str() != Some("on") {
            let _: CfSetting = self
                .request(Method::PATCH, &ws_path, Some(&json!({ "value": "on" })))
                .await?;
        }
        let ssl_path = format!("/zones/{zone_id}/settings/ssl");
        let ssl: CfSetting = self.request(Method::GET, &ssl_path, None).await?;
        if !matches!(ssl.value.as_str(), Some("full" | "strict")) {
            let _: CfSetting = self
                .request(Method::PATCH, &ssl_path, Some(&json!({ "value": "full" })))
                .await?;
        }
        self.inner.zone_ready.store(true, Ordering::Release);
        Ok(())
    }

    async fn upsert_dns_record(
        &self,
        zone_id: &str,
        hostname: &str,
        ip: Ipv4Addr,
        existing_record_id: Option<&str>,
    ) -> Result<String, String> {
        let payload = json!({
            "type": "A",
            "name": hostname,
            "content": ip.to_string(),
            "ttl": 1,
            "proxied": true,
        });
        if let Some(record_id) = existing_record_id.filter(|id| !id.is_empty()) {
            let path = format!("/zones/{zone_id}/dns_records/{record_id}");
            let (status, text) = self.send_raw(Method::PUT, &path, Some(&payload)).await?;
            if status != StatusCode::NOT_FOUND {
                let parsed: CfEnvelope<CfDnsRecord> = serde_json::from_str(&text).map_err(|_| {
                    format!("Cloudflare DNS update returned HTTP {status} with invalid JSON")
                })?;
                if !status.is_success() || !parsed.success {
                    return Err(format!(
                        "Cloudflare DNS update HTTP {status}: {}",
                        Self::format_errors(&parsed.errors)
                    ));
                }
                if let Some(rec) = parsed.result {
                    return Ok(rec.id);
                }
            }
        }
        let lookup_path = format!("/zones/{zone_id}/dns_records?type=A&name={hostname}");
        let existing: Vec<CfDnsRecord> = self.request(Method::GET, &lookup_path, None).await?;
        if let Some(found) = existing.into_iter().next() {
            let path = format!("/zones/{zone_id}/dns_records/{}", found.id);
            let updated: CfDnsRecord = self.request(Method::PUT, &path, Some(&payload)).await?;
            return Ok(updated.id);
        }
        let create_path = format!("/zones/{zone_id}/dns_records");
        let created: CfDnsRecord = self
            .request(Method::POST, &create_path, Some(&payload))
            .await?;
        Ok(created.id)
    }

    async fn fetch_origin_rules(&self, zone_id: &str) -> Result<Vec<Value>, String> {
        let path = format!("/zones/{zone_id}/rulesets/phases/http_request_origin/entrypoint");
        let (status, text) = self.send_raw(Method::GET, &path, None).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        let parsed: CfEnvelope<CfRuleset> = serde_json::from_str(&text)
            .map_err(|_| format!("Cloudflare origin rules HTTP {status} invalid JSON"))?;
        if !status.is_success() || !parsed.success {
            // Cloudflare returns code 10003 when no entrypoint ruleset exists yet.
            if parsed.errors.iter().any(|e| e.code == 10003) {
                return Ok(Vec::new());
            }
            return Err(format!(
                "Cloudflare origin rules HTTP {status}: {}",
                Self::format_errors(&parsed.errors)
            ));
        }
        Ok(parsed.result.map(|rs| rs.rules).unwrap_or_default())
    }

    async fn put_origin_rules(
        &self,
        zone_id: &str,
        rules: Vec<Value>,
    ) -> Result<Vec<Value>, String> {
        let path = format!("/zones/{zone_id}/rulesets/phases/http_request_origin/entrypoint");
        let (status, text) = self
            .send_raw(Method::PUT, &path, Some(&json!({ "rules": rules })))
            .await?;
        let parsed: CfEnvelope<CfRuleset> = serde_json::from_str(&text)
            .map_err(|_| format!("Cloudflare origin rules update HTTP {status} invalid JSON"))?;
        if !status.is_success() || !parsed.success {
            let detail = Self::format_errors(&parsed.errors);
            let lower = detail.to_ascii_lowercase();
            if lower.contains("limit") || lower.contains("quota") || lower.contains("exceed") {
                return Err(
                    "Cloudflare Origin Rules quota reached; use a native Cloudflare HTTPS port (443, 2053, 2083, 2087, 2096, 8443)"
                        .to_owned(),
                );
            }
            return Err(format!("Cloudflare origin rules update HTTP {status}: {detail}"));
        }
        Ok(parsed.result.map(|rs| rs.rules).unwrap_or_default())
    }

    async fn upsert_origin_rule(
        &self,
        zone_id: &str,
        node_id: Uuid,
        hostname: &str,
        origin_port: u16,
    ) -> Result<String, String> {
        let description = Self::rule_description(node_id);
        // Strip existing rule IDs/metadata only for this node; preserve unrelated rules intact.
        let mut rules: Vec<Value> = self
            .fetch_origin_rules(zone_id)
            .await?
            .into_iter()
            .filter(|rule| rule.get("description").and_then(Value::as_str) != Some(&description))
            .collect();
        rules.push(json!({
            "action": "route",
            "expression": format!("(http.host eq \"{hostname}\")"),
            "description": description,
            "enabled": true,
            "action_parameters": {
                "origin": {
                    "port": origin_port,
                }
            }
        }));
        let saved = self.put_origin_rules(zone_id, rules).await?;
        saved
            .into_iter()
            .find(|rule| rule.get("description").and_then(Value::as_str) == Some(&description))
            .and_then(|rule| rule.get("id").and_then(Value::as_str).map(str::to_owned))
            .ok_or_else(|| "Cloudflare origin rule response omitted rule ID".to_owned())
    }

    async fn remove_origin_rule(
        &self,
        zone_id: &str,
        node_id: Uuid,
        rule_id: Option<&str>,
    ) -> Result<(), String> {
        let description = Self::rule_description(node_id);
        let rules = self.fetch_origin_rules(zone_id).await?;
        let filtered: Vec<Value> = rules
            .iter()
            .filter(|rule| {
                let matches_desc =
                    rule.get("description").and_then(Value::as_str) == Some(&description);
                let matches_id = rule_id
                    .filter(|id| !id.is_empty())
                    .is_some_and(|id| rule.get("id").and_then(Value::as_str) == Some(id));
                !(matches_desc || matches_id)
            })
            .cloned()
            .collect();
        if filtered.len() == rules.len() {
            return Ok(());
        }
        let _ = self.put_origin_rules(zone_id, filtered).await?;
        Ok(())
    }

    /// Ensure Cloudflare DNS (proxied `A` record), WebSockets, Full TLS, and
    /// Origin Rule (only when `origin_port` is not a native Cloudflare HTTPS port).
    pub async fn ensure_personal_relay(
        &self,
        node_id: Uuid,
        ip: Ipv4Addr,
        origin_port: u16,
        existing_record_id: Option<&str>,
        existing_rule_id: Option<&str>,
    ) -> Result<ProvisionedRelayRoute, String> {
        let zone_id = self.resolve_zone_id().await?;
        self.ensure_zone_settings(&zone_id).await?;
        let hostname = self.personal_hostname(node_id);
        let dns_record_id = self
            .upsert_dns_record(&zone_id, &hostname, ip, existing_record_id)
            .await?;

        if is_native_https_port(origin_port) {
            if existing_rule_id.is_some() {
                let _ = self
                    .remove_origin_rule(&zone_id, node_id, existing_rule_id)
                    .await;
            }
            let wss_url = self.public_wss_url(node_id, origin_port);
            return Ok(ProvisionedRelayRoute {
                hostname,
                dns_record_id,
                origin_rule_id: None,
                public_port: origin_port,
                wss_url,
            });
        }

        let origin_rule_id = self
            .upsert_origin_rule(&zone_id, node_id, &hostname, origin_port)
            .await?;
        let wss_url = self.public_wss_url(node_id, 443);
        Ok(ProvisionedRelayRoute {
            hostname,
            dns_record_id,
            origin_rule_id: Some(origin_rule_id),
            public_port: 443,
            wss_url,
        })
    }

    /// Best-effort cleanup of the node's Cloudflare DNS record and Origin Rule.
    pub async fn remove_personal_relay(
        &self,
        node_id: Uuid,
        record_id: Option<&str>,
        rule_id: Option<&str>,
    ) {
        let Ok(zone_id) = self.resolve_zone_id().await else {
            return;
        };
        let _ = self.remove_origin_rule(&zone_id, node_id, rule_id).await;
        if let Some(id) = record_id.filter(|v| !v.is_empty()) {
            let path = format!("/zones/{zone_id}/dns_records/{id}");
            let _ = self.send_raw(Method::DELETE, &path, None).await;
            return;
        }
        let hostname = self.personal_hostname(node_id);
        let lookup = format!("/zones/{zone_id}/dns_records?type=A&name={hostname}");
        if let Ok(records) = self.request::<Vec<CfDnsRecord>>(Method::GET, &lookup, None).await {
            for record in records {
                let path = format!("/zones/{zone_id}/dns_records/{}", record.id);
                let _ = self.send_raw(Method::DELETE, &path, None).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::{Path, Query, State},
        routing::{delete, get, put},
        Json, Router,
    };
    use std::collections::HashMap;
    use tokio::sync::Mutex;

    #[derive(Default)]
    struct MockCfState {
        websockets: String,
        ssl: String,
        records: Vec<Value>,
        rules: Vec<Value>,
        next_id: u64,
    }

    async fn mock_server() -> (String, Arc<Mutex<MockCfState>>) {
        let state = Arc::new(Mutex::new(MockCfState {
            websockets: "off".into(),
            ssl: "flexible".into(),
            records: Vec::new(),
            rules: vec![json!({
                "id": "existing-unrelated-rule",
                "action": "route",
                "expression": "(http.host eq \"other.aixnn.com\")",
                "description": "unrelated-rule",
                "enabled": true,
                "action_parameters": { "origin": { "port": 9443 } }
            })],
            next_id: 1,
        }));
        let app = Router::new()
            .route(
                "/zones",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    assert_eq!(q.get("name").map(String::as_str), Some("aixnn.com"));
                    Json(json!({ "success": true, "result": [{ "id": "zone-1" }] }))
                }),
            )
            .route(
                "/zones/:zid/settings/websockets",
                get(|State(st): State<Arc<Mutex<MockCfState>>>| async move {
                    let v = st.lock().await.websockets.clone();
                    Json(json!({ "success": true, "result": { "value": v } }))
                })
                .patch(
                    |State(st): State<Arc<Mutex<MockCfState>>>, Json(body): Json<Value>| async move {
                        let v = body["value"].as_str().unwrap_or("off").to_owned();
                        st.lock().await.websockets = v.clone();
                        Json(json!({ "success": true, "result": { "value": v } }))
                    },
                ),
            )
            .route(
                "/zones/:zid/settings/ssl",
                get(|State(st): State<Arc<Mutex<MockCfState>>>| async move {
                    let v = st.lock().await.ssl.clone();
                    Json(json!({ "success": true, "result": { "value": v } }))
                })
                .patch(
                    |State(st): State<Arc<Mutex<MockCfState>>>, Json(body): Json<Value>| async move {
                        let v = body["value"].as_str().unwrap_or("flexible").to_owned();
                        st.lock().await.ssl = v.clone();
                        Json(json!({ "success": true, "result": { "value": v } }))
                    },
                ),
            )
            .route(
                "/zones/:zid/dns_records",
                get(
                    |State(st): State<Arc<Mutex<MockCfState>>>,
                     Query(q): Query<HashMap<String, String>>| async move {
                        let name = q.get("name").cloned().unwrap_or_default();
                        let list: Vec<Value> = st
                            .lock()
                            .await
                            .records
                            .iter()
                            .filter(|r| r["name"].as_str() == Some(&name))
                            .cloned()
                            .collect();
                        Json(json!({ "success": true, "result": list }))
                    },
                )
                .post(
                    |State(st): State<Arc<Mutex<MockCfState>>>, Json(mut body): Json<Value>| async move {
                        let mut guard = st.lock().await;
                        let id = format!("rec-{}", guard.next_id);
                        guard.next_id += 1;
                        body["id"] = json!(id);
                        guard.records.push(body.clone());
                        Json(json!({ "success": true, "result": body }))
                    },
                ),
            )
            .route(
                "/zones/:zid/dns_records/:rid",
                put(
                    |State(st): State<Arc<Mutex<MockCfState>>>,
                     Path((_, rid)): Path<(String, String)>,
                     Json(mut body): Json<Value>| async move {
                        let mut guard = st.lock().await;
                        let Some(pos) = guard
                            .records
                            .iter()
                            .position(|r| r["id"].as_str() == Some(&rid))
                        else {
                            return (
                                StatusCode::NOT_FOUND,
                                Json(json!({ "success": false, "errors": [{ "code": 81044, "message": "not found" }] })),
                            );
                        };
                        body["id"] = json!(rid);
                        guard.records[pos] = body.clone();
                        (StatusCode::OK, Json(json!({ "success": true, "result": body })))
                    },
                )
                .delete(
                    |State(st): State<Arc<Mutex<MockCfState>>>,
                     Path((_, rid)): Path<(String, String)>| async move {
                        let mut guard = st.lock().await;
                        guard.records.retain(|r| r["id"].as_str() != Some(&rid));
                        Json(json!({ "success": true, "result": { "id": rid } }))
                    },
                ),
            )
            .route(
                "/zones/:zid/rulesets/phases/http_request_origin/entrypoint",
                get(|State(st): State<Arc<Mutex<MockCfState>>>| async move {
                    let rules = st.lock().await.rules.clone();
                    Json(json!({ "success": true, "result": { "rules": rules } }))
                })
                .put(
                    |State(st): State<Arc<Mutex<MockCfState>>>, Json(body): Json<Value>| async move {
                        let mut guard = st.lock().await;
                        let mut updated = Vec::new();
                        for mut rule in body["rules"].as_array().cloned().unwrap_or_default() {
                            if rule.get("id").is_none() {
                                let id = format!("rule-{}", guard.next_id);
                                guard.next_id += 1;
                                rule["id"] = json!(id);
                            }
                            updated.push(rule);
                        }
                        guard.rules = updated.clone();
                        Json(json!({ "success": true, "result": { "rules": updated } }))
                    },
                ),
            )
            .route(
                "/health",
                delete(|| async { StatusCode::OK }),
            )
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), state)
    }

    fn client_for(base: &str) -> CloudflareDnsClient {
        CloudflareDnsClient::from_values(&|key| match key {
            "CLOUDFLARE_API_TOKEN" => Some("mock-token".into()),
            "AIXNN_DOMAIN" => Some("aixnn.com".into()),
            "AIXNN_CLOUDFLARE_API_BASE" => Some(base.into()),
            _ => None,
        })
        .unwrap()
        .unwrap()
    }

    #[test]
    fn missing_token_returns_none() {
        let client = CloudflareDnsClient::from_values(&|_| None).unwrap();
        assert!(client.is_none());
    }

    #[tokio::test]
    async fn provisions_native_ports_custom_origin_rule_and_cleans_up() {
        let (base, state) = mock_server().await;
        let client = client_for(&base);
        let node = Uuid::new_v4();
        let ip = Ipv4Addr::new(1, 2, 3, 4);

        // Native port 8443: upgrades zone settings, creates proxied A record, skips Origin Rule.
        let r8443 = client
            .ensure_personal_relay(node, ip, 8443, None, None)
            .await
            .unwrap();
        assert_eq!(r8443.hostname, format!("urelay-{node}.aixnn.com"));
        assert_eq!(r8443.public_port, 8443);
        assert_eq!(
            r8443.wss_url,
            format!("wss://urelay-{node}.aixnn.com:8443/v1/relay/ws")
        );
        assert!(r8443.origin_rule_id.is_none());
        {
            let guard = state.lock().await;
            assert_eq!(guard.websockets, "on");
            assert_eq!(guard.ssl, "full");
            assert_eq!(guard.records.len(), 1);
            assert_eq!(guard.records[0]["proxied"], true);
            assert_eq!(guard.rules.len(), 1);
        }

        // Custom port 19443: creates Origin Rule while preserving unrelated rule, maps public to 443.
        let r19443 = client
            .ensure_personal_relay(node, ip, 19443, Some(&r8443.dns_record_id), None)
            .await
            .unwrap();
        assert_eq!(r19443.public_port, 443);
        assert_eq!(
            r19443.wss_url,
            format!("wss://urelay-{node}.aixnn.com/v1/relay/ws")
        );
        let rule_id = r19443.origin_rule_id.clone().expect("origin rule created");
        {
            let guard = state.lock().await;
            assert_eq!(guard.records.len(), 1);
            assert_eq!(guard.rules.len(), 2);
            assert!(guard
                .rules
                .iter()
                .any(|r| r["id"] == "existing-unrelated-rule"));
        }

        // Switching back to native 443 removes the node's Origin Rule and omits :443 from URL.
        let r443 = client
            .ensure_personal_relay(
                node,
                ip,
                443,
                Some(&r19443.dns_record_id),
                Some(&rule_id),
            )
            .await
            .unwrap();
        assert_eq!(r443.public_port, 443);
        assert!(r443.origin_rule_id.is_none());
        assert_eq!(
            r443.wss_url,
            format!("wss://urelay-{node}.aixnn.com/v1/relay/ws")
        );
        assert_eq!(state.lock().await.rules.len(), 1);

        // Full removal deletes the DNS record and leaves unrelated Origin Rules untouched.
        client
            .remove_personal_relay(node, Some(&r443.dns_record_id), None)
            .await;
        let guard = state.lock().await;
        assert!(guard.records.is_empty());
        assert_eq!(guard.rules.len(), 1);
        assert_eq!(guard.rules[0]["id"], "existing-unrelated-rule");
    }
}
