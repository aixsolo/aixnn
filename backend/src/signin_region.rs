use axum::http::HeaderMap;
use serde::Deserialize;
use sqlx_postgres::PgPool;
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

// Client-supplied forwarding headers are ignored unless a deployment explicitly
// trusts its loopback reverse proxy. nginx overwrites X-Real-IP on that path.
pub fn client_ip(peer: Option<SocketAddr>, headers: &HeaderMap) -> Option<IpAddr> {
    client_source_ip(peer, headers).filter(|ip| public_ip(*ip))
}

pub(crate) fn client_source_ip(peer: Option<SocketAddr>, headers: &HeaderMap) -> Option<IpAddr> {
    let peer = peer?;
    if peer.ip().is_loopback()
        && std::env::var("AIXNN_TRUST_LOOPBACK_PROXY").as_deref() == Ok("true")
    {
        headers.get("x-real-ip")?.to_str().ok()?.parse().ok()
    } else {
        Some(peer.ip())
    }
}
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast())
        }
        IpAddr::V6(ip) => {
            if let Some(ip) = ip.to_ipv4_mapped() {
                public_ip(IpAddr::V4(ip))
            } else {
                !(ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || (ip.segments()[0] & 0xfe00 == 0xfc00)
                    || (ip.segments()[0] & 0xffc0 == 0xfe80))
            }
        }
    }
}
#[derive(Deserialize)]
struct Location {
    success: bool,
    country_code: Option<String>,
    region: Option<String>,
    city: Option<String>,
}
// Lookup failure must never classify an unknown location as trusted. Only the
// IP is sent to the HTTPS provider; account/email/credentials remain local.
pub async fn lookup(db: &PgPool, ip: Option<IpAddr>) -> Option<String> {
    let ip = ip?;
    let hash = crate::token_hash(&ip.to_string());
    if let Ok(Some((region,))) = sqlx::query_as::query_as::<_, (String,)>(
        "SELECT region FROM signin_region_cache WHERE ip_hash=$1 AND expires_at>now()",
    )
    .bind(&hash)
    .fetch_optional(db)
    .await
    {
        return Some(region);
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;
    let location: Location = client
        .get(format!(
            "https://ipwho.is/{ip}?fields=success,country_code,region,city"
        ))
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json()
        .await
        .ok()?;
    if !location.success {
        return None;
    }
    let country = location.country_code?;
    let region = location.region?;
    let city = location.city?;
    if country.len() != 2
        || !country.bytes().all(|b| b.is_ascii_uppercase())
        || region.is_empty()
        || city.is_empty()
        || region.len() > 160
        || city.len() > 160
    {
        return None;
    }
    let region = serde_json::to_string(&(country, region, city)).ok()?;
    let _ = sqlx::query::query("INSERT INTO signin_region_cache(ip_hash,region,expires_at) VALUES($1,$2,now()+interval '1 day') ON CONFLICT(ip_hash) DO UPDATE SET region=EXCLUDED.region,expires_at=EXCLUDED.expires_at")
        .bind(hash).bind(&region).execute(db).await;
    Some(region)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn untrusted_peer_cannot_spoof_ip() {
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", "8.8.8.8".parse().unwrap());
        assert_eq!(
            client_ip(Some("1.1.1.1:1234".parse().unwrap()), &headers),
            Some("1.1.1.1".parse().unwrap())
        );
        assert_eq!(client_ip(None, &headers), None);
    }
    #[test]
    fn private_and_mapped_private_are_unknown() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "fc00::1",
            "fe80::1",
        ] {
            assert!(!public_ip(ip.parse().unwrap()));
        }
        assert!(public_ip("8.8.8.8".parse().unwrap()));
    }
}
