//! Select a process-wide provider before any HTTPS or WSS client is constructed.
//! Reqwest links AWS-LC while Quinn links ring; rustls cannot infer a default
//! when both are enabled. An explicit provider prevents background WSS panics.
pub(crate) fn initialize() {
    static INITIALIZED: std::sync::Once = std::sync::Once::new();
    INITIALIZED.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Keep the control plane and background HTTP tasks on the same trust configuration.
/// Android has no JNI platform verifier installed in this app.
pub(crate) fn http_client_builder() -> reqwest::ClientBuilder {
    initialize();
    let builder = reqwest::Client::builder();
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let builder = builder.tls_backend_preconfigured(mobile_tls_config());
    builder
}

#[cfg(any(target_os = "android", target_os = "ios"))]
/// Builds a WebPKI-backed `rustls` client configuration on Android/iOS so HTTPS requests
/// do not depend on `aws-lc-sys` or Android JNI platform-verifier initialization.
fn mobile_tls_config() -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("ring supports default TLS versions")
    .with_root_certificates(roots)
    .with_no_client_auth()
}

#[cfg(test)]
mod tests {
    #[test]
    fn defaults_are_available_and_initialization_is_idempotent() {
        super::initialize();
        super::initialize();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
        let _ = rustls::ClientConfig::builder();
    }
}
