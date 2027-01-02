//! Headless CLI server and client runtime (`aixnn-cli`).
//!
//! Provides OAuth 2.0 login (PKCE S256 + RFC 8628 Device Flow), headless device
//! enrollment/presence, built-in `russh` SSH server, WebSSH outbound agent,
//! full directory file RPC over CTUN, and OpenSSH MagicDNS `ssh-proxy`.

pub mod ai_proxy;
pub mod aix_control;
pub mod api;
pub mod daemon;
pub mod files;
pub mod local_agent;
pub mod server;
pub mod ssh_link;
pub mod ssh_proxy;
pub mod ssh_tunnel;
pub mod sshd;
pub mod state;
pub mod transport;
pub mod webssh;

pub use crate::DEFAULT_CONTROL_PLANE;
pub const CLI_CLIENT_ID: &str = "aixnn-cli";
/// 固定客户端 User-Agent，方便 Cloudflare WAF 识别与服务端日志归因。
pub const CLI_USER_AGENT: &str = concat!("aixnn-cli/", env!("CARGO_PKG_VERSION"));

/// Installs the rustls ring CryptoProvider once for the process so QUIC,
/// reqwest, and tokio-tungstenite share a deterministic TLS backend.
pub fn init_tls() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// 解析 `RUST_LOG` 环境变量是否启用了 `debug` 或 `trace` 诊断输出（零额外依赖）。
pub fn parse_rust_log_enabled(raw: &str) -> bool {
    for directive in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let lower = directive.to_ascii_lowercase();
        if let Some((target, level)) = lower.split_once('=') {
            let target_matches = matches!(
                target.trim(),
                "aixnn" | "aixnn_cli" | "aixnn_node" | "reqwest" | "*"
            ) || target.trim().starts_with("aixnn_node::");
            let level_matches = matches!(level.trim(), "debug" | "trace");
            if target_matches && level_matches {
                return true;
            }
        } else if matches!(lower.as_str(), "debug" | "trace") {
            return true;
        }
    }
    false
}

/// 判断当前进程是否通过 `RUST_LOG` 启用了调试日志。
pub fn debug_log_enabled() -> bool {
    std::env::var("RUST_LOG")
        .ok()
        .is_some_and(|raw| parse_rust_log_enabled(&raw))
}

/// 在 `RUST_LOG=debug|trace` 时向 stderr 输出带时间戳的结构化诊断行（严禁传入 token/install_proof 等敏感信息）。
pub fn debug_log(component: &str, message: &str) {
    if !debug_log_enabled() {
        return;
    }
    let ts = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
    eprintln!("[{ts} DEBUG aixnn-cli::{component}] {message}");
}

#[cfg(test)]
mod tests {
    use super::parse_rust_log_enabled;

    #[test]
    fn parse_rust_log_enabled_recognizes_global_and_scoped_directives() {
        assert!(parse_rust_log_enabled("trace"));
        assert!(parse_rust_log_enabled("DEBUG"));
        assert!(parse_rust_log_enabled("info,aixnn_cli=trace"));
        assert!(parse_rust_log_enabled("warn,aixnn_node::cli=debug"));
        assert!(parse_rust_log_enabled("reqwest=debug"));
        assert!(!parse_rust_log_enabled(""));
        assert!(!parse_rust_log_enabled("info"));
        assert!(!parse_rust_log_enabled("hyper=trace,warn"));
    }
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
pub mod tun;
