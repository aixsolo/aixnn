//! Compile-time installation namespace shared by the app, MCP launcher, and
//! platform credential vault. Tauri's CLI applies the same config override.

pub(crate) const IDENTIFIER: &str = env!("AIXNN_BUILD_IDENTIFIER");
pub(crate) const PRODUCTION_IDENTIFIER: &str = "com.aixnew.aixnn";

pub(crate) fn is_production() -> bool {
    IDENTIFIER == PRODUCTION_IDENTIFIER
}

pub(crate) fn installation_proof_service() -> String {
    format!("{IDENTIFIER}.identity")
}

pub(crate) fn ssh_key_service() -> String {
    format!("{IDENTIFIER}.ssh.ed25519")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_services_follow_compiled_bundle_identity() {
        assert_eq!(
            installation_proof_service(),
            format!("{IDENTIFIER}.identity")
        );
        assert_eq!(ssh_key_service(), format!("{IDENTIFIER}.ssh.ed25519"));
        assert_eq!(is_production(), IDENTIFIER == PRODUCTION_IDENTIFIER);
    }
}
