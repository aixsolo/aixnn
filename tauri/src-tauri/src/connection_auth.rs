//! One policy for the existing device.connect handshake; no parallel authenticator.
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectionMethods {
    pub security_code: bool,
    pub password: bool,
    pub invitation: bool,
}
impl Default for ConnectionMethods {
    fn default() -> Self {
        Self {
            security_code: true,
            password: true,
            invitation: true,
        }
    }
}
impl ConnectionMethods {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
    pub fn allows_offer(self, capability: &str, kind: Option<&str>) -> bool {
        // MagicDNS SSH tokens are explicitly minted by the device owner for
        // scoped `ssh.terminal` access and do not reuse temporary-access passwords.
        if capability == "ssh.terminal" && kind == Some("mdns_ssh_token") {
            return true;
        }
        if capability == "device.connect" || kind.is_some() {
            self.allows(kind)
        } else {
            true
        }
    }
    pub fn allows(self, kind: Option<&str>) -> bool {
        match kind {
            Some("security_code") => self.security_code,
            Some("password" | "one_time_code") => self.password,
            Some("invitation") => self.invitation,
            // Old control planes did not attest the credential kind. Only the
            // fully compatible default policy may accept such an old offer.
            None => self == Self::default(),
            _ => false,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_policy_keeps_old_durable_payload_checksums_compatible() {
        let local = crate::domain::LocalControlPlane::new("AX-compat", "private-test-proof");
        let mut value = serde_json::to_value(local.persistent_snapshot()).unwrap();
        assert!(value.get("connection_methods").is_none());
        let restored: crate::domain::PersistentControlPlane =
            serde_json::from_value(value.clone()).unwrap();
        assert!(restored.connection_methods.is_default());
        value["connection_methods"] =
            serde_json::json!({"security_code":true,"password":false,"invitation":true});
        let restored: crate::domain::PersistentControlPlane =
            serde_json::from_value(value).unwrap();
        assert!(!restored.connection_methods.password);
    }
    #[test]
    fn one_policy_covers_every_method_and_denies_unattested_restricted_offers() {
        let policy = ConnectionMethods {
            invitation: false,
            ..Default::default()
        };
        assert!(policy.allows(Some("security_code")));
        assert!(policy.allows(Some("password")));
        assert!(!policy.allows(Some("invitation")));
        assert!(!ConnectionMethods {
            password: false,
            ..Default::default()
        }
        .allows_offer("ssh.terminal", Some("password")));
        assert!(policy.allows_offer("ssh.terminal", None));
        assert!(!policy.allows(None));
        assert!(!policy.allows(Some("arbitrary")));
        assert!(ConnectionMethods::default().allows(None));
    }

    #[test]
    fn mdns_ssh_token_is_admitted_only_for_ssh_terminal() {
        let restrictive = ConnectionMethods {
            security_code: false,
            password: false,
            invitation: false,
        };
        assert!(restrictive.allows_offer("ssh.terminal", Some("mdns_ssh_token")));
        assert!(!restrictive.allows_offer("device.connect", Some("mdns_ssh_token")));
        assert!(!restrictive.allows_offer("desktop.control", Some("mdns_ssh_token")));
    }
}
