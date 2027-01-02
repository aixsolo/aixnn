//! Local security domain.  This module deliberately contains no transport or
//! credential handling: identity strings and passwords are never ownership proof.
use crate::ssh_key_manager::SshKeyMetadata;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::HashMap;
use std::collections::HashSet;
use std::net::SocketAddr;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AccountId(pub String);

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeviceId(pub String);

fn default_true() -> bool {
    true
}

fn is_default_usb_policy(policy: &crate::remote_usb::UsbPolicy) -> bool {
    !policy.enabled && policy.allowed_busids.is_empty()
}

/// Endpoint-owned port-forward destination. This is configuration metadata,
/// never a peer-provided remote target or a credential.
/// `enabled` defaults to `true` for backward-compatible deserialization of
/// existing persisted state files and allows per-row pause/resume without deletion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardDestinationPolicy {
    pub label: String,
    pub address: SocketAddr,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Endpoint-owner-controlled source networks for direct CTUN admission.
/// Empty means the safe built-in set: loopback, private and link-local only.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectNetworkPolicy {
    pub networks: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Guest,
    Member,
    Administrator,
}

/// Roles are descriptive only.  They never turn into capabilities by themselves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub id: AccountId,
    pub display_name: String,
    pub role: Role,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceStatus {
    Unclaimed,
    Active,
    /// Temporarily isolated from all delegated access.  Isolation is a
    /// destructive security boundary: grants and profiles are revoked.
    Isolated,
    Suspended,
    /// Permanently removed from service. It cannot be claimed again.
    Retired,
    Revoked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    pub owner: Option<AccountId>,
    pub status: DeviceStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ViewStatus,
    RequestSession,
    /// High-risk endpoint bootstrap; still requires a separately authorized
    /// local action and never conveys an operating-system privilege by itself.
    SshBootstrap,
    RemoteControl,
    FileTransfer,
    Terminal,
    SshTerminal,
    SftpRead,
    SftpWrite,
    PortForward,
    NetworkProxy,
    UsbView,
    UsbControl,
    UsbDebugExecute,
    ScreenShare,
    DesktopControl,
    ClipboardRead,
    ClipboardWrite,
    AiMcpGenerate,
    SshKeyManage,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessGrant {
    pub id: String,
    pub issuer: AccountId,
    pub subject: AccountId,
    pub device: DeviceId,
    pub capabilities: Vec<Capability>,
    pub requires_local_confirmation: bool,
    #[serde(default)]
    pub starts_at: Option<DateTime<Utc>>,
    /// A grant with no expiry is still bounded by explicit revocation and the
    /// owning device lifecycle.  Time limits are optional for compatibility
    /// with earlier local profiles.
    pub expires_at: Option<DateTime<Utc>>,
    pub max_uses: Option<u32>,
    pub uses: u32,
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplicitDeny {
    pub id: String,
    pub issuer: AccountId,
    pub subject: AccountId,
    pub device: DeviceId,
    pub capability: Capability,
    pub revoked: bool,
}

/// A local MCP launcher profile.  It contains routing and authorization
/// metadata only; credentials are deliberately not part of this type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpProfile {
    pub id: String,
    pub account: AccountId,
    pub device: DeviceId,
    pub grant_id: String,
    pub target_os_user: String,
    pub host_alias: String,
    pub scope: Vec<Capability>,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum McpDenial {
    InvalidProfile,
    ProfileAlreadyExists,
    ProfileMissing,
    ProfileRevoked,
    ProfileExpired,
    GrantMissing,
    GrantRevoked,
    GrantNotYetActive,
    GrantScopeInsufficient,
    GrantSubjectMismatch,
    GrantDeviceMismatch,
    ExplicitlyDenied,
    LocalConfirmationRequired,
    GrantUsageExhausted,
    DeviceNotActive,
}
impl std::fmt::Display for McpDenial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for McpDenial {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    #[serde(rename = "at")]
    pub occurred_at: DateTime<Utc>,
    pub kind: String,
    pub detail: String,
    pub previous_hash: String,
    pub hash: String,
}

/// A deliberately bounded, metadata-only local audit export.  This is kept
/// separate from the persisted state so an export can never carry install
/// proofs, credentials, private keys, or transient session material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditExport {
    pub exported_at: DateTime<Utc>,
    pub integrity_verified: bool,
    pub records: Vec<AuditEvent>,
}

const AUDIT_EXPORT_CONFIRMATION: &str = "EXPORT_AUDIT_METADATA";
const MAX_AUDIT_EXPORT_RECORDS: usize = 500;

#[derive(Clone, Default)]
pub struct AuditChain {
    events: Vec<AuditEvent>,
}
impl AuditChain {
    pub fn append(&mut self, kind: impl Into<String>, detail: impl Into<String>) {
        let occurred_at = Utc::now();
        let kind = kind.into();
        let detail = detail.into();
        let previous_hash = self
            .events
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| "GENESIS".into());
        let hash = Self::hash(&previous_hash, occurred_at, &kind, &detail);
        self.events.push(AuditEvent {
            occurred_at,
            kind,
            detail,
            previous_hash,
            hash,
        });
    }
    fn hash(previous: &str, at: DateTime<Utc>, kind: &str, detail: &str) -> String {
        let mut h = Sha256::new();
        for part in [
            previous,
            &at.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            kind,
            detail,
        ] {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part.as_bytes());
        }
        format!("{:x}", h.finalize())
    }
    pub fn verify(&self) -> bool {
        self.events.iter().enumerate().all(|(i, e)| {
            let previous = if i == 0 {
                "GENESIS"
            } else {
                &self.events[i - 1].hash
            };
            e.previous_hash == previous
                && e.hash == Self::hash(previous, e.occurred_at, &e.kind, &e.detail)
        })
    }
    pub fn recent(&self, limit: usize) -> Vec<AuditEvent> {
        self.events.iter().rev().take(limit).cloned().collect()
    }
    pub fn len(&self) -> usize {
        self.events.len()
    }

    fn bounded_export(&self) -> Vec<AuditEvent> {
        let first = self.events.len().saturating_sub(MAX_AUDIT_EXPORT_RECORDS);
        self.events[first..].to_vec()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Denial {
    UnknownAccount,
    UnknownDevice,
    DeviceNotOwnedByIssuer,
    DeviceNotActive,
    GrantMissing,
    GrantRevoked,
    GrantExpired,
    GrantNotYetActive,
    GrantUseLimitReached,
    ExplicitlyDenied,
    CapabilityNotGranted,
    LocalConfirmationRequired,
    InvalidTransition,
    OwnershipProofRequired,
    InvalidConfiguration,
}
impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Denial {}

/// Public identity of the service, installation and owner that opted in. Not a credential.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResidentSshPolicy {
    pub service: String,
    pub device: String,
    pub owner: String,
}
/// In-memory local control plane. It intentionally cannot establish a connection.
#[derive(Clone)]
pub struct LocalControlPlane {
    pub device: Device,
    accounts: HashMap<AccountId, Account>,
    grants: HashMap<String, AccessGrant>,
    denies: HashMap<String, ExplicitDeny>,
    mcp_profiles: HashMap<String, McpProfile>,
    ssh_keys: HashMap<String, SshKeyMetadata>,
    port_forward_destinations: HashMap<String, PortForwardDestinationPolicy>,
    direct_network_policy: DirectNetworkPolicy,
    #[cfg(test)]
    install_proof: String,
    /// Monotonic revision assigned by the durable policy store. It is runtime
    /// state so installation proofs and policy serialization remain separate.
    durable_revision: Cell<u64>,
    pub(crate) resident_disable_pending: Cell<bool>,
    pub(crate) resident_forward_disable_pending: Cell<bool>,
    pub(crate) resident_usb_disable_pending: Cell<bool>,
    next_account: u64,
    next_grant: u64,
    next_deny: u64,
    pub receive_enabled: bool,
    pub connection_methods: crate::connection_auth::ConnectionMethods,
    pub unattended_access_enabled: bool,
    pub resident_ssh: Option<ResidentSshPolicy>,
    pub resident_forward: Option<ResidentSshPolicy>,
    pub resident_usb: Option<ResidentSshPolicy>,
    usb_policy: crate::remote_usb::UsbPolicy,
    pub audit: AuditChain,
}

/// The complete durable local policy state.  It intentionally has no field
/// for installation proof, passwords, bearer/session tokens, or private keys.
/// Those values remain process-memory-only at their respective boundaries.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PersistentControlPlane {
    pub device: Device,
    pub accounts: Vec<Account>,
    pub grants: Vec<AccessGrant>,
    pub denies: Vec<ExplicitDeny>,
    pub mcp_profiles: Vec<McpProfile>,
    /// Public key inventory only. Private material is held by the operating
    /// system credential vault and is never part of this serializable type.
    #[serde(default)]
    pub ssh_keys: Vec<SshKeyMetadata>,
    #[serde(default)]
    pub port_forward_destinations: Vec<PortForwardDestinationPolicy>,
    #[serde(default)]
    pub direct_network_policy: DirectNetworkPolicy,
    pub next_account: u64,
    pub next_grant: u64,
    pub next_deny: u64,
    pub receive_enabled: bool,
    #[serde(
        default,
        skip_serializing_if = "crate::connection_auth::ConnectionMethods::is_default"
    )]
    pub connection_methods: crate::connection_auth::ConnectionMethods,
    #[serde(default)]
    pub unattended_access_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resident_ssh: Option<ResidentSshPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resident_forward: Option<ResidentSshPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resident_usb: Option<ResidentSshPolicy>,
    #[serde(default, skip_serializing_if = "is_default_usb_policy")]
    pub usb_policy: crate::remote_usb::UsbPolicy,
    pub audit: Vec<AuditEvent>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum PersistentStateError {
    #[error("persisted audit chain failed integrity verification")]
    AuditTampered,
    #[error("persisted state has duplicate identifiers")]
    DuplicateIdentifiers,
    #[error("persisted state has invalid counters")]
    InvalidCounters,
}
impl LocalControlPlane {
    pub fn new(device_id: impl Into<String>, _install_proof: impl Into<String>) -> Self {
        let mut this = Self {
            device: Device {
                id: DeviceId(device_id.into()),
                owner: None,
                status: DeviceStatus::Unclaimed,
            },
            accounts: HashMap::new(),
            grants: HashMap::new(),
            denies: HashMap::new(),
            mcp_profiles: HashMap::new(),
            ssh_keys: HashMap::new(),
            port_forward_destinations: HashMap::new(),
            direct_network_policy: DirectNetworkPolicy::default(),
            #[cfg(test)]
            install_proof: _install_proof.into(),
            durable_revision: Cell::new(0),
            resident_disable_pending: Cell::new(false),
            resident_forward_disable_pending: Cell::new(false),
            resident_usb_disable_pending: Cell::new(false),
            next_account: 1,
            next_grant: 1,
            next_deny: 1,
            receive_enabled: true,
            connection_methods: Default::default(),
            unattended_access_enabled: false,
            resident_ssh: None,
            resident_forward: None,
            resident_usb: None,
            usb_policy: crate::remote_usb::UsbPolicy::default(),
            audit: AuditChain::default(),
        };
        this.audit.append(
            "Local agent started",
            "Local policy engine initialized; no data path is active",
        );
        this
    }

    /// Export only audit metadata after an explicit, second confirmation.
    /// The export is bounded to avoid turning the desktop API into an
    /// unbounded data-exfiltration primitive.  It is rejected if integrity
    /// verification fails, and the export action itself is audited after the
    /// snapshot is made so the returned document does not recursively include
    /// its own export event.
    pub fn export_audit_metadata(
        &mut self,
        confirmation: &str,
    ) -> Result<AuditExport, &'static str> {
        if confirmation != AUDIT_EXPORT_CONFIRMATION {
            return Err("audit export requires the explicit confirmation phrase");
        }
        if !self.audit.verify() {
            return Err("audit integrity verification failed; export refused");
        }
        let records = self.audit.bounded_export();
        self.audit.append(
            "Audit metadata exported",
            format!("records={}; business_content=omitted", records.len()),
        );
        Ok(AuditExport {
            exported_at: Utc::now(),
            integrity_verified: true,
            records,
        })
    }

    pub(crate) fn persistent_snapshot(&self) -> PersistentControlPlane {
        let mut accounts: Vec<_> = self.accounts.values().cloned().collect();
        let mut grants: Vec<_> = self.grants.values().cloned().collect();
        let mut denies: Vec<_> = self.denies.values().cloned().collect();
        let mut mcp_profiles: Vec<_> = self.mcp_profiles.values().cloned().collect();
        let mut ssh_keys: Vec<_> = self.ssh_keys.values().cloned().collect();
        let mut port_forward_destinations: Vec<_> =
            self.port_forward_destinations.values().cloned().collect();
        accounts.sort_by(|a, b| a.id.0.cmp(&b.id.0));
        grants.sort_by(|a, b| a.id.cmp(&b.id));
        denies.sort_by(|a, b| a.id.cmp(&b.id));
        mcp_profiles.sort_by(|a, b| a.id.cmp(&b.id));
        ssh_keys.sort_by(|a, b| a.id.cmp(&b.id));
        port_forward_destinations.sort_by(|a, b| a.label.cmp(&b.label));
        PersistentControlPlane {
            device: self.device.clone(),
            accounts,
            grants,
            denies,
            mcp_profiles,
            ssh_keys,
            port_forward_destinations,
            direct_network_policy: self.direct_network_policy.clone(),
            next_account: self.next_account,
            next_grant: self.next_grant,
            next_deny: self.next_deny,
            receive_enabled: self.receive_enabled,
            connection_methods: self.connection_methods,
            unattended_access_enabled: self.unattended_access_enabled,
            resident_ssh: self.resident_ssh.clone(),
            resident_forward: self.resident_forward.clone(),
            resident_usb: self.resident_usb.clone(),
            usb_policy: self.usb_policy.clone(),
            audit: self.audit.events.clone(),
        }
    }

    pub(crate) fn durable_revision(&self) -> u64 {
        self.durable_revision.get()
    }

    pub(crate) fn set_durable_revision(&self, revision: u64) {
        self.durable_revision.set(revision);
    }

    pub(crate) fn from_persistent(
        persisted: PersistentControlPlane,
        _install_proof: impl Into<String>,
    ) -> Result<Self, PersistentStateError> {
        let account_count = persisted.accounts.len();
        let grant_count = persisted.grants.len();
        let deny_count = persisted.denies.len();
        let profile_count = persisted.mcp_profiles.len();
        let key_count = persisted.ssh_keys.len();
        let forward_count = persisted.port_forward_destinations.len();
        let accounts: HashMap<_, _> = persisted
            .accounts
            .into_iter()
            .map(|account| (account.id.clone(), account))
            .collect();
        let grants: HashMap<_, _> = persisted
            .grants
            .into_iter()
            .map(|grant| (grant.id.clone(), grant))
            .collect();
        let denies: HashMap<_, _> = persisted
            .denies
            .into_iter()
            .map(|deny| (deny.id.clone(), deny))
            .collect();
        let mcp_profiles: HashMap<_, _> = persisted
            .mcp_profiles
            .into_iter()
            .map(|profile| (profile.id.clone(), profile))
            .collect();
        let ssh_keys: HashMap<_, _> = persisted
            .ssh_keys
            .into_iter()
            .map(|mut key| {
                // Pre-locator inventories used the key id as their Keychain
                // account. Keep that exact non-secret locator rather than
                // guessing a newer versioned account after restart.
                if key.keychain_account.account.is_empty() {
                    key.keychain_account =
                        crate::ssh_key_manager::KeychainAccountLocator::legacy(&key.id);
                }
                (key.id.clone(), key)
            })
            .collect();
        let port_forward_destinations: HashMap<_, _> = persisted
            .port_forward_destinations
            .into_iter()
            .map(|destination| (destination.label.clone(), destination))
            .collect();
        let direct_network_policy = persisted.direct_network_policy.clone();
        // A duplicate record would be silently overwritten by HashMap, so reject it.
        if accounts.len() != account_count
            || grants.len() != grant_count
            || denies.len() != deny_count
            || mcp_profiles.len() != profile_count
            || ssh_keys.len() != key_count
            || port_forward_destinations.len() != forward_count
            || direct_network_policy.networks.len() > 32
            || direct_network_policy
                .networks
                .iter()
                .any(|network| validate_direct_network(network).is_err())
        {
            return Err(PersistentStateError::DuplicateIdentifiers);
        }
        if persisted.next_account == 0 || persisted.next_grant == 0 || persisted.next_deny == 0 {
            return Err(PersistentStateError::InvalidCounters);
        }
        let audit = AuditChain {
            events: persisted.audit,
        };
        if !audit.verify() {
            return Err(PersistentStateError::AuditTampered);
        }
        // Validate persisted USB policy so tampered or corrupt state files cannot
        // introduce invalid bus IDs or an enabled empty-allowlist policy on startup.
        if persisted.usb_policy.validate().is_err() {
            return Err(PersistentStateError::DuplicateIdentifiers);
        }
        let usb_policy = persisted.usb_policy;
        // The pre-collection vectors have been consumed; duplicate detection is
        // performed by ensuring every collection was represented once in its map.
        // Counters are monotonic and must not be behind a current generated id.
        let valid_counters = accounts.keys().all(|id| {
            id.0.strip_prefix("acct-")
                .and_then(|n| n.parse::<u64>().ok())
                .is_none_or(|n| n < persisted.next_account)
        }) && grants.keys().all(|id| {
            id.strip_prefix("grant-")
                .and_then(|n| n.parse::<u64>().ok())
                .is_none_or(|n| n < persisted.next_grant)
        }) && denies.keys().all(|id| {
            id.strip_prefix("deny-")
                .and_then(|n| n.parse::<u64>().ok())
                .is_none_or(|n| n < persisted.next_deny)
        });
        if !valid_counters {
            return Err(PersistentStateError::InvalidCounters);
        }
        Ok(Self {
            device: persisted.device,
            accounts,
            grants,
            denies,
            mcp_profiles,
            ssh_keys,
            port_forward_destinations,
            direct_network_policy,
            #[cfg(test)]
            install_proof: _install_proof.into(),
            durable_revision: Cell::new(0),
            resident_disable_pending: Cell::new(false),
            resident_forward_disable_pending: Cell::new(false),
            resident_usb_disable_pending: Cell::new(false),
            next_account: persisted.next_account,
            next_grant: persisted.next_grant,
            next_deny: persisted.next_deny,
            receive_enabled: persisted.receive_enabled,
            connection_methods: persisted.connection_methods,
            unattended_access_enabled: persisted.unattended_access_enabled,
            resident_ssh: persisted.resident_ssh,
            resident_forward: persisted.resident_forward,
            resident_usb: persisted.resident_usb,
            usb_policy,
            audit,
        })
    }
    /// Renames the persisted local device identifier during an in-place numeric
    /// migration (for example, zero-padding 6-11 digit IDs to 12 digits) while
    /// preserving the owner, local grants, settings, and audit chain.
    pub(crate) fn rename_device_id(&mut self, old_device_id: &str, new_device_id: &str) {
        self.device.id = DeviceId(new_device_id.into());
        for grant in self.grants.values_mut() {
            if grant.device.0 == old_device_id {
                grant.device = DeviceId(new_device_id.into());
            }
        }
    }
    pub(crate) fn ssh_keys(&self) -> Vec<SshKeyMetadata> {
        let mut keys: Vec<_> = self.ssh_keys.values().cloned().collect();
        keys.sort_by_key(|a| a.created_at);
        keys
    }
    pub(crate) fn port_forward_destinations(&self) -> Vec<PortForwardDestinationPolicy> {
        let mut values: Vec<_> = self.port_forward_destinations.values().cloned().collect();
        values.sort_by(|a, b| a.label.cmp(&b.label));
        values
    }
    pub(crate) fn direct_network_policy(&self) -> DirectNetworkPolicy {
        self.direct_network_policy.clone()
    }
    pub(crate) fn set_direct_network_policy(
        &mut self,
        policy: DirectNetworkPolicy,
    ) -> Result<(), Denial> {
        if policy.networks.len() > 32
            || policy
                .networks
                .iter()
                .any(|network| validate_direct_network(network).is_err())
        {
            return Err(Denial::InvalidConfiguration);
        }
        self.direct_network_policy = policy.clone();
        self.audit.append(
            "Direct network policy configured",
            format!(
                "network_count={}; values_omitted=true",
                policy.networks.len()
            ),
        );
        Ok(())
    }
    pub(crate) fn set_port_forward_destination(
        &mut self,
        destination: PortForwardDestinationPolicy,
    ) -> Result<(), Denial> {
        let private = match destination.address.ip() {
            std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
            std::net::IpAddr::V6(ip) => {
                ip.is_loopback()
                    || (ip.segments()[0] & 0xfe00) == 0xfc00
                    || (ip.segments()[0] & 0xffc0) == 0xfe80
            }
        };
        if destination.label.is_empty()
            || destination.label.len() > 64
            || !destination
                .label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || destination.address.port() == 0
            || !private
        {
            return Err(Denial::InvalidConfiguration);
        }
        self.port_forward_destinations
            .insert(destination.label.clone(), destination.clone());
        self.audit.append(
            "Port-forward destination configured",
            format!(
                "label={}; address={}",
                destination.label, destination.address
            ),
        );
        Ok(())
    }
    /// Toggles whether an existing port-forward destination is active without
    /// deleting its saved configuration.
    pub(crate) fn set_port_forward_destination_enabled(
        &mut self,
        label: &str,
        enabled: bool,
    ) -> Result<bool, Denial> {
        if label.is_empty()
            || label.len() > 64
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Denial::InvalidConfiguration);
        }
        let Some(entry) = self.port_forward_destinations.get_mut(label) else {
            return Ok(false);
        };
        entry.enabled = enabled;
        self.audit.append(
            "Port-forward destination toggled",
            format!("label={label}; enabled={enabled}"),
        );
        Ok(true)
    }
    pub(crate) fn remove_port_forward_destination(&mut self, label: &str) -> Result<bool, Denial> {
        if label.is_empty()
            || label.len() > 64
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Denial::InvalidConfiguration);
        }
        let removed = self.port_forward_destinations.remove(label).is_some();
        if removed {
            self.audit
                .append("Port-forward destination removed", format!("label={label}"));
        }
        Ok(removed)
    }
    pub(crate) fn insert_ssh_key(&mut self, key: SshKeyMetadata) -> Result<(), Denial> {
        if self.ssh_keys.contains_key(&key.id) {
            return Err(Denial::InvalidTransition);
        }
        self.audit.append(
            "SSH key created",
            format!("id={}; fingerprint={}", key.id, key.fingerprint),
        );
        self.ssh_keys.insert(key.id.clone(), key);
        Ok(())
    }
    pub(crate) fn ssh_key(&self, id: &str) -> Option<SshKeyMetadata> {
        self.ssh_keys.get(id).cloned()
    }
    pub(crate) fn replace_ssh_key(
        &mut self,
        key: SshKeyMetadata,
        event: &str,
    ) -> Result<(), Denial> {
        if !self.ssh_keys.contains_key(&key.id) {
            return Err(Denial::GrantMissing);
        }
        self.audit.append(
            event,
            format!("id={}; fingerprint={}", key.id, key.fingerprint),
        );
        self.ssh_keys.insert(key.id.clone(), key);
        Ok(())
    }
    pub(crate) fn remove_ssh_key(&mut self, id: &str) -> Result<SshKeyMetadata, Denial> {
        let key = self.ssh_keys.remove(id).ok_or(Denial::GrantMissing)?;
        self.audit.append(
            "SSH key deleted",
            format!("id={id}; fingerprint={}", key.fingerprint),
        );
        Ok(key)
    }
    pub fn create_account(&mut self, name: impl Into<String>, role: Role) -> Account {
        let account = Account {
            id: AccountId(format!("acct-{}", self.next_account)),
            display_name: name.into(),
            role,
        };
        self.next_account += 1;
        self.accounts.insert(account.id.clone(), account.clone());
        self.audit
            .append("Account created", account.id.0.to_string());
        account
    }
    /// Returns durable local identities in a stable order so a restarted UI
    /// can render the same policy state it created previously.
    pub fn accounts(&self) -> Vec<Account> {
        let mut accounts: Vec<_> = self.accounts.values().cloned().collect();
        accounts.sort_by(|left, right| left.id.0.cmp(&right.id.0));
        accounts
    }
    /// Returns every local grant, including revoked history.  Revoked grants
    /// remain visible for auditability but never authorize a new session.
    pub fn grants(&self) -> Vec<AccessGrant> {
        let mut grants: Vec<_> = self.grants.values().cloned().collect();
        grants.sort_by(|left, right| left.id.cmp(&right.id));
        grants
    }
    fn authenticated_owner_id(service: &str, account_id: &str) -> AccountId {
        // Keep service accounts distinct from manually created local identities
        // and from the same account identifier on another control plane.
        let scope = serde_json::to_vec(&(service.trim_end_matches('/'), account_id))
            .expect("string tuple serialization");
        AccountId(format!("signed-in-{:x}", Sha256::digest(scope)))
    }

    pub(crate) fn different_signed_in_owner(&self, service: &str, account: &str) -> bool {
        self.device.owner.as_ref().is_some_and(|owner| {
            owner.0.starts_with("signed-in-") && *owner != Self::authenticated_owner_id(service, account)
        })
    }

    pub(crate) fn permits_identity_reset(&self, signed_in_scope: Option<(&str, &str)>) -> bool {
        let signed_in = signed_in_scope
            .map(|(service, account)| Self::authenticated_owner_id(service, account));
        if let Some(owner) = self.device.owner.as_ref().filter(|owner| owner.0.starts_with("signed-in-")) {
            return signed_in.as_ref() == Some(owner);
        }
        // Local unbinding does not release the control plane's device record.
        !self.accounts.keys().any(|id| id.0.starts_with("signed-in-"))
            || signed_in.is_some_and(|id| self.accounts.contains_key(&id))
    }

    /// Called only after the native client has verified this installation's
    /// ownership with the authenticated service. No UI confirmation is needed.
    pub(crate) fn sync_authenticated_owner(
        &mut self,
        service: &str,
        account_id: &str,
        display_name: &str,
    ) -> Option<Vec<String>> {
        let owner = Self::authenticated_owner_id(service, account_id);
        let same_owner = self.device.owner.as_ref() == Some(&owner);
        let same_name = self
            .accounts
            .get(&owner)
            .is_some_and(|account| account.display_name == display_name);
        if same_owner && same_name && self.device.status != DeviceStatus::Unclaimed {
            return None;
        }
        let revoked = if same_owner {
            Vec::new()
        } else {
            self.revoke_all_delegations("signed-in device owner changed")
        };
        self.accounts.insert(
            owner.clone(),
            Account {
                id: owner.clone(),
                display_name: display_name.to_owned(),
                role: Role::Member,
            },
        );
        self.device.owner = Some(owner.clone());
        if self.device.status == DeviceStatus::Unclaimed {
            self.device.status = DeviceStatus::Active;
        }
        self.audit
            .append("Signed-in device owner synchronized", owner.0);
        Some(revoked)
    }

    /// Account identifiers and passwords are intentionally absent: only a local confirmation or installation proof can claim.
    #[cfg(test)]
    pub fn claim_device(
        &mut self,
        account: &AccountId,
        locally_confirmed: bool,
        proof: Option<&str>,
    ) -> Result<(), Denial> {
        if !self.accounts.contains_key(account) {
            return Err(Denial::UnknownAccount);
        }
        if self.device.status != DeviceStatus::Unclaimed {
            return Err(Denial::InvalidTransition);
        }
        if !locally_confirmed && proof != Some(self.install_proof.as_str()) {
            return Err(Denial::OwnershipProofRequired);
        }
        self.device.owner = Some(account.clone());
        self.device.status = DeviceStatus::Active;
        self.audit.append(
            "Device claimed",
            format!("{} claimed after local proof", account.0),
        );
        Ok(())
    }
    #[allow(dead_code)]
    pub fn transition_device(&mut self, target: DeviceStatus) -> Result<(), Denial> {
        self.transition_device_and_revoke(target).map(|_| ())
    }
    /// Lifecycle mutation plus the durable grant ids whose derived sessions
    /// must be synchronously closed by the session boundary.
    pub fn transition_device_and_revoke(
        &mut self,
        target: DeviceStatus,
    ) -> Result<Vec<String>, Denial> {
        let allowed = matches!(
            (&self.device.status, &target),
            (
                DeviceStatus::Active,
                DeviceStatus::Suspended
                    | DeviceStatus::Isolated
                    | DeviceStatus::Retired
                    | DeviceStatus::Revoked
            ) | (
                DeviceStatus::Suspended,
                DeviceStatus::Active
                    | DeviceStatus::Isolated
                    | DeviceStatus::Retired
                    | DeviceStatus::Revoked
            ) | (
                DeviceStatus::Isolated,
                DeviceStatus::Active | DeviceStatus::Retired | DeviceStatus::Revoked
            )
        );
        if !allowed {
            return Err(Denial::InvalidTransition);
        }
        self.device.status = target.clone();
        // No non-active lifecycle state may retain a path derived from an old
        // ownership relationship. The caller can use the returned grant ids
        // via `revoke_all_delegations` to synchronously close session gates.
        let revoked = if target != DeviceStatus::Active {
            self.revoke_all_delegations("device lifecycle change")
        } else {
            Vec::new()
        };
        self.audit
            .append("Device lifecycle changed", format!("{:?}", target));
        Ok(revoked)
    }
    /// Transfers ownership after an explicit local confirmation. Existing
    /// capabilities belong to the previous owner relationship and are never
    /// carried into the new one.
    pub fn transfer_device(
        &mut self,
        from: &AccountId,
        to: &AccountId,
        locally_confirmed: bool,
    ) -> Result<Vec<String>, Denial> {
        if !self.accounts.contains_key(to) || !self.accounts.contains_key(from) {
            return Err(Denial::UnknownAccount);
        }
        if self.device.owner.as_ref() != Some(from) {
            return Err(Denial::DeviceNotOwnedByIssuer);
        }
        if self.device.status != DeviceStatus::Active || !locally_confirmed {
            return Err(if !locally_confirmed {
                Denial::OwnershipProofRequired
            } else {
                Denial::DeviceNotActive
            });
        }
        let revoked = self.revoke_all_delegations("device transferred");
        self.device.owner = Some(to.clone());
        self.audit
            .append("Device transferred", format!("{} to {}", from.0, to.0));
        Ok(revoked)
    }
    /// Unbinds a device from its owner. A fresh local proof is required to
    /// claim it again, and all old authority is immediately invalid.
    pub fn unbind_device(
        &mut self,
        owner: &AccountId,
        locally_confirmed: bool,
    ) -> Result<Vec<String>, Denial> {
        if self.device.owner.as_ref() != Some(owner) {
            return Err(Denial::DeviceNotOwnedByIssuer);
        }
        if !locally_confirmed {
            return Err(Denial::OwnershipProofRequired);
        }
        let revoked = self.revoke_all_delegations("device unbound");
        self.device.owner = None;
        self.device.status = DeviceStatus::Unclaimed;
        self.audit.append("Device unbound", owner.0.clone());
        Ok(revoked)
    }
    /// Returns all durable grant ids whose downstream sessions must be closed.
    pub fn revoke_all_delegations(&mut self, reason: &str) -> Vec<String> {
        self.clear_resident_ssh();
        self.clear_resident_forward();
        self.clear_resident_usb();
        self.usb_policy.enabled = false;
        let mut revoked = Vec::new();
        for grant in self.grants.values_mut() {
            if !grant.revoked {
                grant.revoked = true;
                revoked.push(grant.id.clone());
            }
        }
        for profile in self.mcp_profiles.values_mut() {
            profile.revoked = true;
        }
        if !revoked.is_empty() {
            self.audit.append(
                "Delegations revoked",
                format!("{reason}: {} grants", revoked.len()),
            );
        }
        revoked
    }
    #[allow(dead_code)]
    pub fn issue_grant(
        &mut self,
        issuer: &AccountId,
        subject: &AccountId,
        capabilities: Vec<Capability>,
        requires_local_confirmation: bool,
    ) -> Result<AccessGrant, Denial> {
        self.issue_grant_limited(
            issuer,
            subject,
            capabilities,
            requires_local_confirmation,
            None,
            None,
        )
    }
    #[allow(dead_code)]
    pub fn issue_grant_limited(
        &mut self,
        issuer: &AccountId,
        subject: &AccountId,
        capabilities: Vec<Capability>,
        requires_local_confirmation: bool,
        expires_at: Option<DateTime<Utc>>,
        max_uses: Option<u32>,
    ) -> Result<AccessGrant, Denial> {
        self.issue_grant_scheduled(
            issuer,
            subject,
            capabilities,
            requires_local_confirmation,
            None,
            expires_at,
            max_uses,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn issue_grant_scheduled(
        &mut self,
        issuer: &AccountId,
        subject: &AccountId,
        capabilities: Vec<Capability>,
        requires_local_confirmation: bool,
        starts_at: Option<DateTime<Utc>>,
        expires_at: Option<DateTime<Utc>>,
        max_uses: Option<u32>,
    ) -> Result<AccessGrant, Denial> {
        if !self.accounts.contains_key(issuer) || !self.accounts.contains_key(subject) {
            return Err(Denial::UnknownAccount);
        }
        if self.device.owner.as_ref() != Some(issuer) {
            return Err(Denial::DeviceNotOwnedByIssuer);
        }
        if self.device.status != DeviceStatus::Active {
            return Err(Denial::DeviceNotActive);
        }
        let now = Utc::now();
        if capabilities.is_empty()
            || starts_at.is_some_and(|at| at < now)
            || starts_at
                .zip(expires_at)
                .is_some_and(|(start, expiry)| start >= expiry)
            || expires_at.is_some_and(|at| at <= now)
            || max_uses == Some(0)
        {
            return Err(Denial::InvalidTransition);
        }
        let grant = AccessGrant {
            id: format!("grant-{}", self.next_grant),
            issuer: issuer.clone(),
            subject: subject.clone(),
            device: self.device.id.clone(),
            capabilities,
            requires_local_confirmation,
            starts_at,
            expires_at,
            max_uses,
            uses: 0,
            revoked: false,
        };
        self.next_grant += 1;
        self.grants.insert(grant.id.clone(), grant.clone());
        self.audit.append(
            "Access grant issued",
            format!("{} to {}", grant.id, subject.0),
        );
        Ok(grant)
    }
    pub fn revoke_grant(&mut self, issuer: &AccountId, grant_id: &str) -> Result<(), Denial> {
        let grant = self.grants.get_mut(grant_id).ok_or(Denial::GrantMissing)?;
        if &grant.issuer != issuer {
            return Err(Denial::DeviceNotOwnedByIssuer);
        }
        grant.revoked = true;
        self.audit.append("Access grant revoked", grant_id);
        Ok(())
    }
    /// An explicit deny always wins over any number of grants. It is separate
    /// from a grant so an owner can impose a narrow emergency stop without
    /// destroying unrelated delegated capabilities.
    #[allow(dead_code)]
    pub fn deny_capability(
        &mut self,
        issuer: &AccountId,
        subject: &AccountId,
        capability: Capability,
    ) -> Result<ExplicitDeny, Denial> {
        if !self.accounts.contains_key(subject) || !self.accounts.contains_key(issuer) {
            return Err(Denial::UnknownAccount);
        }
        if self.device.owner.as_ref() != Some(issuer) {
            return Err(Denial::DeviceNotOwnedByIssuer);
        }
        let deny = ExplicitDeny {
            id: format!("deny-{}", self.next_deny),
            issuer: issuer.clone(),
            subject: subject.clone(),
            device: self.device.id.clone(),
            capability,
            revoked: false,
        };
        self.next_deny += 1;
        self.denies.insert(deny.id.clone(), deny.clone());
        self.audit.append(
            "Capability explicitly denied",
            format!("{} {}", subject.0, deny.id),
        );
        Ok(deny)
    }
    #[allow(dead_code)]
    pub fn revoke_explicit_deny(
        &mut self,
        issuer: &AccountId,
        deny_id: &str,
    ) -> Result<(), Denial> {
        let deny = self.denies.get_mut(deny_id).ok_or(Denial::GrantMissing)?;
        if &deny.issuer != issuer {
            return Err(Denial::DeviceNotOwnedByIssuer);
        }
        deny.revoked = true;
        self.audit.append("Explicit deny revoked", deny_id);
        Ok(())
    }
    /// Creates a profile only when its declared identity and every requested
    /// tool remain inside one active, explicit grant.
    pub fn create_mcp_profile(&mut self, profile: McpProfile) -> Result<McpProfile, McpDenial> {
        if !valid_profile_field(&profile.id, 1, 80)
            || !valid_profile_field(&profile.target_os_user, 1, 80)
            || !valid_ssh_alias(&profile.host_alias)
            || profile.scope.is_empty()
            || profile.expires_at <= Utc::now()
            || self.mcp_profiles.contains_key(&profile.id)
        {
            return Err(if self.mcp_profiles.contains_key(&profile.id) {
                McpDenial::ProfileAlreadyExists
            } else {
                McpDenial::InvalidProfile
            });
        }
        self.validate_mcp_binding(&profile, Utc::now())?;
        self.mcp_profiles
            .insert(profile.id.clone(), profile.clone());
        self.audit.append(
            "MCP profile created",
            format!("{} for {}", profile.id, profile.device.0),
        );
        Ok(profile)
    }
    pub fn revoke_mcp_profile(&mut self, id: &str) -> Result<(), McpDenial> {
        let profile = self
            .mcp_profiles
            .get_mut(id)
            .ok_or(McpDenial::ProfileMissing)?;
        profile.revoked = true;
        self.audit.append("MCP profile revoked", id);
        Ok(())
    }
    /// Revalidates the profile and its exact grant on every local tool call.
    pub fn effective_mcp_scope(
        &self,
        id: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<Capability>, McpDenial> {
        let profile = self.mcp_profiles.get(id).ok_or(McpDenial::ProfileMissing)?;
        if self.device.status != DeviceStatus::Active {
            return Err(McpDenial::DeviceNotActive);
        }
        if profile.revoked {
            return Err(McpDenial::ProfileRevoked);
        }
        if profile.expires_at <= now {
            return Err(McpDenial::ProfileExpired);
        }
        self.validate_mcp_binding(profile, now)?;
        Ok(profile.scope.clone())
    }
    /// Authorizes one MCP operation and charges the exact grant use budget.
    /// The caller must hold the durable policy transaction lock.
    pub fn authorize_mcp_call(
        &mut self,
        id: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<Capability>, McpDenial> {
        let scope = self.effective_mcp_scope(id, now)?;
        let profile = self.mcp_profiles.get(id).ok_or(McpDenial::ProfileMissing)?;
        let grant = self
            .grants
            .get_mut(&profile.grant_id)
            .ok_or(McpDenial::GrantMissing)?;
        if let Some(limit) = grant.max_uses {
            if grant.uses >= limit {
                return Err(McpDenial::GrantUsageExhausted);
            }
        }
        grant.uses = grant
            .uses
            .checked_add(1)
            .ok_or(McpDenial::GrantUsageExhausted)?;
        Ok(scope)
    }
    pub fn mcp_profile(&self, id: &str) -> Option<McpProfile> {
        self.mcp_profiles.get(id).cloned()
    }
    fn validate_mcp_binding(
        &self,
        profile: &McpProfile,
        now: DateTime<Utc>,
    ) -> Result<(), McpDenial> {
        if self.device.status != DeviceStatus::Active {
            return Err(McpDenial::DeviceNotActive);
        }
        if profile.device != self.device.id {
            return Err(McpDenial::GrantDeviceMismatch);
        }
        let grant = self
            .grants
            .get(&profile.grant_id)
            .ok_or(McpDenial::GrantMissing)?;
        if grant.revoked {
            return Err(McpDenial::GrantRevoked);
        }
        if grant.expires_at.is_some_and(|expiry| expiry <= now) {
            return Err(McpDenial::GrantRevoked);
        }
        if grant.starts_at.is_some_and(|start| start > now) {
            return Err(McpDenial::GrantNotYetActive);
        }
        if grant.max_uses.is_some_and(|limit| grant.uses >= limit) {
            return Err(McpDenial::GrantUsageExhausted);
        }
        if grant.requires_local_confirmation {
            return Err(McpDenial::LocalConfirmationRequired);
        }
        if profile.scope.iter().any(|capability| {
            self.is_explicitly_denied(&profile.account, &profile.device, capability)
        }) {
            return Err(McpDenial::ExplicitlyDenied);
        }
        if grant.device != profile.device {
            return Err(McpDenial::GrantDeviceMismatch);
        }
        if grant.subject != profile.account {
            return Err(McpDenial::GrantSubjectMismatch);
        }
        let granted: HashSet<_> = grant.capabilities.iter().collect();
        if profile
            .scope
            .iter()
            .any(|capability| !granted.contains(capability))
        {
            return Err(McpDenial::GrantScopeInsufficient);
        }
        Ok(())
    }
    pub fn authorize(
        &self,
        subject: &AccountId,
        device: &DeviceId,
        capability: Capability,
        locally_confirmed: bool,
    ) -> Result<(), Denial> {
        if !self.accounts.contains_key(subject) {
            return Err(Denial::UnknownAccount);
        }
        if &self.device.id != device {
            return Err(Denial::UnknownDevice);
        }
        if self.device.status != DeviceStatus::Active {
            return Err(Denial::DeviceNotActive);
        }
        if self.is_explicitly_denied(subject, device, &capability) {
            return Err(Denial::ExplicitlyDenied);
        }
        let grants: Vec<_> = self
            .grants
            .values()
            .filter(|g| {
                &g.subject == subject && &g.device == device && g.capabilities.contains(&capability)
            })
            .collect();
        if grants.is_empty() {
            return Err(Denial::GrantMissing);
        }
        self.authorize_candidate_grants(grants, locally_confirmed)
    }
    /// Exact-grant form used by a session offer.  It prevents a caller from
    /// silently falling back to a different grant for the same account.
    pub fn authorize_exact_grant(
        &self,
        grant_id: &str,
        subject: &AccountId,
        device: &DeviceId,
        capability: Capability,
        locally_confirmed: bool,
    ) -> Result<(), Denial> {
        if !self.accounts.contains_key(subject) {
            return Err(Denial::UnknownAccount);
        }
        if &self.device.id != device {
            return Err(Denial::UnknownDevice);
        }
        if self.device.status != DeviceStatus::Active {
            return Err(Denial::DeviceNotActive);
        }
        if self.is_explicitly_denied(subject, device, &capability) {
            return Err(Denial::ExplicitlyDenied);
        }
        let grant = self.grants.get(grant_id).ok_or(Denial::GrantMissing)?;
        if &grant.subject != subject || &grant.device != device {
            return Err(Denial::GrantMissing);
        }
        // "Exact" means exact in both identity and scope. Without this
        // check, possession of any active grant for a device could be used to
        // authorize a different high-risk capability at a Tauri boundary.
        if !grant.capabilities.contains(&capability) {
            return Err(Denial::CapabilityNotGranted);
        }
        self.authorize_candidate_grants(vec![grant], locally_confirmed)
    }
    /// Counts a durable grant use only after exact authorization succeeds. The
    /// session command calls this immediately before minting its one-use offer.
    pub fn consume_exact_grant(
        &mut self,
        grant_id: &str,
        subject: &AccountId,
        device: &DeviceId,
        capability: Capability,
        locally_confirmed: bool,
    ) -> Result<(), Denial> {
        self.authorize_exact_grant(grant_id, subject, device, capability, locally_confirmed)?;
        let grant = self.grants.get_mut(grant_id).ok_or(Denial::GrantMissing)?;
        grant.uses = grant
            .uses
            .checked_add(1)
            .ok_or(Denial::GrantUseLimitReached)?;
        self.audit.append(
            "Access grant consumed",
            format!("{} use {}", grant_id, grant.uses),
        );
        Ok(())
    }
    fn is_explicitly_denied(
        &self,
        subject: &AccountId,
        device: &DeviceId,
        capability: &Capability,
    ) -> bool {
        self.denies.values().any(|deny| {
            !deny.revoked
                && &deny.subject == subject
                && &deny.device == device
                && &deny.capability == capability
        })
    }
    fn authorize_candidate_grants(
        &self,
        grants: Vec<&AccessGrant>,
        locally_confirmed: bool,
    ) -> Result<(), Denial> {
        let mut saw_revoked = false;
        let mut saw_expired = false;
        let mut saw_not_yet_active = false;
        let mut saw_exhausted = false;
        let mut saw_confirmation = false;
        for grant in grants {
            if grant.revoked {
                saw_revoked = true;
                continue;
            }
            if grant.starts_at.is_some_and(|start| start > Utc::now()) {
                saw_not_yet_active = true;
                continue;
            }
            if grant.expires_at.is_some_and(|expiry| expiry <= Utc::now()) {
                saw_expired = true;
                continue;
            }
            if grant.max_uses.is_some_and(|limit| grant.uses >= limit) {
                saw_exhausted = true;
                continue;
            }
            if grant.requires_local_confirmation && !locally_confirmed {
                saw_confirmation = true;
                continue;
            }
            return Ok(());
        }
        if saw_confirmation {
            Err(Denial::LocalConfirmationRequired)
        } else if saw_exhausted {
            Err(Denial::GrantUseLimitReached)
        } else if saw_expired {
            Err(Denial::GrantExpired)
        } else if saw_not_yet_active {
            Err(Denial::GrantNotYetActive)
        } else if saw_revoked {
            Err(Denial::GrantRevoked)
        } else {
            Err(Denial::CapabilityNotGranted)
        }
    }
    pub fn set_receive_enabled(&mut self, enabled: bool) {
        self.receive_enabled = enabled;
        if !enabled {
            self.clear_resident_ssh();
            self.clear_resident_forward();
            self.clear_resident_usb();
        }
        self.audit.append(
            "Receive policy changed",
            if enabled {
                "Manual acceptance enabled"
            } else {
                "Incoming requests paused"
            },
        );
    }
    pub fn record_manual_request(&mut self, target: &str) {
        self.audit.append(
            "Manual connection requested",
            format!("Target {target}; request recorded only, no session capability opened"),
        );
    }
    pub fn set_unattended_access_enabled(&mut self, enabled: bool) -> Result<(), Denial> {
        if enabled && (self.device.owner.is_none() || self.device.status != DeviceStatus::Active) {
            return Err(Denial::DeviceNotActive);
        }
        self.unattended_access_enabled = enabled;
        self.audit.append(
            "Unattended access policy changed",
            if enabled {
                "Account grants without per-request confirmation enabled"
            } else {
                "Account grants without per-request confirmation disabled"
            },
        );
        Ok(())
    }
    pub(crate) fn clear_resident_ssh(&mut self) {
        if self.resident_ssh.take().is_some() {
            self.resident_disable_pending.set(true);
        }
    }
    pub fn set_resident_ssh(&mut self, policy: Option<ResidentSshPolicy>) {
        let enabled = policy.is_some();
        if enabled {
            self.resident_ssh = policy;
        } else {
            self.clear_resident_ssh();
        }
        self.audit.append(
            "Persistent SSH policy changed",
            format!("ssh_resident_enabled={enabled}"),
        );
    }
    /// Clears background port-forward admission and marks pending persistence
    /// so a failed save never misleads the UI into thinking disable was saved.
    pub(crate) fn clear_resident_forward(&mut self) {
        if self.resident_forward.take().is_some() {
            self.resident_forward_disable_pending.set(true);
        }
    }
    pub fn set_resident_forward(&mut self, policy: Option<ResidentSshPolicy>) {
        let enabled = policy.is_some();
        if enabled {
            self.resident_forward = policy;
        } else {
            self.clear_resident_forward();
        }
        self.audit.append(
            "Persistent port-forward policy changed",
            format!("forward_resident_enabled={enabled}"),
        );
    }
    /// Clears background USB-mapping admission and marks pending persistence.
    pub(crate) fn clear_resident_usb(&mut self) {
        if self.resident_usb.take().is_some() {
            self.resident_usb_disable_pending.set(true);
        }
    }
    pub fn set_resident_usb(&mut self, policy: Option<ResidentSshPolicy>) {
        let enabled = policy.is_some();
        if enabled {
            self.resident_usb = policy;
        } else {
            self.clear_resident_usb();
        }
        self.audit.append(
            "Persistent USB policy changed",
            format!("usb_resident_enabled={enabled}"),
        );
    }
    pub(crate) fn usb_policy(&self) -> crate::remote_usb::UsbPolicy {
        self.usb_policy.clone()
    }
    /// Persists the local host's USB sharing allowlist and enabled state after
    /// validating bus ID syntax and list bounds.
    pub(crate) fn set_usb_policy(
        &mut self,
        policy: crate::remote_usb::UsbPolicy,
    ) -> Result<(), Denial> {
        policy
            .validate()
            .map_err(|_| Denial::InvalidConfiguration)?;
        self.usb_policy = policy.clone();
        self.audit.append(
            "USB sharing policy configured",
            format!(
                "enabled={}; count={}",
                policy.enabled,
                policy.allowed_busids.len()
            ),
        );
        Ok(())
    }
}

fn valid_profile_field(value: &str, min: usize, max: usize) -> bool {
    let trimmed = value.trim();
    trimmed.len() >= min
        && trimmed.len() <= max
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}
fn valid_ssh_alias(value: &str) -> bool {
    valid_profile_field(value, 1, 64)
}

fn validate_direct_network(value: &str) -> Result<(), ()> {
    let network: ipnet::IpNet = value.parse().map_err(|_| ())?;
    let allowed = match network.network() {
        std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        std::net::IpAddr::V6(ip) => {
            ip.is_loopback()
                || (ip.segments()[0] & 0xfe00) == 0xfc00
                || (ip.segments()[0] & 0xffc0) == 0xfe80
        }
    };
    allowed.then_some(()).ok_or(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn claimed() -> (LocalControlPlane, Account, Account) {
        let mut p = LocalControlPlane::new("AX-test", "install-proof");
        let owner = p.create_account("owner", Role::Member);
        let other = p.create_account("admin", Role::Administrator);
        p.claim_device(&owner.id, true, None).unwrap();
        (p, owner, other)
    }
    #[test]
    fn signed_in_owner_activates_installation_and_is_idempotent() {
        let mut local = LocalControlPlane::new("AX-test", "install-proof");
        assert_eq!(
            local.sync_authenticated_owner("https://example.test", "user", "User"),
            Some(vec![])
        );
        assert_eq!(local.device.status, DeviceStatus::Active);
        let owner = local.device.owner.clone().unwrap();
        assert_eq!(local.accounts()[0].id, owner);
        assert_eq!(
            local.sync_authenticated_owner("https://example.test/", "user", "User"),
            None
        );
        assert_eq!(local.accounts().len(), 1);
        let snapshot = local.persistent_snapshot();
        assert_eq!(snapshot.device.owner, Some(owner));
    }

    #[test]
    fn identity_reset_requires_the_linked_service_account_even_after_local_unbind() {
        let mut local = LocalControlPlane::new("AX-test", "install-proof");
        assert!(!local.different_signed_in_owner("https://example.test", "other"));
        assert!(local.permits_identity_reset(None));
        local.sync_authenticated_owner("https://example.test", "user", "User");
        let linked = Some(("https://example.test/", "user"));
        assert!(!local.different_signed_in_owner("https://example.test/", "user"));
        assert!(local.different_signed_in_owner("https://example.test", "other"));
        assert!(local.different_signed_in_owner("https://elsewhere.test", "user"));
        assert!(local.permits_identity_reset(linked));
        assert!(!local.permits_identity_reset(None));
        assert!(!local.permits_identity_reset(Some(("https://elsewhere.test", "user"))));
        assert!(!local.permits_identity_reset(Some(("https://example.test", "other"))));
        let owner = local.device.owner.clone().unwrap();
        local.unbind_device(&owner, true).unwrap();
        assert!(!local.permits_identity_reset(None));
        assert!(local.permits_identity_reset(linked));
    }

    #[test]
    fn signed_in_owner_migration_revokes_old_grants_and_scopes_accounts() {
        let (mut local, owner, subject) = claimed();
        let grant = local
            .issue_grant(&owner.id, &subject.id, vec![Capability::ViewStatus], false)
            .unwrap();
        assert_eq!(
            local.sync_authenticated_owner("https://example.test", "user", "User"),
            Some(vec![grant.id])
        );
        assert!(local.grants().iter().all(|grant| grant.revoked));
        let first_owner = local.device.owner.clone();
        local.sync_authenticated_owner("https://another.test", "user", "User");
        assert_ne!(local.device.owner, first_owner);
        let second_owner = local.device.owner.clone();
        local.sync_authenticated_owner("https://another.test", "other-user", "Other");
        assert_ne!(local.device.owner, second_owner);
    }

    #[test]
    fn signed_in_owner_sync_preserves_restricted_lifecycle() {
        for status in [
            DeviceStatus::Suspended,
            DeviceStatus::Isolated,
            DeviceStatus::Retired,
            DeviceStatus::Revoked,
        ] {
            let (mut local, _, _) = claimed();
            local.device.status = status.clone();
            local.sync_authenticated_owner("https://example.test", "user", "User");
            assert_eq!(local.device.status, status);
        }
    }

    #[test]
    fn resident_ssh_persists_only_opt_in_and_resets_on_receive_pause_or_transfer() {
        let (mut local, owner, other) = claimed();
        assert!(serde_json::to_value(local.persistent_snapshot())
            .unwrap()
            .get("resident_ssh")
            .is_none());
        local.set_resident_ssh(Some(ResidentSshPolicy {
            service: "https://example.test".into(),
            device: local.device.id.0.clone(),
            owner: "owner".into(),
        }));
        let mut restored =
            LocalControlPlane::from_persistent(local.persistent_snapshot(), "install-proof")
                .unwrap();
        assert_eq!(restored.resident_ssh, local.resident_ssh);
        restored.set_receive_enabled(false);
        assert!(restored.resident_ssh.is_none());
        local.transfer_device(&owner.id, &other.id, true).unwrap();
        assert!(local.resident_ssh.is_none());
    }
    #[test]
    fn ids_or_passwords_do_not_claim_devices() {
        let mut p = LocalControlPlane::new("AX-test", "proof");
        let a = p.create_account("a", Role::Member);
        assert_eq!(
            p.claim_device(&a.id, false, Some("password")),
            Err(Denial::OwnershipProofRequired)
        );
        assert_eq!(p.device.status, DeviceStatus::Unclaimed);
    }
    #[test]
    fn claim_needs_local_confirmation_or_install_proof() {
        let mut p = LocalControlPlane::new("AX-test", "proof");
        let a = p.create_account("a", Role::Member);
        p.claim_device(&a.id, false, Some("proof")).unwrap();
        assert_eq!(p.device.owner, Some(a.id));
    }
    #[test]
    fn administrator_has_no_implicit_capability() {
        let (p, _, admin) = claimed();
        assert_eq!(
            p.authorize(&admin.id, &p.device.id, Capability::RemoteControl, true),
            Err(Denial::GrantMissing)
        );
    }
    #[test]
    fn revoked_grant_blocks_authorization() {
        let (mut p, owner, other) = claimed();
        let g = p
            .issue_grant(&owner.id, &other.id, vec![Capability::RemoteControl], false)
            .unwrap();
        p.revoke_grant(&owner.id, &g.id).unwrap();
        assert_eq!(
            p.authorize(&other.id, &p.device.id, Capability::RemoteControl, true),
            Err(Denial::GrantRevoked)
        );
    }
    #[test]
    fn explicit_deny_is_checked_before_any_matching_grant() {
        let (mut p, owner, subject) = claimed();
        p.issue_grant(&owner.id, &subject.id, vec![Capability::SshTerminal], false)
            .unwrap();
        let deny = p
            .deny_capability(&owner.id, &subject.id, Capability::SshTerminal)
            .unwrap();
        assert_eq!(
            p.authorize(&subject.id, &p.device.id, Capability::SshTerminal, true),
            Err(Denial::ExplicitlyDenied)
        );
        p.revoke_explicit_deny(&owner.id, &deny.id).unwrap();
        assert!(p
            .authorize(&subject.id, &p.device.id, Capability::SshTerminal, true)
            .is_ok());
    }
    #[test]
    fn expiry_and_use_limit_are_enforced_on_every_grant_check() {
        let (mut p, owner, subject) = claimed();
        let expired = p
            .issue_grant_limited(
                &owner.id,
                &subject.id,
                vec![Capability::SftpRead],
                false,
                Some(Utc::now() + chrono::Duration::milliseconds(1)),
                None,
            )
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert_eq!(
            p.authorize_exact_grant(
                &expired.id,
                &subject.id,
                &p.device.id,
                Capability::SftpRead,
                true
            ),
            Err(Denial::GrantExpired)
        );
        let limited = p
            .issue_grant_limited(
                &owner.id,
                &subject.id,
                vec![Capability::SftpWrite],
                false,
                None,
                Some(1),
            )
            .unwrap();
        let device = p.device.id.clone();
        p.consume_exact_grant(
            &limited.id,
            &subject.id,
            &device,
            Capability::SftpWrite,
            true,
        )
        .unwrap();
        assert_eq!(
            p.consume_exact_grant(
                &limited.id,
                &subject.id,
                &device,
                Capability::SftpWrite,
                true,
            ),
            Err(Denial::GrantUseLimitReached)
        );
    }

    #[test]
    fn scheduled_grants_are_not_authorized_before_their_activation_window() {
        let (mut policy, owner, subject) = claimed();
        let starts_at = Utc::now() + chrono::Duration::minutes(5);
        let grant = policy
            .issue_grant_scheduled(
                &owner.id,
                &subject.id,
                vec![Capability::SftpRead],
                false,
                Some(starts_at),
                Some(starts_at + chrono::Duration::minutes(5)),
                None,
            )
            .unwrap();
        assert_eq!(
            policy.authorize_exact_grant(
                &grant.id,
                &subject.id,
                &policy.device.id,
                Capability::SftpRead,
                true,
            ),
            Err(Denial::GrantNotYetActive)
        );
    }

    #[test]
    fn unattended_access_is_disabled_until_a_claimed_device_enables_it() {
        let (mut policy, owner, _) = claimed();
        assert!(!policy.unattended_access_enabled);
        policy
            .set_unattended_access_enabled(true)
            .expect("claimed active device can enable unattended access");
        assert!(policy.unattended_access_enabled);
        policy.set_unattended_access_enabled(false).unwrap();
        assert!(!policy.unattended_access_enabled);
        assert_eq!(policy.device.owner, Some(owner.id));
    }
    #[test]
    fn transfer_and_unbind_revoke_every_derived_grant_and_profile() {
        let (mut p, owner, subject) = claimed();
        let successor = p.create_account("successor", Role::Member);
        let grant = p
            .issue_grant(
                &owner.id,
                &subject.id,
                vec![Capability::AiMcpGenerate],
                false,
            )
            .unwrap();
        let profile = McpProfile {
            id: "derived-profile".into(),
            account: subject.id.clone(),
            device: p.device.id.clone(),
            grant_id: grant.id.clone(),
            target_os_user: "dev".into(),
            host_alias: "lab".into(),
            scope: vec![Capability::AiMcpGenerate],
            expires_at: Utc::now() + chrono::Duration::minutes(1),
            revoked: false,
        };
        p.create_mcp_profile(profile).unwrap();
        assert_eq!(
            p.transfer_device(&owner.id, &successor.id, true).unwrap(),
            vec![grant.id.clone()]
        );
        assert_eq!(p.device.owner, Some(successor.id.clone()));
        assert_eq!(
            p.authorize_exact_grant(
                &grant.id,
                &subject.id,
                &p.device.id,
                Capability::AiMcpGenerate,
                true,
            ),
            Err(Denial::GrantRevoked)
        );
        assert_eq!(
            p.effective_mcp_scope("derived-profile", Utc::now()),
            Err(McpDenial::ProfileRevoked)
        );
        assert!(p.unbind_device(&successor.id, true).unwrap().is_empty());
        assert_eq!(p.device.status, DeviceStatus::Unclaimed);
        assert_eq!(p.device.owner, None);
    }
    #[test]
    fn isolation_immediately_revokes_delegations() {
        let (mut p, owner, subject) = claimed();
        let grant = p
            .issue_grant(
                &owner.id,
                &subject.id,
                vec![Capability::DesktopControl],
                false,
            )
            .unwrap();
        p.transition_device(DeviceStatus::Isolated).unwrap();
        assert_eq!(
            p.authorize_exact_grant(
                &grant.id,
                &subject.id,
                &p.device.id,
                Capability::DesktopControl,
                true,
            ),
            Err(Denial::DeviceNotActive)
        );
        p.transition_device(DeviceStatus::Active).unwrap();
        assert_eq!(
            p.authorize_exact_grant(
                &grant.id,
                &subject.id,
                &p.device.id,
                Capability::DesktopControl,
                true,
            ),
            Err(Denial::GrantRevoked)
        );
    }
    #[test]
    fn lifecycle_rejects_illegal_transitions() {
        let (mut p, _, _) = claimed();
        p.transition_device(DeviceStatus::Suspended).unwrap();
        p.transition_device(DeviceStatus::Active).unwrap();
        p.transition_device(DeviceStatus::Revoked).unwrap();
        assert_eq!(
            p.transition_device(DeviceStatus::Active),
            Err(Denial::InvalidTransition)
        );
    }
    #[test]
    fn audit_chain_detects_tampering() {
        let mut c = AuditChain::default();
        c.append("one", "first");
        c.append("two", "second");
        assert!(c.verify());
        c.events[0].detail = "changed".into();
        assert!(!c.verify());
    }
    #[test]
    fn audit_export_requires_confirmation_is_bounded_and_is_audited() {
        let mut p = LocalControlPlane::new("AX-export", "proof-not-exported");
        assert!(p.export_audit_metadata("no").is_err());
        assert_eq!(p.audit.len(), 1);
        for i in 0..(MAX_AUDIT_EXPORT_RECORDS + 4) {
            p.audit.append("test", format!("metadata-{i}"));
        }
        let export = p
            .export_audit_metadata(AUDIT_EXPORT_CONFIRMATION)
            .expect("confirmed export");
        assert!(export.integrity_verified);
        assert_eq!(export.records.len(), MAX_AUDIT_EXPORT_RECORDS);
        assert_eq!(export.records.first().unwrap().detail, "metadata-4");
        assert_eq!(p.audit.recent(1)[0].kind, "Audit metadata exported");
        assert!(p.audit.verify());
    }
    #[test]
    fn durable_inventory_lists_accounts_and_revoked_grants_for_ui_rehydration() {
        let (mut p, owner, subject) = claimed();
        let grant = p
            .issue_grant(&owner.id, &subject.id, vec![Capability::ViewStatus], false)
            .unwrap();
        p.revoke_grant(&owner.id, &grant.id).unwrap();

        assert_eq!(
            p.accounts()
                .into_iter()
                .map(|account| account.id.0)
                .collect::<Vec<_>>(),
            vec![owner.id.0, subject.id.0]
        );
        let listed = p.grants();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, grant.id);
        assert!(listed[0].revoked);
    }
    #[test]
    fn mcp_profile_refuses_expired_or_revoked_grants() {
        let (mut p, owner, subject) = claimed();
        let grant = p
            .issue_grant(&owner.id, &subject.id, vec![Capability::ViewStatus], false)
            .unwrap();
        let mut profile = McpProfile {
            id: "diagnostics".into(),
            account: subject.id.clone(),
            device: p.device.id.clone(),
            grant_id: grant.id.clone(),
            target_os_user: "dev".into(),
            host_alias: "lab".into(),
            scope: vec![Capability::ViewStatus],
            expires_at: Utc::now() + chrono::Duration::minutes(10),
            revoked: false,
        };
        p.create_mcp_profile(profile.clone()).unwrap();
        assert_eq!(
            p.effective_mcp_scope("diagnostics", Utc::now()).unwrap(),
            vec![Capability::ViewStatus]
        );
        p.revoke_grant(&owner.id, &grant.id).unwrap();
        assert_eq!(
            p.effective_mcp_scope("diagnostics", Utc::now()),
            Err(McpDenial::GrantRevoked)
        );
        p.revoke_mcp_profile("diagnostics").unwrap();
        assert_eq!(
            p.effective_mcp_scope("diagnostics", Utc::now()),
            Err(McpDenial::ProfileRevoked)
        );
        profile.id = "expired".into();
        profile.expires_at = Utc::now() - chrono::Duration::seconds(1);
        assert_eq!(
            p.create_mcp_profile(profile),
            Err(McpDenial::InvalidProfile)
        );
    }
    #[test]
    fn mcp_scope_cannot_expand_its_grant() {
        let (mut p, owner, subject) = claimed();
        let grant = p
            .issue_grant(&owner.id, &subject.id, vec![Capability::ViewStatus], false)
            .unwrap();
        let profile = McpProfile {
            id: "too-wide".into(),
            account: subject.id,
            device: p.device.id.clone(),
            grant_id: grant.id,
            target_os_user: "dev".into(),
            host_alias: "lab".into(),
            scope: vec![Capability::Terminal],
            expires_at: Utc::now() + chrono::Duration::minutes(1),
            revoked: false,
        };
        assert_eq!(
            p.create_mcp_profile(profile),
            Err(McpDenial::GrantScopeInsufficient)
        );
    }

    #[test]
    fn direct_network_policy_rejects_public_ranges_and_persists_safe_ranges() {
        let (mut policy, owner, _) = claimed();
        assert_eq!(
            policy.set_direct_network_policy(DirectNetworkPolicy {
                networks: vec!["192.168.1.0/24".into(), "fd00::/8".into()],
            }),
            Ok(())
        );
        assert_eq!(
            policy.set_direct_network_policy(DirectNetworkPolicy {
                networks: vec!["0.0.0.0/0".into()],
            }),
            Err(Denial::InvalidConfiguration)
        );
        let snapshot = policy.persistent_snapshot();
        assert_eq!(snapshot.direct_network_policy.networks.len(), 2);
        assert_eq!(owner.id.0, "acct-1");
    }

    #[test]
    fn forward_destination_configure_and_remove_enforces_label_rules() {
        let (mut control, _, _) = claimed();
        control
            .set_port_forward_destination(PortForwardDestinationPolicy {
                label: "ai-orca-8765".into(),
                address: "127.0.0.1:8765".parse().unwrap(),
                enabled: true,
            })
            .unwrap();
        assert_eq!(control.port_forward_destinations().len(), 1);
        assert!(control.port_forward_destinations()[0].enabled);
        assert_eq!(
            control.set_port_forward_destination_enabled("ai-orca-8765", false),
            Ok(true)
        );
        assert!(!control.port_forward_destinations()[0].enabled);
        let restored =
            LocalControlPlane::from_persistent(control.persistent_snapshot(), "install-proof")
                .unwrap();
        assert!(!restored.port_forward_destinations()[0].enabled);
        assert_eq!(
            control.remove_port_forward_destination("bad label!"),
            Err(Denial::InvalidConfiguration)
        );
        assert_eq!(
            control.remove_port_forward_destination("missing"),
            Ok(false)
        );
        assert_eq!(
            control.remove_port_forward_destination("ai-orca-8765"),
            Ok(true)
        );
        assert!(control.port_forward_destinations().is_empty());
    }

    #[test]
    fn resident_forward_usb_and_usb_policy_persist_and_reset_on_pause_or_transfer() {
        let (mut local, owner, other) = claimed();
        let policy = ResidentSshPolicy {
            service: "https://example.test".into(),
            device: local.device.id.0.clone(),
            owner: "owner".into(),
        };
        local.set_resident_forward(Some(policy.clone()));
        local.set_resident_usb(Some(policy.clone()));
        local
            .set_usb_policy(crate::remote_usb::UsbPolicy {
                enabled: true,
                allowed_busids: vec!["1-2".into()],
            })
            .unwrap();
        let mut restored =
            LocalControlPlane::from_persistent(local.persistent_snapshot(), "install-proof")
                .unwrap();
        assert_eq!(restored.resident_forward, local.resident_forward);
        assert_eq!(restored.resident_usb, local.resident_usb);
        assert_eq!(restored.usb_policy().allowed_busids, vec!["1-2"]);
        assert!(restored.usb_policy().enabled);
        restored.set_receive_enabled(false);
        assert!(restored.resident_forward.is_none());
        assert!(restored.resident_usb.is_none());
        local.transfer_device(&owner.id, &other.id, true).unwrap();
        assert!(local.resident_forward.is_none());
        assert!(local.resident_usb.is_none());
        assert!(!local.usb_policy().enabled);
    }
}
