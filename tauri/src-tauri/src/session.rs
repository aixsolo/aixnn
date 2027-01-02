//! Local, policy-gated session primitives.
//!
//! This is intentionally a transport *foundation*, not a claim of QUIC, SSH,
//! SFTP, TURN, or RustDesk compatibility.  It provides bounded Tokio loopback
//! streams so the authorization, cancellation, and scheduling rules can be
//! exercised without opening a socket or retaining credentials.
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Mutex,
};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex};

use crate::domain::{AccountId, Capability, DeviceId};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    Control,
    Terminal,
    Sftp,
    Bulk,
}
impl StreamKind {
    pub fn capability(self) -> Capability {
        match self {
            Self::Control => Capability::RemoteControl,
            Self::Terminal => Capability::Terminal,
            Self::Sftp | Self::Bulk => Capability::FileTransfer,
        }
    }
    pub fn queue_capacity(self) -> usize {
        match self {
            Self::Control => 64,
            Self::Terminal => 128,
            Self::Sftp => 64,
            Self::Bulk => 16,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SessionFrame {
    pub stream: StreamKind,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SessionGrant {
    pub id: String,
    /// The durable AccessGrant which authorized this short lived session grant.
    pub access_grant_id: String,
    pub subject: AccountId,
    pub device: DeviceId,
    pub stream: StreamKind,
    pub nonce: String,
    pub expires_at: DateTime<Utc>,
    pub single_use: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SessionDenial {
    GrantMissing,
    GrantExpired,
    GrantAlreadyUsed,
    GrantRevoked,
    NonceMismatch,
    SubjectMismatch,
    DeviceMismatch,
    StreamNotGranted,
    AccessGrantMismatch,
    SessionMissing,
    SessionClosed,
    InvalidTarget,
}
impl std::fmt::Display for SessionDenial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for SessionDenial {}

/// An endpoint is one half of a real in-process Tokio duplex. Each direction
/// has a bounded `mpsc` queue; a saturated low-priority bulk queue cannot grow
/// without bound and callers receive `TrySendError` rather than silent loss.
pub struct SessionEndpoint {
    outbound: BTreeMap<StreamKind, mpsc::Sender<SessionFrame>>,
    inbound: BTreeMap<StreamKind, AsyncMutex<mpsc::Receiver<SessionFrame>>>,
    cancelled: watch::Receiver<bool>,
}
impl SessionEndpoint {
    pub async fn send(&self, stream: StreamKind, bytes: Vec<u8>) -> Result<(), SessionDenial> {
        if *self.cancelled.borrow() {
            return Err(SessionDenial::SessionClosed);
        }
        let sender = self
            .outbound
            .get(&stream)
            .ok_or(SessionDenial::SessionClosed)?;
        let mut cancelled = self.cancelled.clone();
        tokio::select! { biased;
            changed = cancelled.changed() => { let _ = changed; Err(SessionDenial::SessionClosed) }
            result = sender.send(SessionFrame { stream, bytes }) => result.map_err(|_| SessionDenial::SessionClosed),
        }
    }
    pub fn try_send(
        &self,
        stream: StreamKind,
        bytes: Vec<u8>,
    ) -> Result<(), mpsc::error::TrySendError<SessionFrame>> {
        match self.outbound.get(&stream) {
            Some(sender) => sender.try_send(SessionFrame { stream, bytes }),
            None => Err(mpsc::error::TrySendError::Closed(SessionFrame {
                stream,
                bytes,
            })),
        }
    }
    pub async fn recv(&self, stream: StreamKind) -> Result<SessionFrame, SessionDenial> {
        let mut cancelled = self.cancelled.clone();
        if *cancelled.borrow() {
            return Err(SessionDenial::SessionClosed);
        }
        let mut inbound = self
            .inbound
            .get(&stream)
            .ok_or(SessionDenial::SessionClosed)?
            .lock()
            .await;
        tokio::select! { biased;
            changed = cancelled.changed() => { let _ = changed; Err(SessionDenial::SessionClosed) }
            frame = inbound.recv() => frame.ok_or(SessionDenial::SessionClosed),
        }
    }
}

pub struct LoopbackSessionPair {
    pub initiator: SessionEndpoint,
    pub acceptor: SessionEndpoint,
}
fn loopback_pair(cancelled: watch::Receiver<bool>) -> LoopbackSessionPair {
    // Each QoS class receives a dedicated bounded queue. This avoids any task
    // spawn during construction, so a pair can be built in synchronous code;
    // it also means a saturated bulk stream cannot occupy control capacity.
    let mut a_out = BTreeMap::new();
    let mut b_out = BTreeMap::new();
    let mut a_in = BTreeMap::new();
    let mut b_in = BTreeMap::new();
    for kind in [
        StreamKind::Control,
        StreamKind::Terminal,
        StreamKind::Sftp,
        StreamKind::Bulk,
    ] {
        let (to_b, b_rx) = mpsc::channel(kind.queue_capacity());
        a_out.insert(kind, to_b);
        b_in.insert(kind, AsyncMutex::new(b_rx));
        let (to_a, a_rx) = mpsc::channel(kind.queue_capacity());
        b_out.insert(kind, to_a);
        a_in.insert(kind, AsyncMutex::new(a_rx));
    }
    LoopbackSessionPair {
        initiator: SessionEndpoint {
            outbound: a_out,
            inbound: a_in,
            cancelled: cancelled.clone(),
        },
        acceptor: SessionEndpoint {
            outbound: b_out,
            inbound: b_in,
            cancelled,
        },
    }
}

struct ActiveSession {
    access_grant_id: String,
    cancel: watch::Sender<bool>,
}
#[derive(Default)]
pub struct SessionGate {
    grants: Mutex<HashMap<String, SessionGrant>>,
    used: Mutex<HashSet<String>>,
    active: Mutex<HashMap<String, ActiveSession>>,
    next_id: Mutex<u64>,
}
impl SessionGate {
    /// Mint only after the caller has checked the referenced durable grant and
    /// exact capability in the control plane.
    pub fn mint(
        &self,
        access_grant_id: String,
        subject: AccountId,
        device: DeviceId,
        stream: StreamKind,
        nonce: String,
        ttl: Duration,
    ) -> Result<SessionGrant, SessionDenial> {
        if nonce.trim().len() < 16 || ttl <= Duration::zero() {
            return Err(SessionDenial::GrantMissing);
        }
        let mut next = self
            .next_id
            .lock()
            .map_err(|_| SessionDenial::SessionClosed)?;
        let grant = SessionGrant {
            id: format!("session-grant-{}", *next),
            access_grant_id,
            subject,
            device,
            stream,
            nonce,
            expires_at: Utc::now() + ttl,
            single_use: true,
        };
        *next += 1;
        self.grants
            .lock()
            .map_err(|_| SessionDenial::SessionClosed)?
            .insert(grant.id.clone(), grant.clone());
        Ok(grant)
    }
    pub fn open(
        &self,
        grant_id: &str,
        nonce: &str,
        subject: &AccountId,
        device: &DeviceId,
        stream: StreamKind,
    ) -> Result<(String, LoopbackSessionPair), SessionDenial> {
        self.open_bound(grant_id, nonce, subject, device, stream, None)
    }
    /// Opens a one-use session offer while binding it to the exact durable
    /// grant that was re-authorized at the Tauri boundary.
    pub fn open_for_access_grant(
        &self,
        grant_id: &str,
        nonce: &str,
        subject: &AccountId,
        device: &DeviceId,
        stream: StreamKind,
        access_grant_id: &str,
    ) -> Result<(String, LoopbackSessionPair), SessionDenial> {
        self.open_bound(
            grant_id,
            nonce,
            subject,
            device,
            stream,
            Some(access_grant_id),
        )
    }
    fn open_bound(
        &self,
        grant_id: &str,
        nonce: &str,
        subject: &AccountId,
        device: &DeviceId,
        stream: StreamKind,
        expected_access_grant: Option<&str>,
    ) -> Result<(String, LoopbackSessionPair), SessionDenial> {
        let mut grants = self
            .grants
            .lock()
            .map_err(|_| SessionDenial::SessionClosed)?;
        let grant = match grants.get(grant_id).cloned() {
            Some(grant) => grant,
            None if self
                .used
                .lock()
                .map_err(|_| SessionDenial::SessionClosed)?
                .contains(grant_id) =>
            {
                return Err(SessionDenial::GrantAlreadyUsed);
            }
            None => return Err(SessionDenial::GrantMissing),
        };
        if grant.expires_at <= Utc::now() {
            return Err(SessionDenial::GrantExpired);
        }
        if grant.nonce != nonce {
            return Err(SessionDenial::NonceMismatch);
        }
        if &grant.subject != subject {
            return Err(SessionDenial::SubjectMismatch);
        }
        if &grant.device != device {
            return Err(SessionDenial::DeviceMismatch);
        }
        if grant.stream != stream {
            return Err(SessionDenial::StreamNotGranted);
        }
        if expected_access_grant.is_some_and(|id| id != grant.access_grant_id) {
            return Err(SessionDenial::AccessGrantMismatch);
        }
        // Consume only after every binding check succeeds. A wrong nonce must
        // not let an unauthenticated caller burn somebody else's grant.
        grants.remove(grant_id);
        drop(grants);
        self.used
            .lock()
            .map_err(|_| SessionDenial::SessionClosed)?
            .insert(grant_id.to_string());
        let (cancel, rx) = watch::channel(false);
        let mut next = self
            .next_id
            .lock()
            .map_err(|_| SessionDenial::SessionClosed)?;
        let id = format!("local-session-{}", *next);
        *next += 1;
        self.active
            .lock()
            .map_err(|_| SessionDenial::SessionClosed)?
            .insert(
                id.clone(),
                ActiveSession {
                    access_grant_id: grant.access_grant_id,
                    cancel,
                },
            );
        Ok((id, loopback_pair(rx)))
    }
    pub fn revoke_access_grant(&self, access_grant_id: &str) {
        if let Ok(mut grants) = self.grants.lock() {
            grants.retain(|_, grant| grant.access_grant_id != access_grant_id);
        }
        if let Ok(mut active) = self.active.lock() {
            active.retain(|_, session| {
                if session.access_grant_id == access_grant_id {
                    let _ = session.cancel.send(true);
                    false
                } else {
                    true
                }
            });
        }
    }
    /// Closes every local session when the owning endpoint is stopped or the
    /// control-plane identity is discarded.
    pub fn revoke_all(&self) {
        if let Ok(mut grants) = self.grants.lock() {
            grants.clear();
        }
        if let Ok(mut active) = self.active.lock() {
            for (_, session) in active.drain() {
                let _ = session.cancel.send(true);
            }
        }
    }
    pub fn close(&self, id: &str) -> Result<(), SessionDenial> {
        let session = self
            .active
            .lock()
            .map_err(|_| SessionDenial::SessionClosed)?
            .remove(id)
            .ok_or(SessionDenial::SessionMissing)?;
        let _ = session.cancel.send(true);
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct PortTarget {
    pub host: String,
    pub port: u16,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PortAllowlist {
    allowed: BTreeSet<PortTarget>,
}
impl PortAllowlist {
    pub fn new(targets: impl IntoIterator<Item = PortTarget>) -> Result<Self, SessionDenial> {
        let mut allowed = BTreeSet::new();
        for target in targets {
            let target = normalize_target(target)?;
            allowed.insert(target);
        }
        Ok(Self { allowed })
    }
    pub fn permits(&self, target: &PortTarget) -> bool {
        normalize_target(target.clone())
            .map(|t| self.allowed.contains(&t))
            .unwrap_or(false)
    }
}
fn normalize_target(mut target: PortTarget) -> Result<PortTarget, SessionDenial> {
    target.host = target
        .host
        .trim()
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    if target.port == 0
        || target.host.is_empty()
        || target.host.len() > 253
        || !target
            .host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err(SessionDenial::InvalidTarget);
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ids() -> (AccountId, DeviceId) {
        (AccountId("acct-1".into()), DeviceId("AX-1".into()))
    }
    #[tokio::test]
    async fn loopback_delivers_control_and_terminal() {
        let gate = SessionGate::default();
        let (subject, device) = ids();
        let offer = gate
            .mint(
                "grant-1".into(),
                subject.clone(),
                device.clone(),
                StreamKind::Terminal,
                "a sufficiently unpredictable nonce".into(),
                Duration::minutes(1),
            )
            .unwrap();
        let (_, pair) = gate
            .open(
                &offer.id,
                &offer.nonce,
                &subject,
                &device,
                StreamKind::Terminal,
            )
            .unwrap();
        pair.initiator
            .send(StreamKind::Control, b"mouse".to_vec())
            .await
            .unwrap();
        assert_eq!(
            pair.acceptor.recv(StreamKind::Control).await.unwrap(),
            SessionFrame {
                stream: StreamKind::Control,
                bytes: b"mouse".to_vec()
            }
        );
    }
    #[tokio::test]
    async fn grants_are_one_use_and_nonce_bound() {
        let gate = SessionGate::default();
        let (subject, device) = ids();
        let offer = gate
            .mint(
                "grant-1".into(),
                subject.clone(),
                device.clone(),
                StreamKind::Terminal,
                "a sufficiently unpredictable nonce".into(),
                Duration::minutes(1),
            )
            .unwrap();
        assert_eq!(
            gate.open(
                &offer.id,
                "wrong nonce",
                &subject,
                &device,
                StreamKind::Terminal
            )
            .err(),
            Some(SessionDenial::NonceMismatch)
        );
        assert_eq!(
            gate.open(
                &offer.id,
                &offer.nonce,
                &subject,
                &device,
                StreamKind::Terminal
            )
            .err(),
            None
        );
        assert_eq!(
            gate.open(
                &offer.id,
                &offer.nonce,
                &subject,
                &device,
                StreamKind::Terminal
            )
            .err(),
            Some(SessionDenial::GrantAlreadyUsed)
        );
    }
    #[tokio::test]
    async fn revocation_terminates_active_pair() {
        let gate = SessionGate::default();
        let (subject, device) = ids();
        let offer = gate
            .mint(
                "grant-1".into(),
                subject.clone(),
                device.clone(),
                StreamKind::Terminal,
                "a sufficiently unpredictable nonce".into(),
                Duration::minutes(1),
            )
            .unwrap();
        let (_, pair) = gate
            .open(
                &offer.id,
                &offer.nonce,
                &subject,
                &device,
                StreamKind::Terminal,
            )
            .unwrap();
        gate.revoke_access_grant("grant-1");
        assert_eq!(
            pair.initiator
                .send(StreamKind::Terminal, b"ls".to_vec())
                .await,
            Err(SessionDenial::SessionClosed)
        );
    }
    #[tokio::test]
    async fn global_revocation_terminates_every_active_pair() {
        let gate = SessionGate::default();
        let (subject, device) = ids();
        let offer = gate
            .mint(
                "grant-1".into(),
                subject.clone(),
                device.clone(),
                StreamKind::Terminal,
                "a sufficiently unpredictable nonce".into(),
                Duration::minutes(1),
            )
            .unwrap();
        let (_, pair) = gate
            .open(
                &offer.id,
                &offer.nonce,
                &subject,
                &device,
                StreamKind::Terminal,
            )
            .unwrap();
        gate.revoke_all();
        assert_eq!(
            pair.initiator
                .send(StreamKind::Terminal, b"ls".to_vec())
                .await,
            Err(SessionDenial::SessionClosed)
        );
    }
    #[test]
    fn expired_offer_is_rejected_before_a_pair_is_created() {
        let gate = SessionGate::default();
        let (subject, device) = ids();
        let offer = gate
            .mint(
                "grant-1".into(),
                subject.clone(),
                device.clone(),
                StreamKind::Sftp,
                "a sufficiently unpredictable nonce".into(),
                Duration::milliseconds(1),
            )
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert_eq!(
            gate.open(&offer.id, &offer.nonce, &subject, &device, StreamKind::Sftp,)
                .err(),
            Some(SessionDenial::GrantExpired)
        );
    }
    #[test]
    fn qos_queues_bound_bulk_without_consuming_control_capacity() {
        let (_, cancelled) = watch::channel(false);
        let pair = loopback_pair(cancelled);
        for index in 0..StreamKind::Bulk.queue_capacity() {
            assert!(pair
                .initiator
                .try_send(StreamKind::Bulk, vec![index as u8])
                .is_ok());
        }
        assert!(matches!(
            pair.initiator.try_send(StreamKind::Bulk, vec![99]),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        assert!(pair
            .initiator
            .try_send(StreamKind::Control, b"priority".to_vec())
            .is_ok());
    }
    #[test]
    fn port_targets_are_exact_allowlist_entries() {
        let list = PortAllowlist::new([PortTarget {
            host: "db.internal".into(),
            port: 5432,
        }])
        .unwrap();
        assert!(list.permits(&PortTarget {
            host: "DB.INTERNAL".into(),
            port: 5432
        }));
        assert!(!list.permits(&PortTarget {
            host: "db.internal".into(),
            port: 5433
        }));
    }
}
