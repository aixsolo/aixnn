//! Explicit, display-scoped collaboration metadata. This module never injects
//! input. Desktop input retains its exact-grant mouse/keyboard authorization;
//! collaborators share control and the most recent admitted input takes effect.
use crate::ctun::{CtunConnection, CtunFrame, CtunStreamKind, GrantBinding};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
pub const PREFIX: &[u8] = b"AIXCOL1\n";
const REQUEST_LIMIT: usize = 8192;
const RESPONSE_LIMIT: usize = 65536;
const IDLE: Duration = Duration::from_secs(15);
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Point {
    pub x: u16,
    pub y: u16,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Join,
    Poll,
    Update {
        sequence: u64,
        cursor: Option<Point>,
        stroke: Option<Vec<Point>>,
    },
    Leave,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Request {
    pub request_id: String,
    pub collaboration_id: String,
    pub display_index: u32,
    #[serde(flatten)]
    pub operation: Operation,
}
impl Request {
    pub fn validate(&self) -> Result<(), String> {
        let valid = |id: &str| {
            !id.is_empty()
                && id.len() <= 96
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        };
        if !valid(&self.request_id) || !valid(&self.collaboration_id) || self.display_index > 255 {
            return Err("Invalid collaboration identity or display".into());
        }
        if matches!(&self.operation, Operation::Update { sequence, stroke, .. } if *sequence == 0 || stroke.as_ref().is_some_and(|points| points.len() > 64))
        {
            return Err("Collaboration update exceeds bounds".into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Participant {
    pub participant_id: u32,
    pub cursor: Option<Point>,
    pub stroke: Vec<Point>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub request_id: String,
    pub collaboration_id: String,
    pub display_index: u32,
    pub participant_id: u32,
    pub participants: Vec<Participant>,
    pub shared_control: bool,
}
struct Session {
    binding: GrantBinding,
    display: u32,
    participant: u32,
    expires_at: u64,
    authorization: Arc<AtomicBool>,
    last_seen: Instant,
    cursor_at: Instant,
    stroke_at: Instant,
    cursor: Option<Point>,
    stroke: Vec<Point>,
    sequence: u64,
}
#[derive(Default)]
struct Inner {
    sessions: HashMap<String, Session>,
    stopped: HashMap<(GrantBinding, String), u64>,
    next_participant: u32,
    reject_new_until: u64,
}
impl Inner {
    fn prune(&mut self) {
        let now = unix_now();
        self.stopped.retain(|_, expires| *expires > now);
        let ids: Vec<_> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                s.expires_at <= now
                    || !s.authorization.load(Ordering::Acquire)
                    || s.last_seen.elapsed() >= IDLE
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            if let Some(session) = self.sessions.remove(&id) {
                self.tombstone(session.binding, id);
            }
        }
    }
    fn tombstone(&mut self, binding: GrantBinding, id: String) {
        if self.stopped.len() >= 2048 {
            self.reject_new_until = unix_now() + 3600;
        } else {
            self.stopped.insert((binding, id), unix_now() + 3600);
        }
    }
}
#[derive(Default)]
pub struct CollaborationManager {
    inner: Mutex<Inner>,
}
impl CollaborationManager {
    /// Caller authorizes the collaboration permission on this exact binding
    /// before every action and rechecks before returning the snapshot.
    pub fn execute(
        &self,
        binding: &GrantBinding,
        expires_at: u64,
        authorization: Arc<AtomicBool>,
        mouse_allowed: bool,
        request: &Request,
    ) -> Result<Snapshot, String> {
        request.validate()?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "Collaboration state unavailable")?;
        inner.prune();
        let id = &request.collaboration_id;
        if inner
            .sessions
            .get(id)
            .is_some_and(|s| &s.binding != binding || s.display != request.display_index)
        {
            return Err("Collaboration binding or display mismatch".into());
        }
        if matches!(request.operation, Operation::Leave) {
            inner.sessions.remove(id);
            inner.tombstone(binding.clone(), id.clone());
            return Ok(Snapshot {
                request_id: request.request_id.clone(),
                collaboration_id: id.clone(),
                display_index: request.display_index,
                participant_id: 0,
                participants: Vec::new(),
                shared_control: true,
            });
        }
        if expires_at <= unix_now()
            || !authorization.load(Ordering::Acquire)
            || inner.stopped.contains_key(&(binding.clone(), id.clone()))
        {
            return Err("Collaboration authorization ended".into());
        }
        if matches!(request.operation, Operation::Join) && !inner.sessions.contains_key(id) {
            if inner.reject_new_until > unix_now() || inner.sessions.len() >= 32 {
                return Err("Collaboration participant limit reached".into());
            }
            inner.next_participant = inner
                .next_participant
                .checked_add(1)
                .ok_or("Collaboration identity exhausted")?;
            let participant = inner.next_participant;
            let now = Instant::now();
            inner.sessions.insert(
                id.clone(),
                Session {
                    binding: binding.clone(),
                    display: request.display_index,
                    participant,
                    expires_at,
                    authorization,
                    last_seen: now,
                    cursor_at: now,
                    stroke_at: now,
                    cursor: None,
                    stroke: Vec::new(),
                    sequence: 0,
                },
            );
        }
        let session = inner
            .sessions
            .get_mut(id)
            .ok_or("Join collaboration before polling")?;
        if let Operation::Update {
            sequence,
            cursor,
            stroke,
        } = &request.operation
        {
            if !mouse_allowed {
                return Err("Mouse permission is required to share a pointer or annotation".into());
            }
            if *sequence <= session.sequence {
                return Err("Collaboration update replayed".into());
            }
            session.sequence = *sequence;
            session.cursor = *cursor;
            session.cursor_at = Instant::now();
            if let Some(points) = stroke {
                session.stroke.clone_from(points);
                session.stroke_at = Instant::now();
            }
        }
        session.last_seen = Instant::now();
        let participant_id = session.participant;
        let participants = inner
            .sessions
            .values()
            .filter(|s| s.display == request.display_index)
            .map(|s| Participant {
                participant_id: s.participant,
                cursor: if s.cursor_at.elapsed() < Duration::from_secs(3) {
                    s.cursor
                } else {
                    None
                },
                stroke: if s.stroke_at.elapsed() < Duration::from_secs(60) {
                    s.stroke.clone()
                } else {
                    Vec::new()
                },
            })
            .collect();
        Ok(Snapshot {
            request_id: request.request_id.clone(),
            collaboration_id: id.clone(),
            display_index: request.display_index,
            participant_id,
            participants,
            shared_control: true,
        })
    }
    pub fn cancel_binding(&self, binding: &GrantBinding) {
        if let Ok(mut inner) = self.inner.lock() {
            let ids: Vec<_> = inner
                .sessions
                .iter()
                .filter(|(_, s)| &s.binding == binding)
                .map(|(id, _)| id.clone())
                .collect();
            for id in ids {
                inner.sessions.remove(&id);
                inner.tombstone(binding.clone(), id);
            }
        }
    }
    pub fn cancel_all(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            let sessions = std::mem::take(&mut inner.sessions);
            for (id, s) in sessions {
                inner.tombstone(s.binding, id);
            }
        }
    }
    pub fn cleanup_expired(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.prune();
        }
    }
}
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub async fn handle_frame(
    manager: Arc<CollaborationManager>,
    frame: CtunFrame,
    expires_at: u64,
    authorization: Arc<AtomicBool>,
    mouse_allowed: bool,
) -> Result<CtunFrame, String> {
    if frame.kind != CtunStreamKind::Media
        || !frame.payload.starts_with(PREFIX)
        || frame.payload.len() > REQUEST_LIMIT
    {
        return Err("Invalid collaboration frame".into());
    }
    let request: Request = serde_json::from_slice(&frame.payload[PREFIX.len()..])
        .map_err(|_| "Invalid collaboration request")?;
    let response = manager.execute(
        &frame.binding,
        expires_at,
        authorization,
        mouse_allowed,
        &request,
    )?;
    let mut payload = PREFIX.to_vec();
    payload.extend(serde_json::to_vec(&response).map_err(|_| "Collaboration encode failed")?);
    if payload.len() > RESPONSE_LIMIT {
        return Err("Collaboration snapshot exceeds limit".into());
    }
    Ok(CtunFrame {
        kind: CtunStreamKind::Media,
        binding: frame.binding,
        payload,
    })
}
pub async fn request(
    connection: &CtunConnection,
    binding: GrantBinding,
    request: Request,
) -> Result<Snapshot, String> {
    request.validate()?;
    let mut payload = PREFIX.to_vec();
    payload.extend(serde_json::to_vec(&request).map_err(|_| "Invalid collaboration request")?);
    if payload.len() > REQUEST_LIMIT {
        return Err("Collaboration request exceeds limit".into());
    }
    connection
        .send(CtunFrame {
            kind: CtunStreamKind::Media,
            binding: binding.clone(),
            payload,
        })
        .await
        .map_err(|e| e.to_string())?;
    let frame = connection
        .recv_bound(&binding)
        .await
        .map_err(|e| e.to_string())?;
    crate::tool_response::check(&frame.payload)?;
    if frame.kind != CtunStreamKind::Media
        || !frame.payload.starts_with(PREFIX)
        || frame.payload.len() > RESPONSE_LIMIT
    {
        return Err("Invalid collaboration response".into());
    }
    let snapshot: Snapshot = serde_json::from_slice(&frame.payload[PREFIX.len()..])
        .map_err(|_| "Invalid collaboration snapshot")?;
    if snapshot.request_id != request.request_id
        || snapshot.collaboration_id != request.collaboration_id
        || snapshot.display_index != request.display_index
        || !snapshot.shared_control
        || snapshot.participants.len() > 32
        || snapshot.participants.iter().any(|p| p.stroke.len() > 64)
    {
        return Err("Collaboration response identity or bounds mismatch".into());
    }
    Ok(snapshot)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn binding(id: &str) -> GrantBinding {
        GrantBinding {
            session_grant_id: id.into(),
            access_grant_id: id.into(),
            nonce: id.into(),
        }
    }
    fn req(id: &str, display: u32, operation: Operation) -> Request {
        Request {
            request_id: "request".into(),
            collaboration_id: id.into(),
            display_index: display,
            operation,
        }
    }
    fn execute(
        m: &CollaborationManager,
        b: &str,
        r: Request,
        mouse: bool,
    ) -> Result<Snapshot, String> {
        m.execute(
            &binding(b),
            unix_now() + 60,
            Arc::new(AtomicBool::new(true)),
            mouse,
            &r,
        )
    }
    #[test]
    fn wire_roundtrip_and_unknown_operations() {
        let join = req("one", 0, Operation::Join);
        let bytes = serde_json::to_vec(&join).unwrap();
        let decoded: Request = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded.display_index, 0);
        assert!(serde_json::from_str::<Request>(r#"{"request_id":"r","collaboration_id":"c","display_index":0,"operation":"update","sequence":1,"cursor":{"x":65536,"y":0},"stroke":null}"#).is_err());
    }
    #[test]
    fn independent_grants_share_only_the_same_display() {
        let m = CollaborationManager::default();
        execute(&m, "a", req("one", 0, Operation::Join), true).unwrap();
        execute(&m, "b", req("two", 0, Operation::Join), true).unwrap();
        let other = execute(&m, "c", req("three", 1, Operation::Join), true).unwrap();
        assert_eq!(other.participants.len(), 1);
        let point = Point { x: 32768, y: 500 };
        execute(
            &m,
            "a",
            req(
                "one",
                0,
                Operation::Update {
                    sequence: 1,
                    cursor: Some(point),
                    stroke: Some(vec![point]),
                },
            ),
            true,
        )
        .unwrap();
        let shared = execute(&m, "b", req("two", 0, Operation::Poll), false).unwrap();
        assert_eq!(shared.participants.len(), 2);
        assert!(shared
            .participants
            .iter()
            .any(|p| p.cursor == Some(point) && p.stroke == vec![point]));
        assert!(execute(&m, "b", req("two", 1, Operation::Poll), true).is_err());
        assert!(execute(&m, "b", req("one", 0, Operation::Poll), true).is_err());
    }
    #[test]
    fn mouse_replay_size_expiry_and_revocation_fail_closed() {
        let m = CollaborationManager::default();
        let token = Arc::new(AtomicBool::new(true));
        m.execute(
            &binding("a"),
            unix_now() + 60,
            token.clone(),
            false,
            &req("one", 0, Operation::Join),
        )
        .unwrap();
        let update = || {
            req(
                "one",
                0,
                Operation::Update {
                    sequence: 1,
                    cursor: Some(Point { x: 0, y: 65535 }),
                    stroke: None,
                },
            )
        };
        assert!(execute(&m, "a", update(), false).is_err());
        execute(&m, "a", update(), true).unwrap();
        assert!(execute(&m, "a", update(), true).is_err());
        assert!(req(
            "one",
            0,
            Operation::Update {
                sequence: 2,
                cursor: None,
                stroke: Some(vec![Point { x: 0, y: 0 }; 65])
            }
        )
        .validate()
        .is_err());
        token.store(false, Ordering::Release);
        assert!(execute(&m, "a", req("one", 0, Operation::Poll), true).is_err());
        assert!(m
            .execute(
                &binding("b"),
                unix_now() - 1,
                Arc::new(AtomicBool::new(true)),
                true,
                &req("two", 0, Operation::Join)
            )
            .is_err());
        execute(&m, "c", req("three", 0, Operation::Join), true).unwrap();
        m.cancel_binding(&binding("c"));
        assert!(execute(&m, "c", req("three", 0, Operation::Join), true).is_err());
    }
    #[test]
    fn leave_idle_and_metadata_ttl_cleanup() {
        let m = CollaborationManager::default();
        execute(&m, "a", req("one", 0, Operation::Join), true).unwrap();
        {
            let mut inner = m.inner.lock().unwrap();
            let s = inner.sessions.get_mut("one").unwrap();
            s.cursor = Some(Point { x: 4, y: 5 });
            s.stroke = vec![Point { x: 4, y: 5 }];
            s.cursor_at = Instant::now() - Duration::from_secs(4);
            s.stroke_at = Instant::now() - Duration::from_secs(61);
        }
        let view = execute(&m, "a", req("one", 0, Operation::Poll), true).unwrap();
        assert!(view.participants[0].cursor.is_none());
        assert!(view.participants[0].stroke.is_empty());
        execute(&m, "a", req("one", 0, Operation::Leave), false).unwrap();
        assert!(execute(&m, "a", req("one", 0, Operation::Join), true).is_err());
        execute(&m, "b", req("two", 0, Operation::Join), true).unwrap();
        m.inner
            .lock()
            .unwrap()
            .sessions
            .get_mut("two")
            .unwrap()
            .last_seen = Instant::now() - IDLE;
        m.cleanup_expired();
        assert!(m.inner.lock().unwrap().sessions.is_empty());
    }
}
