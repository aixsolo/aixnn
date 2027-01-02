//! Single implementation for the platform and standalone TLS relays.
//! Each pair uses two outbound connections. No AI gateway or TUN is involved.
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, Request,
    },
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, RequestExt,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{
    sync::{oneshot, watch, Semaphore},
    time::timeout,
};

/// Sentinel expiry timestamp representing a non-expiring Orca pairing link.
/// Revocation is enforced explicitly via the hub revocation set.
pub const NO_EXPIRY: i64 = i64::MAX;

/// Keepalive interval stays well below Cloudflare Proxy's 100s idle WebSocket timeout.
const WS_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

type Id = [u8; 16];

struct Slot {
    nonce: uuid::Uuid,
    host: bool,
    waiting: oneshot::Sender<WebSocket>,
}

struct Room {
    hosted: bool,
    queue: VecDeque<Slot>,
    // Broadcasts immediate teardown to waiting and active sockets when a link is revoked.
    cancel: watch::Sender<bool>,
}

impl Room {
    fn new() -> Self {
        let (cancel, _) = watch::channel(false);
        Self {
            hosted: false,
            queue: VecDeque::new(),
            cancel,
        }
    }
}

#[derive(Clone)]
pub struct Hub {
    key: [u8; 32],
    rooms: Arc<Mutex<HashMap<Id, Weak<Mutex<Room>>>>>,
    revoked: Arc<Mutex<HashSet<Id>>>,
    capacity: Arc<Semaphore>,
}

fn signature(key: &[u8; 32], data: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(b"aixnn-orca-pair-v1\0");
    mac.update(data);
    mac
}

/// Issue a signed Orca pairing ticket bound to an explicit room UUID so the
/// control plane can track metadata and revoke the ticket without storing it.
pub fn ticket_with_id(key: &[u8; 32], id: uuid::Uuid, expires: i64) -> String {
    let mut data = id.as_bytes().to_vec();
    data.extend_from_slice(&expires.to_be_bytes());
    let tag = signature(key, &data).finalize().into_bytes();
    data.extend_from_slice(&tag);
    format!("orc1_{}", B64.encode(data))
}

pub fn ticket(key: &[u8; 32], expires: i64) -> String {
    ticket_with_id(key, uuid::Uuid::new_v4(), expires)
}

fn verify(key: &[u8; 32], ticket: &str) -> Option<Id> {
    if ticket.len() != 80 {
        return None;
    }
    let data = B64.decode(ticket.strip_prefix("orc1_")?).ok()?;
    if data.len() != 56 {
        return None;
    }
    signature(key, &data[..24]).verify_slice(&data[24..]).ok()?;
    let expires = i64::from_be_bytes(data[16..24].try_into().ok()?);
    if expires != NO_EXPIRY && expires <= chrono::Utc::now().timestamp() {
        return None;
    }
    data[..16].try_into().ok()
}

impl Hub {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key,
            rooms: Default::default(),
            revoked: Default::default(),
            capacity: Arc::new(Semaphore::new(2048)),
        }
    }

    pub fn is_revoked(&self, id: &Id) -> bool {
        self.revoked.lock().is_ok_and(|set| set.contains(id))
    }

    /// Immediately reject future upgrades and tear down any waiting/active sockets for `id`.
    #[allow(dead_code)]
    pub fn revoke(&self, id: uuid::Uuid) {
        let key = *id.as_bytes();
        if let Ok(mut set) = self.revoked.lock() {
            set.insert(key);
        }
        let room = self
            .rooms
            .lock()
            .ok()
            .and_then(|rooms| rooms.get(&key).and_then(Weak::upgrade));
        if let Some(room) = room {
            if let Ok(mut state) = room.lock() {
                let _ = state.cancel.send_replace(true);
                state.queue.clear();
            }
        }
    }

    /// Replace the local revocation snapshot with the authoritative control-plane list
    /// and immediately cancel any live room whose ID is newly revoked.
    pub fn sync_revocations(&self, ids: impl IntoIterator<Item = uuid::Uuid>) {
        let next: HashSet<Id> = ids.into_iter().map(|id| *id.as_bytes()).collect();
        if let Ok(mut set) = self.revoked.lock() {
            *set = next.clone();
        }
        let live_rooms: Vec<Arc<Mutex<Room>>> = self
            .rooms
            .lock()
            .ok()
            .map(|rooms| {
                rooms
                    .iter()
                    .filter(|(id, _)| next.contains(*id))
                    .filter_map(|(_, weak)| weak.upgrade())
                    .collect()
            })
            .unwrap_or_default();
        for room in live_rooms {
            if let Ok(mut state) = room.lock() {
                let _ = state.cancel.send_replace(true);
                state.queue.clear();
            }
        }
    }

    async fn pair(self, id: Id, mut first: WebSocket, host: bool) {
        if self.is_revoked(&id) {
            return;
        }
        let nonce = uuid::Uuid::new_v4();
        let (tx, mut rx) = oneshot::channel();
        let room = {
            let Ok(mut rooms) = self.rooms.lock() else {
                return;
            };
            rooms.retain(|_, room| room.strong_count() > 0);
            rooms.get(&id).and_then(Weak::upgrade).unwrap_or_else(|| {
                let room = Arc::new(Mutex::new(Room::new()));
                rooms.insert(id, Arc::downgrade(&room));
                room
            })
        };
        let mut cancel_rx = {
            // Re-check revocation under the room lock to avoid racing with `revoke()`.
            let Ok(mut state) = room.lock() else { return };
            if self.is_revoked(&id) || *state.cancel.borrow() {
                return;
            }
            let cancel_rx = state.cancel.subscribe();
            // Standard two-dial peers remain symmetric. Once a native Orca host
            // joins, simultaneous phone sockets must only match host sockets.
            state.hosted |= host;
            while let Some(i) = state
                .queue
                .iter()
                .position(|s| !state.hosted || s.host != host)
            {
                let Some(slot) = state.queue.remove(i) else {
                    return;
                };
                match slot.waiting.send(first) {
                    Ok(()) => return,
                    Err(socket) => first = socket,
                }
            }
            if state.queue.len() >= 128 {
                return;
            }
            state.queue.push_back(Slot {
                nonce,
                host,
                waiting: tx,
            });
            cancel_rx
        };
        // Preserve an early Orca hello without injecting any relay control frames.
        // Send WebSocket pings periodically so Cloudflare Proxy does not drop idle waiting sockets.
        let mut early = Vec::new();
        let mut bytes = 0;
        let mut keepalive = tokio::time::interval(WS_KEEPALIVE_INTERVAL);
        keepalive.tick().await;
        let client = timeout(Duration::from_secs(120), async {
            loop {
                tokio::select! {
                    biased;
                    changed = cancel_rx.changed() => {
                        if changed.is_err() || *cancel_rx.borrow() {
                            return None;
                        }
                    }
                    socket = &mut rx => return socket.ok(),
                    _ = keepalive.tick() => {
                        if !send(Message::Ping(Vec::new()), &mut first).await {
                            return None;
                        }
                    }
                    msg = first.recv() => match msg {
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                        Some(Ok(data @ (Message::Text(_) | Message::Binary(_)))) => {
                            bytes += match &data {
                                Message::Text(s) => s.len(),
                                Message::Binary(b) => b.len(),
                                _ => 0,
                            };
                            if bytes > 65536 || early.len() >= 16 { return None; }
                            early.push(data);
                        }
                        _ => return None,
                    }
                }
            }
        })
        .await
        .ok()
        .flatten();
        if let Ok(mut state) = room.lock() {
            state.queue.retain(|slot| slot.nonce != nonce);
        }
        let Some(mut second) = client else {
            return;
        };
        if self.is_revoked(&id) || *cancel_rx.borrow() {
            return;
        }
        for msg in early {
            if !send(msg, &mut second).await {
                return;
            }
        }
        let mut active_keepalive = tokio::time::interval(WS_KEEPALIVE_INTERVAL);
        active_keepalive.tick().await;
        loop {
            let sent = tokio::select! {
                changed = cancel_rx.changed() => {
                    if changed.is_err() || *cancel_rx.borrow() {
                        break;
                    }
                    true
                }
                _ = active_keepalive.tick() => {
                    send(Message::Ping(Vec::new()), &mut first).await
                        && send(Message::Ping(Vec::new()), &mut second).await
                }
                msg = first.recv() => forward(msg, &mut second).await,
                msg = second.recv() => forward(msg, &mut first).await,
            };
            if !sent {
                break;
            }
        }
    }
}

async fn send(msg: Message, dest: &mut WebSocket) -> bool {
    matches!(
        timeout(Duration::from_secs(30), dest.send(msg)).await,
        Ok(Ok(()))
    )
}

async fn forward(msg: Option<Result<Message, axum::Error>>, dest: &mut WebSocket) -> bool {
    match msg {
        Some(Ok(data @ (Message::Text(_) | Message::Binary(_)))) => send(data, dest).await,
        Some(Ok(Message::Ping(_) | Message::Pong(_))) => true,
        _ => false,
    }
}

#[derive(serde::Deserialize)]
struct Params {
    token: String,
}

#[allow(dead_code)]
pub async fn intercept(
    axum::extract::State(hub): axum::extract::State<Hub>,
    req: Request,
    next: axum::middleware::Next,
) -> Response {
    if req.uri().path() == "/ws/orca"
        && Query::<Params>::try_from_uri(req.uri()).is_ok_and(|p| p.token.starts_with("orc1_"))
    {
        return endpoint(Extension(hub), req).await;
    }
    next.run(req).await
}

pub async fn endpoint(Extension(hub): Extension<Hub>, mut req: Request) -> Response {
    let Some(id) = Query::<Params>::try_from_uri(req.uri())
        .ok()
        .and_then(|p| verify(&hub.key, &p.token))
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if hub.is_revoked(&id) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let host = req
        .headers()
        .get("x-orca-host")
        .is_some_and(|value| value == "1");
    let Ok(ws) = req.extract_parts::<WebSocketUpgrade>().await else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(permit) = hub.capacity.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    ws.max_message_size(8 * 1024 * 1024 + 64)
        .max_frame_size(8 * 1024 * 1024 + 64)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            hub.pair(id, socket, host).await;
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_expiring_and_permanent_tokens() {
        let key = [1; 32];
        let t = ticket(&key, chrono::Utc::now().timestamp() + 60);
        assert!(verify(&key, &t).is_some());
        assert!(verify(&[2; 32], &t).is_none());
        assert!(verify(&key, &ticket(&key, 0)).is_none());

        let id = uuid::Uuid::new_v4();
        let permanent = ticket_with_id(&key, id, NO_EXPIRY);
        assert_eq!(verify(&key, &permanent), Some(*id.as_bytes()));
    }

    #[test]
    fn revoke_and_sync_revocations() {
        let hub = Hub::new([3; 32]);
        let a = uuid::Uuid::new_v4();
        let b = uuid::Uuid::new_v4();
        let c = uuid::Uuid::new_v4();
        assert!(!hub.is_revoked(a.as_bytes()));
        hub.revoke(a);
        assert!(hub.is_revoked(a.as_bytes()));
        assert!(!hub.is_revoked(b.as_bytes()));

        hub.sync_revocations([b, c]);
        assert!(!hub.is_revoked(a.as_bytes()));
        assert!(hub.is_revoked(b.as_bytes()));
        assert!(hub.is_revoked(c.as_bytes()));
    }
}
