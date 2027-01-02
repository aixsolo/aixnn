//! Duplex voice packets. Receiving audio and transmitting microphone audio are
//! separate, explicit local choices. No device capture starts in this module.
use crate::ctun::{CtunConnection, CtunFrame, CtunStreamKind, GrantBinding};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
pub const PREFIX: &[u8] = b"AIXVOI1\n";
pub const PACKET_SAMPLES: usize = 3840;
const MAX_WIRE: usize = 32 * 1024;
const MAX_BUFFER: usize = 9600; // newest 100 ms of stereo PCM
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VoiceRequest {
    pub request_id: String,
    #[serde(flatten)]
    pub operation: VoiceOperation,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum VoiceOperation {
    Start {
        voice_id: String,
    },
    Exchange {
        voice_id: String,
        sequence: u64,
        samples: Vec<i16>,
    },
    Stop {
        voice_id: String,
    },
}
impl VoiceOperation {
    pub fn voice_id(&self) -> &str {
        match self {
            Self::Start { voice_id }
            | Self::Exchange { voice_id, .. }
            | Self::Stop { voice_id } => voice_id,
        }
    }
}
impl VoiceRequest {
    pub fn validate(&self) -> Result<(), String> {
        for id in [&self.request_id, self.operation.voice_id()] {
            if id.is_empty()
                || id.len() > 96
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err("Invalid voice identity".into());
            }
        }
        if let VoiceOperation::Exchange { samples, .. } = &self.operation {
            validate_samples(samples)?;
        }
        Ok(())
    }
}
fn validate_samples(samples: &[i16]) -> Result<(), String> {
    if samples.len() > PACKET_SAMPLES || !samples.len().is_multiple_of(2) {
        Err("Voice packet exceeds stereo PCM bounds".into())
    } else {
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceState {
    Pending,
    Running,
    Stopped,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VoiceResponse {
    pub request_id: String,
    pub voice_id: String,
    pub state: VoiceState,
    pub sample_rate: u32,
    pub channels: u16,
    pub sequence: u64,
    pub samples: Vec<i16>,
    pub message: Option<String>,
}
#[derive(Clone, Debug, Serialize)]
pub struct IncomingVoice {
    pub voice_id: String,
    pub accepted: bool,
}
struct Session {
    binding: GrantBinding,
    expires_at: u64,
    authorization: Arc<AtomicBool>,
    accepted: bool,
    touched: Instant,
    received_sequence: Option<u64>,
    return_sequence: Option<u64>,
    incoming: VecDeque<i16>,
    outgoing: VecDeque<i16>,
    playback_sequence: u64,
    wire_sequence: u64,
}
#[derive(Default)]
struct Inner {
    sessions: HashMap<String, Session>,
    stopped: HashMap<(GrantBinding, String), Instant>,
    revoked: HashMap<GrantBinding, Instant>,
    reject_until: Option<Instant>,
}
#[derive(Default)]
pub struct VoiceManager {
    inner: Mutex<Inner>,
}
fn response(
    id: &str,
    request_id: &str,
    state: VoiceState,
    sequence: u64,
    samples: Vec<i16>,
) -> VoiceResponse {
    VoiceResponse {
        request_id: request_id.into(),
        voice_id: id.into(),
        state,
        sample_rate: 48000,
        channels: 2,
        sequence,
        samples,
        message: None,
    }
}
fn append(buffer: &mut VecDeque<i16>, samples: &[i16]) {
    let discard = (buffer.len() + samples.len()).saturating_sub(MAX_BUFFER);
    buffer.drain(..discard);
    buffer.extend(samples);
}
impl Inner {
    fn tombstone(&mut self, binding: GrantBinding, id: String) {
        if self.stopped.len() >= 2048 {
            self.reject_until = Some(Instant::now() + Duration::from_secs(3600));
        } else {
            self.stopped
                .insert((binding, id), Instant::now() + Duration::from_secs(3600));
        }
    }
    fn prune(&mut self) {
        let now = Instant::now();
        self.stopped.retain(|_, expires| *expires > now);
        self.revoked.retain(|_, expires| *expires > now);
        if self.reject_until.is_some_and(|expires| expires <= now) {
            self.reject_until = None;
        }
        let expired: Vec<_> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                s.touched.elapsed() > Duration::from_secs(10)
                    || s.expires_at <= unix_now()
                    || !s.authorization.load(Ordering::Acquire)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if let Some(s) = self.sessions.remove(&id) {
                self.tombstone(s.binding, id);
            }
        }
    }
}
impl VoiceManager {
    pub fn execute(
        &self,
        binding: &GrantBinding,
        expires_at: u64,
        authorization: Arc<AtomicBool>,
        request: &VoiceRequest,
    ) -> Result<VoiceResponse, String> {
        request.validate()?;
        let id = request.operation.voice_id();
        let mut inner = self.inner.lock().map_err(|_| "Voice state unavailable")?;
        inner.prune();
        if inner
            .sessions
            .get(id)
            .is_some_and(|s| &s.binding != binding)
        {
            return Err("Voice belongs to another authorization session".into());
        }
        if matches!(request.operation, VoiceOperation::Stop { .. }) {
            inner.sessions.remove(id);
            inner.tombstone(binding.clone(), id.into());
            return Ok(response(
                id,
                &request.request_id,
                VoiceState::Stopped,
                0,
                vec![],
            ));
        }
        if expires_at <= unix_now()
            || !authorization.load(Ordering::Acquire)
            || inner
                .reject_until
                .is_some_and(|expires| expires > Instant::now())
            || inner.revoked.contains_key(binding)
        {
            return Err("Voice authorization revoked".into());
        }
        if inner.stopped.contains_key(&(binding.clone(), id.into())) {
            return Ok(response(
                id,
                &request.request_id,
                VoiceState::Stopped,
                0,
                vec![],
            ));
        }
        if matches!(request.operation, VoiceOperation::Start { .. })
            && !inner.sessions.contains_key(id)
        {
            if !inner.sessions.is_empty() {
                return Err("Too many voice sessions".into());
            }
            inner.sessions.insert(
                id.into(),
                Session {
                    binding: binding.clone(),
                    expires_at,
                    authorization,
                    accepted: false,
                    touched: Instant::now(),
                    received_sequence: None,
                    return_sequence: None,
                    incoming: VecDeque::new(),
                    outgoing: VecDeque::new(),
                    playback_sequence: 0,
                    wire_sequence: 0,
                },
            );
        }
        let session = inner
            .sessions
            .get_mut(id)
            .ok_or("Voice session was not started")?;
        session.touched = Instant::now();
        if let VoiceOperation::Exchange {
            sequence, samples, ..
        } = &request.operation
        {
            if session
                .received_sequence
                .is_some_and(|last| *sequence <= last)
            {
                return Err("Voice sequence must increase".into());
            }
            session.received_sequence = Some(*sequence);
            if session.accepted {
                append(&mut session.incoming, samples);
            }
        }
        let samples = if session.accepted {
            let count = session.outgoing.len().min(PACKET_SAMPLES);
            session.outgoing.drain(..count).collect()
        } else {
            vec![]
        };
        session.wire_sequence += 1;
        Ok(response(
            id,
            &request.request_id,
            if session.accepted {
                VoiceState::Running
            } else {
                VoiceState::Pending
            },
            session.wire_sequence,
            samples,
        ))
    }
    pub fn binding_for(&self, id: &str) -> Option<(GrantBinding, u64, Arc<AtomicBool>)> {
        let mut inner = self.inner.lock().ok()?;
        inner.prune();
        inner
            .sessions
            .get(id)
            .map(|s| (s.binding.clone(), s.expires_at, s.authorization.clone()))
    }
    pub fn incoming(&self) -> Vec<IncomingVoice> {
        let Ok(mut inner) = self.inner.lock() else {
            return vec![];
        };
        inner.prune();
        inner
            .sessions
            .iter()
            .map(|(id, s)| IncomingVoice {
                voice_id: id.clone(),
                accepted: s.accepted,
            })
            .collect()
    }
    pub fn accept(&self, id: &str) -> Result<(), String> {
        let mut inner = self.inner.lock().map_err(|_| "Voice state unavailable")?;
        inner.prune();
        let s = inner.sessions.get_mut(id).ok_or("Voice session expired")?;
        s.accepted = true;
        Ok(())
    }
    pub fn poll(&self, id: &str) -> Result<VoiceResponse, String> {
        let mut inner = self.inner.lock().map_err(|_| "Voice state unavailable")?;
        inner.prune();
        let s = inner.sessions.get_mut(id).ok_or("Voice session expired")?;
        if !s.accepted {
            return Err("Accept voice playback first".into());
        }
        let count = s.incoming.len().min(PACKET_SAMPLES);
        let samples = s.incoming.drain(..count).collect();
        s.playback_sequence += 1;
        Ok(response(
            id,
            "local",
            VoiceState::Running,
            s.playback_sequence,
            samples,
        ))
    }
    pub fn push_return(&self, id: &str, sequence: u64, samples: &[i16]) -> Result<(), String> {
        validate_samples(samples)?;
        let mut inner = self.inner.lock().map_err(|_| "Voice state unavailable")?;
        inner.prune();
        let s = inner.sessions.get_mut(id).ok_or("Voice session expired")?;
        if !s.accepted {
            return Err("Accept voice playback first".into());
        }
        if s.return_sequence.is_some_and(|last| sequence <= last) {
            return Err("Voice return sequence must increase".into());
        }
        s.return_sequence = Some(sequence);
        append(&mut s.outgoing, samples);
        Ok(())
    }
    pub fn stop(&self, id: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            if let Some(s) = inner.sessions.remove(id) {
                inner.tombstone(s.binding, id.into());
            }
        }
    }
    pub fn cancel_binding(&self, binding: &GrantBinding) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.sessions.retain(|_, s| &s.binding != binding);
            if inner.revoked.len() >= 2048 {
                inner.reject_until = Some(Instant::now() + Duration::from_secs(3600));
            } else {
                inner
                    .revoked
                    .insert(binding.clone(), Instant::now() + Duration::from_secs(3600));
            }
        }
    }
    pub fn stop_binding(&self, binding: &GrantBinding) {
        if let Ok(mut inner) = self.inner.lock() {
            let ids: Vec<_> = inner
                .sessions
                .iter()
                .filter(|(_, session)| &session.binding == binding)
                .map(|(id, _)| id.clone())
                .collect();
            for id in ids {
                inner.sessions.remove(&id);
                inner.tombstone(binding.clone(), id);
            }
        }
    }
    pub fn cancel_all(&self) {
        let bindings = self
            .inner
            .lock()
            .map(|i| {
                i.sessions
                    .values()
                    .map(|s| s.binding.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for binding in bindings {
            self.cancel_binding(&binding);
        }
    }
    pub fn cleanup_expired(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.prune();
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(u64::MAX)
}
pub async fn handle_frame(
    manager: Arc<VoiceManager>,
    frame: CtunFrame,
    expires_at: u64,
    authorization: Arc<AtomicBool>,
) -> Result<CtunFrame, String> {
    if frame.kind != CtunStreamKind::Media
        || !frame.payload.starts_with(PREFIX)
        || frame.payload.len() > MAX_WIRE
    {
        return Err("Invalid voice frame".into());
    }
    let request: VoiceRequest = serde_json::from_slice(&frame.payload[PREFIX.len()..])
        .map_err(|_| "Invalid voice request")?;
    let response = manager.execute(&frame.binding, expires_at, authorization, &request)?;
    let mut payload = PREFIX.to_vec();
    payload.extend(serde_json::to_vec(&response).map_err(|_| "Unable to encode voice response")?);
    if payload.len() > MAX_WIRE {
        return Err("Voice response exceeds limit".into());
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
    request: VoiceRequest,
) -> Result<VoiceResponse, String> {
    request.validate()?;
    let mut payload = PREFIX.to_vec();
    payload.extend(serde_json::to_vec(&request).map_err(|_| "Invalid voice request")?);
    if payload.len() > MAX_WIRE {
        return Err("Voice request exceeds limit".into());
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
        || frame.payload.len() > MAX_WIRE
    {
        return Err("Invalid voice response".into());
    }
    let response: VoiceResponse = serde_json::from_slice(&frame.payload[PREFIX.len()..])
        .map_err(|_| "Invalid voice response")?;
    if response.request_id != request.request_id
        || response.voice_id != request.operation.voice_id()
        || response.sample_rate != 48000
        || response.channels != 2
    {
        return Err("Voice response identity mismatch".into());
    }
    validate_samples(&response.samples)?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn binding() -> GrantBinding {
        GrantBinding {
            session_grant_id: "voice-session".into(),
            access_grant_id: "voice-access".into(),
            nonce: "voice-nonce".into(),
        }
    }
    fn req(operation: VoiceOperation) -> VoiceRequest {
        VoiceRequest {
            request_id: "request".into(),
            operation,
        }
    }
    fn run(manager: &VoiceManager, operation: VoiceOperation) -> Result<VoiceResponse, String> {
        manager.execute(
            &binding(),
            unix_now() + 60,
            Arc::new(AtomicBool::new(true)),
            &req(operation),
        )
    }
    #[test]
    fn explicit_accept_duplex_bounded_and_stop_tombstone() {
        let manager = VoiceManager::default();
        assert_eq!(
            run(
                &manager,
                VoiceOperation::Start {
                    voice_id: "call".into()
                }
            )
            .unwrap()
            .state,
            VoiceState::Pending
        );
        run(
            &manager,
            VoiceOperation::Exchange {
                voice_id: "call".into(),
                sequence: 1,
                samples: vec![5; 3840],
            },
        )
        .unwrap();
        assert!(manager.poll("call").is_err());
        manager.accept("call").unwrap();
        assert!(
            manager.poll("call").unwrap().samples.is_empty(),
            "audio sent before accept is discarded"
        );
        for sequence in 2..12 {
            run(
                &manager,
                VoiceOperation::Exchange {
                    voice_id: "call".into(),
                    sequence,
                    samples: vec![sequence as i16; 3840],
                },
            )
            .unwrap();
        }
        assert!(
            manager.inner.lock().unwrap().sessions["call"]
                .incoming
                .len()
                <= MAX_BUFFER
        );
        assert_eq!(manager.poll("call").unwrap().samples.len(), 3840);
        manager.push_return("call", 1, &[7, 8]).unwrap();
        let packet = run(
            &manager,
            VoiceOperation::Exchange {
                voice_id: "call".into(),
                sequence: 12,
                samples: vec![],
            },
        )
        .unwrap();
        assert_eq!(packet.samples, vec![7, 8]);
        assert!(run(
            &manager,
            VoiceOperation::Exchange {
                voice_id: "call".into(),
                sequence: 12,
                samples: vec![]
            }
        )
        .is_err());
        run(
            &manager,
            VoiceOperation::Stop {
                voice_id: "call".into(),
            },
        )
        .unwrap();
        assert_eq!(
            run(
                &manager,
                VoiceOperation::Start {
                    voice_id: "call".into()
                }
            )
            .unwrap()
            .state,
            VoiceState::Stopped
        );
    }
    #[test]
    fn expired_tombstones_and_capacity_block_are_reclaimed() {
        let manager = VoiceManager::default();
        {
            let mut inner = manager.inner.lock().unwrap();
            let past = Instant::now() - Duration::from_secs(1);
            inner.stopped.insert((binding(), "old".into()), past);
            inner.revoked.insert(binding(), past);
            inner.reject_until = Some(past);
        }
        assert_eq!(
            run(
                &manager,
                VoiceOperation::Start {
                    voice_id: "fresh".into()
                }
            )
            .unwrap()
            .state,
            VoiceState::Pending
        );
        let inner = manager.inner.lock().unwrap();
        assert!(
            inner.stopped.is_empty() && inner.revoked.is_empty() && inner.reject_until.is_none()
        );
    }
    #[test]
    fn identity_permission_expiry_quota_and_stereo_validation() {
        let manager = VoiceManager::default();
        run(
            &manager,
            VoiceOperation::Start {
                voice_id: "one".into(),
            },
        )
        .unwrap();
        assert!(run(
            &manager,
            VoiceOperation::Start {
                voice_id: "two".into()
            }
        )
        .is_err());
        let mut other = binding();
        other.nonce = "other".into();
        assert!(manager
            .execute(
                &other,
                unix_now() + 60,
                Arc::new(AtomicBool::new(true)),
                &req(VoiceOperation::Stop {
                    voice_id: "one".into()
                })
            )
            .is_err());
        assert!(run(
            &manager,
            VoiceOperation::Exchange {
                voice_id: "one".into(),
                sequence: 1,
                samples: vec![1]
            }
        )
        .is_err());
        assert!(run(
            &manager,
            VoiceOperation::Exchange {
                voice_id: "one".into(),
                sequence: 1,
                samples: vec![1; 3842]
            }
        )
        .is_err());
        let token = manager.binding_for("one").unwrap().2;
        token.store(false, Ordering::Release);
        assert!(manager.incoming().is_empty());
        assert!(manager
            .execute(
                &binding(),
                unix_now() - 1,
                Arc::new(AtomicBool::new(true)),
                &req(VoiceOperation::Start {
                    voice_id: "expired".into()
                })
            )
            .is_err());
        manager.cancel_binding(&binding());
        assert!(run(
            &manager,
            VoiceOperation::Start {
                voice_id: "new".into()
            }
        )
        .is_err());
    }
}
