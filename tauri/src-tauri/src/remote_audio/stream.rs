//! Direct system audio. The read RPC still returns its normal authorized
//! response. An upgraded peer keeps the reverse half of that same request
//! open for block-compressed stereo. Older peers finish it immediately and the viewer polls.
use super::*;
use crate::{audio_playback::PlaybackPacket, audio_playback_manager, RemoteCtunState};
use tokio::time::timeout;

const PROBE: &str = "ima1-";
const HEADER: &[u8; 8] = b"AIXIMA1\n";
const PERIOD: Duration = Duration::from_millis(20);
const STALL: Duration = Duration::from_secs(3);
const SAMPLES: usize = SAMPLE_RATE as usize * CHANNELS as usize / 50;

impl AudioManager {
    fn subscription(&self, binding: &GrantBinding, request: &AudioRequest) -> Option<Arc<Capture>> {
        let AudioOperation::Read { audio_id } = &request.operation else {
            return None;
        };
        if request.source != AudioSource::System || !request.request_id.starts_with(PROBE) {
            return None;
        }
        let capture = self.inner.lock().ok()?.captures.get(audio_id)?.clone();
        if &capture.binding != binding
            || capture.source != AudioSource::System
            || capture.should_stop()
            || capture.streaming.swap(true, Ordering::AcqRel)
        {
            return None;
        }
        Some(capture)
    }

    pub(crate) fn try_stream(
        &self,
        binding: &GrantBinding,
        request: AudioRequest,
        connection: CtunConnection,
        mut tx: quinn::SendStream,
    ) {
        let Some(capture) = self.subscription(binding, &request) else {
            return;
        };
        tokio::spawn(async move {
            let stopped = tx.stopped();
            let _ = tx.set_priority(25);
            tokio::select! {
                _ = stopped => (),
                _ = produce(&capture, &connection, &mut tx) => (),
            }
            let _ = tx.reset(0u32.into());
            capture.streaming.store(false, Ordering::Release);
        });
    }
}

// Keep only the last 60 ms following a stalled network write. Never replay
// a second of stale sound over the current picture.
fn take_latest(buffer: &mut BufferedAudio) -> Vec<i16> {
    let discard = buffer.samples.len().saturating_sub(SAMPLES * 3);
    buffer.dropped_frames += (discard / CHANNELS as usize) as u64;
    buffer.samples.drain(..discard);
    let count = buffer.samples.len().min(SAMPLES);
    buffer.samples.drain(..count).collect()
}

async fn produce(
    capture: &Capture,
    conn: &CtunConnection,
    tx: &mut quinn::SendStream,
) -> Option<()> {
    timeout(STALL, tx.write_all(HEADER)).await.ok()?.ok()?;
    let start = Instant::now();
    let mut last = start;
    let mut ticks = tokio::time::interval(PERIOD);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut data = Vec::with_capacity(10 + adpcm::wire_len(SAMPLES));
    loop {
        ticks.tick().await;
        if capture.should_stop() || conn.check_preview(&capture.binding).is_err() {
            return None;
        }
        let samples = {
            let mut buffer = capture.buffer.lock().ok()?;
            match buffer.state {
                AudioState::Running => take_latest(&mut buffer),
                AudioState::Starting => continue,
                _ => return None,
            }
        };
        // Some drivers provide no packets at all during silence.
        if samples.is_empty() && last.elapsed() < Duration::from_millis(500) {
            continue;
        }
        data.clear();
        data.extend_from_slice(&(start.elapsed().as_millis() as u64).to_be_bytes());
        // Empty keepalives and silent blocks carry no audio payload.
        let silent = !samples.is_empty() && samples.iter().all(|&s| s == 0);
        let count = (samples.len() as u16) | if silent { 0x8000 } else { 0 };
        data.extend_from_slice(&count.to_be_bytes());
        if !silent {
            adpcm::encode(&samples, &mut data);
        }
        if capture.should_stop() {
            return None;
        }
        timeout(STALL, tx.write_all(&data)).await.ok()?.ok()?;
        last = Instant::now();
        *capture.last_read.lock().ok()? = last;
    }
}

#[tauri::command]
pub(crate) fn set_system_audio_gain(playback_id: String, gain: f32) -> Result<(), String> {
    audio_playback_manager()
        .stream_gain(&playback_id, Some(gain))
        .map(drop)
}

#[tauri::command]
pub(crate) async fn stream_system_audio(
    window: tauri::WebviewWindow,
    remote: tauri::State<'_, RemoteCtunState>,
    ctun_id: String,
    audio_id: String,
    playback_id: String,
    gain: f32,
) -> Result<(), String> {
    let (conn, binding, lock) = crate::remote_tool_connection(&ctun_id, &remote, "device.connect")?;
    let active = || -> Result<(), String> {
        let map = remote.0.lock().map_err(|_| "CTUN unavailable")?;
        if !map.get(&ctun_id).is_some_and(|entry| {
            entry.owner_window == window.label()
                && entry.binding == binding
                && entry.capability == "device.connect"
                && entry.session.is_active()
                && entry.expires_at > chrono::Utc::now()
                && entry.connection.stable_id() == conn.stable_id()
        }) {
            return Err("Audio session expired".into());
        }
        conn.check_preview(&binding).map_err(|e| e.to_string())
    };
    active()?;
    let outputs = audio_playback_manager();
    outputs.stream_gain(&playback_id, Some(gain))?;
    let request = AudioRequest {
        source: AudioSource::System,
        request_id: format!("{PROBE}{audio_id}"),
        operation: AudioOperation::Read { audio_id },
    };
    let (response, mut rx) = {
        let _guard = lock.lock().await;
        active()?;
        request_with_reply(&conn, binding.clone(), request).await?
    };
    active()?;
    if !matches!(response.state, AudioState::Running | AudioState::Starting) {
        return Err(response
            .message
            .unwrap_or_else(|| "Remote audio stopped".into()));
    }
    let mut header = [0; 8];
    match timeout(STALL, rx.read_exact(&mut header)).await {
        Ok(Ok(())) if &header == HEADER => (),
        _ => return Ok(()), // Legacy endpoint. Resume ordinary reads.
    }
    crate::desktop_control::append_desktop_stream_diag("system audio stream negotiated");
    let mut pushed = 0u32;
    let mut sample = Instant::now();
    consume(&mut rx, active, |sequence, samples| {
        let gain = outputs.stream_gain(&playback_id, None)?;
        let samples = samples
            .iter()
            .map(|&sample| (sample as f32 * gain).round() as i16)
            .collect();
        outputs.push(PlaybackPacket {
            playback_id: playback_id.clone(),
            sequence,
            samples,
            sample_rate: SAMPLE_RATE,
            channels: CHANNELS,
        })?;
        pushed += 1;
        if sample.elapsed() >= Duration::from_secs(10) {
            crate::desktop_control::append_desktop_stream_diag(&format!(
                "system audio playback packets={pushed} elapsed_ms={}", sample.elapsed().as_millis()
            ));
            sample = Instant::now();
            pushed = 0;
        }
        Ok(())
    })
    .await
}

// Track relative arrival time without assuming that the clocks are aligned.
// A persistent path change must not leave the output silent indefinitely.
#[derive(Default)]
struct PlayoutClock {
    minimum: Option<i128>,
    late_since: Option<Duration>,
}

impl PlayoutClock {
    fn accept(&mut self, elapsed: Duration, sent_ms: u64) -> bool {
        let delay = elapsed.as_millis() as i128 - i128::from(sent_ms);
        let best = self.minimum.get_or_insert(delay);
        if delay - *best > 120 {
            let since = *self.late_since.get_or_insert(elapsed);
            if elapsed.saturating_sub(since) < Duration::from_millis(300) {
                return false;
            }
            *best = delay;
        }
        *best = (*best).min(delay);
        self.late_since = None;
        true
    }
}

async fn consume(
    rx: &mut quinn::RecvStream,
    active: impl Fn() -> Result<(), String>,
    mut play: impl FnMut(u64, &[i16]) -> Result<(), String>,
) -> Result<(), String> {
    let mut data = [0; SAMPLES / 2 + 5];
    let mut pcm = [0i16; SAMPLES];
    let mut sequence = 0;
    let mut clock = PlayoutClock::default();
    let start = Instant::now();
    loop {
        let mut header = [0; 10];
        timeout(STALL, rx.read_exact(&mut header))
            .await
            .map_err(|_| "System audio timed out")?
            .map_err(|_| "System audio interrupted")?;
        let sent = u64::from_be_bytes(header[..8].try_into().unwrap());
        let field = u16::from_be_bytes([header[8], header[9]]);
        let count = (field & 0x7fff) as usize;
        let silent = field & 0x8000 != 0;
        if count > SAMPLES || count % 2 != 0 {
            return Err("Invalid system audio packet".into());
        }
        let payload = &mut data[..if silent { 0 } else { adpcm::wire_len(count) }];
        if !payload.is_empty() {
            timeout(STALL, rx.read_exact(payload))
                .await
                .map_err(|_| "System audio timed out")?
                .map_err(|_| "System audio interrupted")?;
        }
        active()?;
        sequence += 1;
        if clock.accept(start.elapsed(), sent) {
            let samples = &mut pcm[..count];
            if silent {
                samples.fill(0);
            } else {
                adpcm::decode(payload, samples)?;
            }
            play(sequence, samples)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctun::{connect_pinned, pinned_client, CtunEndpoint, GrantRegistry};

    #[test]
    fn short_burst_is_skipped_and_permanent_delay_change_recovers() {
        let mut clock = PlayoutClock::default();
        let mut on_time = |local, sent| clock.accept(Duration::from_millis(local), sent);
        assert!(on_time(0, 20_000));
        assert!(!on_time(300, 20_020));
        assert!(on_time(301, 20_300));
        assert!(!on_time(600, 20_320));
        assert!(!on_time(860, 20_580));
        assert!(on_time(900, 20_620));
        assert!(on_time(920, 20_640));
    }

    #[test]
    fn delayed_capture_keeps_only_latest_three_packets() {
        let mut buf = BufferedAudio::default();
        for n in 0..10 {
            buf.samples.extend(vec![n; SAMPLES]);
        }
        for n in 7..10 {
            assert_eq!(take_latest(&mut buf), vec![n; SAMPLES]);
        }
        assert_eq!(buf.dropped_frames, 7 * SAMPLES as u64 / 2);
        assert!(take_latest(&mut buf).is_empty());
    }

    #[tokio::test]
    async fn authorized_system_stream_carries_pcm_with_control_and_stops_on_revoke() {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = identity.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
        let server =
            CtunEndpoint::bind_pinned_identity(cert.clone(), key, "127.0.0.1:0".parse().unwrap())
                .unwrap();
        let binding = GrantBinding {
            session_grant_id: "session-1".into(),
            access_grant_id: "access-1".into(),
            nonce: "0123456789abcdef".into(),
        };
        let registry = Arc::new(GrantRegistry::default());
        registry.allow(binding.clone());
        let client = pinned_client(cert).unwrap();
        let (a, b) = tokio::join!(
            server.accept(registry.clone()),
            connect_pinned(&client, server.local_addr().unwrap(), registry.clone())
        );
        let (host, viewer) = (a.unwrap(), b.unwrap());
        let manager = Arc::new(AudioManager::default());
        let capture = Arc::new(Capture::new(
            binding.clone(),
            Instant::now() + Duration::from_secs(30),
            AudioSource::System,
        ));
        capture.running();
        manager
            .inner
            .lock()
            .unwrap()
            .captures
            .insert("sound".into(), capture.clone());
        let mut req = AudioRequest {
            source: AudioSource::System,
            request_id: "old-peer".into(),
            operation: AudioOperation::Read {
                audio_id: "sound".into(),
            },
        };
        assert!(manager.subscription(&binding, &req).is_none());
        req.request_id = "ima1-sound".into();
        req.source = AudioSource::Microphone;
        assert!(manager.subscription(&binding, &req).is_none());
        req.source = AudioSource::System;
        let mut wrong = binding.clone();
        wrong.nonce.push('0');
        assert!(manager.subscription(&wrong, &req).is_none());
        let run = async {
            let serve = async {
                let (frame, reply) = host.recv_with_reply().await.unwrap();
                let parsed = serde_json::from_slice(&frame.payload[PREFIX.len()..]).unwrap();
                let resp = handle_frame(
                    manager.clone(),
                    frame,
                    unix_now() + 30,
                    capture.authorization.clone(),
                )
                .await
                .unwrap();
                host.send(resp).await.unwrap();
                manager.try_stream(&binding, parsed, host.clone(), reply);
            };
            let (_, result) = tokio::join!(
                serve,
                request_with_reply(&viewer, binding.clone(), req.clone())
            );
            let (ack, mut rx) = result.unwrap();
            assert!(matches!(ack.state, AudioState::Running));
            let mut header = [0; 8];
            rx.read_exact(&mut header).await.unwrap();
            assert_eq!(&header, HEADER);
            assert!(manager.subscription(&binding, &req).is_none());
            host.send(CtunFrame {
                kind: CtunStreamKind::Control,
                binding: binding.clone(),
                payload: b"heartbeat".to_vec(),
            })
            .await
            .unwrap();
            assert_eq!(
                viewer.recv_bound(&binding).await.unwrap().payload,
                b"heartbeat"
            );
            let mut heard = 0;
            let mut quiet = 0;
            let err = consume(
                &mut rx,
                || Ok(()),
                |_, packet| {
                    if packet.is_empty() {
                        quiet += 1;
                        capture.push(&[1234, -1234, 56, -56]);
                    } else {
                        assert_eq!(packet, [1234, -1234, 56, -56]);
                        heard += 1;
                        capture.authorization.store(false, Ordering::Release);
                    }
                    Ok(())
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err, "System audio interrupted");
            assert_eq!((quiet, heard), (1, 1));
            assert!(capture.should_stop());
            assert!(!host.is_closed());
        };
        timeout(Duration::from_secs(5), run).await.unwrap();
    }
}
