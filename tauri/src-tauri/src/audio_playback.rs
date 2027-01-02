//! Native PCM output routing, including already-installed virtual loopback devices.
//! Streams remain owned by their worker thread (cpal::Stream need not be Send).
//! https://docs.rs/cpal/0.16.0/cpal/
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{
        mpsc::SyncSender,
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, TrySendError},
    },
};
const MAX_PACKET: usize = 3840;
const MAX_STREAMS: usize = 4;
const IDLE: Duration = Duration::from_secs(10);
#[derive(Clone, Debug, Serialize)]
pub struct AudioOutput {
    pub id: String,
    pub name: String,
    pub virtual_loopback: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct PlaybackHandle {
    pub id: String,
    pub device_name: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaybackPacket {
    pub playback_id: String,
    pub sequence: u64,
    pub sample_rate: u32,
    pub channels: u16,
    pub samples: Vec<i16>,
}
struct Entry {
    sender: SyncSender<Message>,
    last_sequence: Option<u64>,
    last_push: Instant,
    stream_gain: f32,
}
enum Message {
    Samples(Vec<i16>),
    Close,
}
#[derive(Clone, Default)]
pub struct AudioPlaybackManager(Arc<Mutex<HashMap<String, Entry>>>);
pub fn list_outputs() -> Result<Vec<AudioOutput>, String> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        // 移动端不使用 cpal 桌面声卡路由，返回空输出列表
        return Ok(Vec::new());
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let devices = cpal::default_host()
            .output_devices()
            .map_err(|e| e.to_string())?;
        let mut outputs = vec![];
        for device in devices.take(256) {
            let name = device.name().map_err(|e| e.to_string())?;
            if name.len() > 1024 {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            outputs.push(AudioOutput {
                id: name.clone(),
                name,
                virtual_loopback: [
                    "blackhole",
                    "loopback",
                    "cable input",
                    "vb-audio",
                    "virtual",
                    "aixnn",
                ]
                .iter()
                .any(|p| lower.contains(p)),
            });
        }
        Ok(outputs)
    }
}
impl AudioPlaybackManager {
    pub fn open(&self, device_id: &str) -> Result<PlaybackHandle, String> {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let _ = device_id;
            return Err("Native audio playback is unavailable on mobile".into());
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            self.open_desktop(device_id)
        }
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn open_desktop(&self, device_id: &str) -> Result<PlaybackHandle, String> {
        if device_id.len() > 1024 {
            return Err("Select an available audio output".into());
        }
        let mut entries = self.0.lock().map_err(|_| "Audio playback unavailable")?;
        entries.retain(|_, entry| entry.last_push.elapsed() < IDLE);
        if entries.len() >= MAX_STREAMS {
            return Err("At most four native playback routes may be open".into());
        }
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
        let id: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let (sender, receiver) = mpsc::sync_channel(8);
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let device_id = device_id.to_owned();
        std::thread::Builder::new()
            .name("aixnn-audio-output".into())
            .spawn(move || {
                let setup = (|| {
                    let host = cpal::default_host();
                    let device = if device_id.is_empty() {
                        host.default_output_device().ok_or("No default audio output")?
                    } else {
                        let mut matching = host.output_devices()
                            .map_err(|e| e.to_string())?
                            .filter(|d| d.name().ok().as_deref() == Some(&device_id));
                        let device = matching.next().ok_or("Audio output disconnected")?;
                        if matching.next().is_some() {
                            return Err("Audio output name is ambiguous; rename the duplicate device".into());
                        }
                        device
                    };
                    let output_name = device.name().unwrap_or_else(|_| device_id.clone());
                    let config = device.default_output_config().map_err(|e| e.to_string())?;
                    let rate = config.sample_rate().0;
                    let channels = config.channels();
                    if !(8000..=192000).contains(&rate) || channels == 0 || channels > 32 {
                        return Err("Audio output format is unsupported".into());
                    }
                    let capacity = (rate as usize * channels as usize * 12) / 100;
                    let queue = Arc::new(Mutex::new(VecDeque::<f32>::with_capacity(capacity)));
                    let failed = Arc::new(AtomicBool::new(false));
                    let stream = match config.sample_format() {
                        cpal::SampleFormat::F32 => stream::<f32>(
                            &device,
                            &config.clone().into(),
                            queue.clone(),
                            failed.clone(),
                        ),
                        cpal::SampleFormat::F64 => stream::<f64>(
                            &device,
                            &config.clone().into(),
                            queue.clone(),
                            failed.clone(),
                        ),
                        cpal::SampleFormat::I16 => stream::<i16>(
                            &device,
                            &config.clone().into(),
                            queue.clone(),
                            failed.clone(),
                        ),
                        cpal::SampleFormat::U16 => stream::<u16>(
                            &device,
                            &config.clone().into(),
                            queue.clone(),
                            failed.clone(),
                        ),
                        cpal::SampleFormat::I32 => stream::<i32>(
                            &device,
                            &config.clone().into(),
                            queue.clone(),
                            failed.clone(),
                        ),
                        cpal::SampleFormat::U32 => stream::<u32>(
                            &device,
                            &config.clone().into(),
                            queue.clone(),
                            failed.clone(),
                        ),
                        _ => return Err("Audio output sample format is unsupported".into()),
                    }?;
                    stream.play().map_err(|e| e.to_string())?;
                    Ok::<_, String>((stream, queue, failed, rate, channels, capacity, output_name))
                })();
                match setup {
                    Err(error) => {
                        let _ = ready_tx.send(Err(error));
                    }
                    Ok((_stream, queue, failed, rate, channels, capacity, output_name)) => {
                        if ready_tx.send(Ok(output_name)).is_err() {
                            return;
                        }
                        let mut last = Instant::now();
                        loop {
                            if failed.load(Ordering::Acquire) || last.elapsed() >= IDLE {
                                break;
                            }
                            match receiver.recv_timeout(Duration::from_millis(200)) {
                                Ok(Message::Close) => break,
                                Ok(Message::Samples(samples)) => {
                                    last = Instant::now();
                                    let converted = convert(&samples, rate, channels);
                                    if let Ok(mut queue) = queue.lock() {
                                        if queue.len() + converted.len() > capacity {
                                            queue.clear();
                                        }
                                        queue.extend(converted.into_iter().take(capacity));
                                    }
                                }
                                Err(mpsc::RecvTimeoutError::Timeout) => (),
                                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                            }
                        }
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        let device_name = ready_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "Audio output initialization timed out")??;
        entries.insert(
            id.clone(),
            Entry {
                sender,
                last_sequence: None,
                last_push: Instant::now(),
                stream_gain: 1.0,
            },
        );
        Ok(PlaybackHandle { id, device_name })
    }
    pub fn push(&self, packet: PlaybackPacket) -> Result<(), String> {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let _ = packet;
            return Err("Native audio playback is unavailable on mobile".into());
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            validate(&packet)?;
            let mut entries = self.0.lock().map_err(|_| "Audio playback unavailable")?;
            let entry = entries
                .get_mut(&packet.playback_id)
                .ok_or("Unknown or closed playback route")?;
            if entry
                .last_sequence
                .is_some_and(|last| packet.sequence <= last)
            {
                return Err("Replayed or out-of-order audio packet".into());
            }
            match entry.sender.try_send(Message::Samples(packet.samples)) {
                Ok(()) => {
                    entry.last_sequence = Some(packet.sequence);
                    entry.last_push = Instant::now();
                    Ok(())
                }
                // A short burst after network jitter should not tear down playback.
                Err(TrySendError::Full(_)) => {
                    entry.last_sequence = Some(packet.sequence);
                    Ok(())
                }
                Err(TrySendError::Disconnected(_)) => {
                    Err("Audio output disconnected or expired".into())
                }
            }
        }
    }
    pub fn stream_gain(&self, id: &str, gain: Option<f32>) -> Result<f32, String> {
        let mut entries = self.0.lock().map_err(|_| "Audio playback unavailable")?;
        let entry = entries.get_mut(id).ok_or("Unknown or closed playback route")?;
        if let Some(value) = gain {
            if !(0.0..=1.0).contains(&value) {
                return Err("Invalid playback volume".into());
            }
            entry.stream_gain = value;
        }
        Ok(entry.stream_gain)
    }

    pub fn close(&self, id: &str) -> Result<(), String> {
        if let Some(entry) = self
            .0
            .lock()
            .map_err(|_| "Audio playback unavailable")?
            .remove(id)
        {
            let _ = entry.sender.try_send(Message::Close);
        }
        Ok(())
    }
    pub fn close_all(&self) {
        if let Ok(mut entries) = self.0.lock() {
            entries.clear();
        }
    }
}
fn validate(packet: &PlaybackPacket) -> Result<(), String> {
    if packet.playback_id.len() != 32
        || !packet.playback_id.bytes().all(|b| b.is_ascii_hexdigit())
        || packet.sample_rate != 48000
        || packet.channels != 2
        || packet.samples.len() > MAX_PACKET
        || packet.samples.len() & 1 != 0
    {
        return Err("Invalid native PCM packet".into());
    }
    Ok(())
}
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn stream<T>(
    device: &cpal::Device,
    config: &cpal::StreamConfig,
    queue: Arc<Mutex<VecDeque<f32>>>,
    failed: Arc<AtomicBool>,
) -> Result<cpal::Stream, String>
where
    T: cpal::SizedSample + cpal::FromSample<f32>,
{
    // Hold at most one packet before resuming an empty output. Bound the
    // wait in output frames so short sounds also play without a second packet.
    let prefill = config.sample_rate.0 as usize * config.channels as usize / 50;
    let mut waiting = Some(0usize);
    device
        .build_output_stream(
            config,
            move |data: &mut [T], _| {
                if let Ok(mut queue) = queue.try_lock() {
                    if let Some(waited) = waiting {
                        if queue.is_empty() || (queue.len() < prefill * 2 && waited < prefill) {
                            waiting = Some(if queue.is_empty() { 0 } else { waited + data.len() });
                            data.fill(T::from_sample(0.0));
                            return;
                        }
                        waiting = None;
                    }
                    for sample in data {
                        *sample = T::from_sample(queue.pop_front().unwrap_or(0.0));
                    }
                    if queue.is_empty() { waiting = Some(0); }
                } else {
                    for sample in data {
                        *sample = T::from_sample(0.0);
                    }
                }
            },
            move |_| {
                failed.store(true, Ordering::Release);
            },
            Some(Duration::from_secs(3)),
        )
        .map_err(|e| e.to_string())
}
fn convert(samples: &[i16], rate: u32, channels: u16) -> Vec<f32> {
    let frames = samples.len() / 2;
    if frames == 0 {
        return vec![];
    }
    let count = (frames as u64 * rate as u64 / 48000) as usize;
    let mut output = Vec::with_capacity(count * channels as usize);
    for frame in 0..count {
        let position = frame as f64 * 48000.0 / rate as f64;
        let first = (position as usize).min(frames - 1);
        let second = (first + 1).min(frames - 1);
        let fraction = (position - first as f64) as f32;
        let left = (samples[first * 2] as f32 * (1.0 - fraction)
            + samples[second * 2] as f32 * fraction)
            / 32768.0;
        let right = (samples[first * 2 + 1] as f32 * (1.0 - fraction)
            + samples[second * 2 + 1] as f32 * fraction)
            / 32768.0;
        for channel in 0..channels {
            output.push(if channels == 1 {
                (left + right) * 0.5
            } else if channel % 2 == 0 {
                left
            } else {
                right
            });
        }
    }
    output
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn converts_mono_and_resamples_without_exceeding_bounds() {
        let samples = vec![32767, -32768, 0, 0];
        let mono = convert(&samples, 48000, 1);
        assert_eq!(mono.len(), 2);
        assert!(mono[0].abs() < 0.001);
        assert_eq!(convert(&samples, 96000, 2).len(), 8);
        assert!(convert(&samples, 44100, 2)
            .iter()
            .all(|s| (-1.0..=1.0).contains(s)));
    }
    #[test]
    fn malformed_packets_are_rejected_before_touching_devices() {
        let packet = PlaybackPacket {
            playback_id: "a".repeat(32),
            sequence: 0,
            sample_rate: 48000,
            channels: 2,
            samples: vec![1],
        };
        assert!(validate(&packet).is_err());
    }
    #[test]
    fn closing_unknown_route_is_safe() {
        assert!(AudioPlaybackManager::default().close("missing").is_ok());
    }
}
