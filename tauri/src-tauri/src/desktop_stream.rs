//! One optional QUIC uni lane each way. Old endpoints advertise zero uni
//! credit: negotiation times out without sending an unknown RPC to them.
use crate::{
    ctun::{CtunConnection, CtunFrame, CtunStreamKind, GrantBinding},
    desktop_control as capture,
    direct_offer_agent::DirectOfferAgent,
    RemoteCtunState,
};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Mutex, time::Duration};
use tauri::ipc::{Channel, Response};
use tokio::{
    sync::watch,
    time::{timeout, Instant},
};

pub(crate) const MAX_PACKET: usize = 4 * 1024 * 1024;
const START: Duration = Duration::from_secs(8);
const FIRST_PACKET: Duration = Duration::from_secs(10);
const STALL: Duration = Duration::from_secs(4);
#[derive(Serialize, Deserialize, Clone, Copy)]
pub(crate) struct Preview {
    pub(crate) token: u32,
    pub(crate) display: u32,
    pub(crate) fps: u16,
    pub(crate) width: u16,
    pub(crate) height: u16,
    pub(crate) quality: u8,
    pub(crate) avc: bool,
}

// Older senders ignore the extra JSON key. Older viewers omit it.
#[derive(Serialize, Deserialize)]
struct Subscription {
    #[serde(flatten)]
    preview: Preview,
    #[serde(default)]
    receipts: bool,
}

impl Preview {
    fn valid(self) -> bool {
        matches!(self.fps, 30 | 60 | 144)
            && self.display <= 255
            && (30..=90).contains(&self.quality)
            && (640..=3840).contains(&self.width)
            && (360..=2160).contains(&self.height)
    }
    pub(crate) fn period(self) -> Duration {
        Duration::from_secs_f64(1.0 / self.fps as f64)
    }
}

fn allowed(agent: &DirectOfferAgent, conn: &CtunConnection, binding: &GrantBinding) -> bool {
    !conn.is_closed() && conn.check_preview(binding).is_ok() && agent.preview_allowed(binding)
}

pub(crate) async fn serve(agent: DirectOfferAgent, conn: CtunConnection, binding: GrantBinding) {
    while let Ok(mut subscription) = conn.accept_preview().await {
        let Ok(Ok(raw)) = timeout(STALL, subscription.read_to_end(4096)).await else {
            continue;
        };
        let Ok(frame) = CtunFrame::decode(&raw) else {
            continue;
        };
        if frame.kind != CtunStreamKind::Media
            || frame.binding != binding
            || !allowed(&agent, &conn, &binding)
        {
            continue;
        }
        let Ok(Subscription { preview: opts, receipts }) = serde_json::from_slice(&frame.payload) else {
            continue;
        };
        if !opts.valid() {
            continue;
        }
        let Ok(Ok(mut tx)) = timeout(STALL, conn.open_preview(&binding)).await else {
            continue;
        };
        if !matches!(
            timeout(STALL, tx.write_all(&opts.token.to_be_bytes())).await,
            Ok(Ok(()))
        ) {
            continue;
        }
        let (gate, link, grant) = (agent.clone(), conn.clone(), binding.clone());
        let stopped = tx.stopped();
        let monitor = async {
            while allowed(&agent, &conn, &binding) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        tokio::select! {
            _ = stopped => (),
            _ = monitor => (),
            _ = produce(opts, &mut tx, &conn, receipts, move || allowed(&gate, &link, &grant)) => (),
        }
        let _ = tx.reset(0u32.into());
    }
}

// Header: payload length, codec (1 JPEG, 2 Annex B), width, height.
async fn packet(tx: &mut quinn::SendStream, codec: u8, w: u16, h: u16, bytes: &[u8]) -> Option<()> {
    if bytes.is_empty() || bytes.len() > MAX_PACKET {
        return None;
    }
    let mut header = [0; 9];
    header[..4].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
    header[4] = codec;
    header[5..7].copy_from_slice(&w.to_be_bytes());
    header[7..].copy_from_slice(&h.to_be_bytes());
    timeout(STALL, async {
        tx.write_all(&header).await?;
        tx.write_all(bytes).await
    })
    .await
    .ok()?
    .ok()
}

// A blocked write means QUIC has already filled its send window. Reset the
// preview lane instead of playing a backlog of obsolete interdependent frames.
// Keep the full startup allowance for the IDR and large scene changes.
fn video_write_budget(started: bool, bytes: usize, rtt: Duration) -> Duration {
    if !started || bytes >= 128 * 1024 {
        return STALL;
    }
    rtt.saturating_mul(4).clamp(Duration::from_millis(750), STALL)
}

// The first RTT can include a busy handshake. Lower the initial allowance
// once the path settles. Never inflate it in response to queueing delay.
fn receipt_limit(fps: u16, baseline: &mut Duration, rtt: Duration) -> u32 {
    *baseline = (*baseline).min(rtt);
    let frames = (baseline.as_micros() * u128::from(fps)).div_ceil(1_000_000);
    (frames as u32 + 2).clamp(3, 10)
}

async fn produce(
    opts: Preview,
    tx: &mut quinn::SendStream,
    conn: &CtunConnection,
    receipts: bool,
    permitted: impl Fn() -> bool + Clone + Send + 'static,
) -> Option<()> {
    let receipts = receipts && conn.supports_preview_receipts();
    // Allow one baseline RTT plus two frames, never let a congested RTT
    // grow the queue. Backpressure reaches the capture thread before encode.
    let mut transit = conn.rtt().min(Duration::from_millis(65));
    let (mut sent, mut received) = (0u32, 0u32);
    if opts.avc && permitted() {
        let mut units = crate::native_video::start(opts, permitted.clone());
        let mut wait = STALL;
        let mut started = false;
        while let Ok(Some(unit)) = timeout(wait, units.recv()).await {
            if !permitted() {
                return None;
            }
            let budget = video_write_budget(started, unit.data.len(), conn.rtt());
            match timeout(budget, packet(tx, 2, unit.w, unit.h, &unit.data)).await {
                Ok(result) => result?,
                Err(_) => {
                    capture::append_desktop_stream_diag("preview write stalled, refreshing video");
                    return None;
                }
            }
            started = true;
            wait = STALL;
            if receipts {
                sent = sent.checked_add(1)?;
                let limit = receipt_limit(opts.fps, &mut transit, conn.rtt());
                conn.preview_credit(opts.token, sent, &mut received, limit).await.ok()?;
            }
        }
        if started {
            capture::append_desktop_stream_diag("preview encoder interrupted, requesting fresh subscription");
            return None;
        }
    }
    let mut ticks = tokio::time::interval(opts.period());
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while permitted() {
        ticks.tick().await;
        if !permitted() {
            break;
        }
        let image = tokio::task::spawn_blocking(move || {
            if capture::privacy_status().screen_capture != capture::PermissionState::Granted {
                return None;
            }
            let raw = capture::capture_display_frame(opts.display).ok()?;
            capture::jpeg_preview_bounded(
                raw,
                opts.quality,
                Some((opts.width.into(), opts.height.into())),
            )
            .ok()
        })
        .await
        .ok()??;
        if !permitted() {
            break;
        }
        packet(
            tx,
            1,
            image.width as u16,
            image.height as u16,
            &image.pixels,
        )
        .await?;
        if receipts {
            sent = sent.checked_add(1)?;
            let limit = receipt_limit(opts.fps, &mut transit, conn.rtt());
            conn.preview_credit(opts.token, sent, &mut received, limit).await.ok()?;
        }
    }
    None
}

type Key = (String, u32);
#[derive(Default)]
pub(crate) struct Viewers(Mutex<HashMap<Key, watch::Sender<Option<u32>>>>);

#[tauri::command]
pub(crate) fn desktop_feedback(
    window: tauri::WebviewWindow,
    viewers: tauri::State<'_, Viewers>,
    token: u32,
    frames: Option<u32>,
    drawn_fps: Option<u32>,
    motion: Option<[u32; 3]>,
) {
    if let Ok(map) = viewers.0.lock() {
        if let Some(tx) = map.get(&(window.label().to_owned(), token)) {
            if let Some(rate) = drawn_fps {
                let input = motion.map(|[seen, sent, ms]| {
                    format!(" moves_seen={seen} moves_sent={sent} ipc_max_ms={ms}")
                }).unwrap_or_default();
                capture::append_desktop_stream_diag(&format!("preview canvas drawn_fps={rate}{input}"));
            }
            tx.send_modify(|value| {
                if value.is_some() {
                    *value = match (*value, frames) {
                        (Some(old), Some(new)) => Some(old.max(new)),
                        _ => None,
                    }
                }
            });
        }
    }
}

#[tauri::command]
pub(crate) async fn stream_desktop(
    window: tauri::WebviewWindow,
    viewers: tauri::State<'_, Viewers>,
    remote: tauri::State<'_, RemoteCtunState>,
    ctun_id: String,
    options: serde_json::Value,
    channel: Channel<Response>,
) -> Result<(), String> {
    let opts: Preview = serde_json::from_value(options).map_err(|e| e.to_string())?;
    if !opts.valid() {
        return Err("Invalid preview settings".into());
    }
    let key = (window.label().to_owned(), opts.token);
    let (conn, binding) = {
        let map = remote.0.lock().map_err(|_| "CTUN unavailable")?;
        let entry = map.get(&ctun_id).ok_or("Unknown CTUN")?;
        if entry.owner_window != key.0 || entry.session.transport != "direct_pinned" {
            return Err("Direct desktop unavailable".into());
        }
        (entry.connection.clone(), entry.binding.clone())
    };
    let active = || {
        remote.0.lock().is_ok_and(|map| {
            map.get(&ctun_id).is_some_and(|e| {
                e.owner_window == key.0
                    && e.connection.stable_id() == conn.stable_id()
                    && e.binding == binding
                    && e.expires_at > chrono::Utc::now()
                    && e.session.is_active()
                    && matches!(
                        e.capability.as_str(),
                        "screen.share" | "desktop.control" | "device.connect"
                    )
            })
        }) && conn.check_preview(&binding).is_ok()
    };
    if !active() {
        return Err("Desktop grant unavailable".into());
    }
    let (tx, mut feedback) = watch::channel(Some(0));
    {
        let mut map = viewers.0.lock().map_err(|_| "Preview unavailable")?;
        if map.contains_key(&key) {
            return Err("Duplicate preview".into());
        }
        map.insert(key.clone(), tx);
    }
    let mut cancel = feedback.clone();
    let result = tokio::select! {
        _=cancel.wait_for(Option::is_none)=>Ok(()),
        _=consume(opts,&conn,binding.clone(),channel,&mut feedback,active)=>Err("Preview unavailable".to_owned())
    };
    if let Ok(mut map) = viewers.0.lock() {
        map.remove(&key);
    }
    result
}

// WKWebView fetches binary channel payloads >= 1 KiB via an extra IPC
// round trip. A quoted Base64 string fits the inline JSON path below 8 KiB.
// Keep both forms on one channel so Tauri preserves H.264 decode order.
#[cfg(any(target_os = "macos", test))]
fn inline_video_packet(data: &[u8]) -> Option<String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    if data.first() != Some(&2) || !(1024..=6138).contains(&data.len()) {
        return None;
    }
    serde_json::to_string(&STANDARD.encode(data)).ok()
}

async fn consume(
    opts: Preview,
    conn: &CtunConnection,
    binding: GrantBinding,
    channel: Channel<Response>,
    feedback: &mut watch::Receiver<Option<u32>>,
    active: impl Fn() -> bool,
) -> Option<()> {
    let mut rx = timeout(START, async {
        let mut sub = conn.open_preview(&binding).await.ok()?;
        let req = CtunFrame {
            binding,
            kind: CtunStreamKind::Media,
            payload: serde_json::to_vec(&Subscription {
                preview: opts,
                receipts: conn.supports_preview_receipts(),
            }).ok()?,
        };
        sub.write_all(&req.encode().ok()?).await.ok()?;
        sub.finish().ok()?;
        loop {
            let mut rx = conn.accept_preview().await.ok()?;
            let mut token = [0; 4];
            if rx.read_exact(&mut token).await.is_ok() && token == opts.token.to_be_bytes() {
                return Some(rx);
            }
        }
    })
    .await
    .ok()??;
    let mut sent = 0u32;
    let mut start = Instant::now();
    let mut count = 0;
    loop {
        // Bound IPC even when the WebView is suspended or closes unexpectedly.
        if sent >= 6 {
            if !matches!(timeout(STALL, feedback.wait_for(|n| n.is_some_and(|n| n > sent - 6)))
                .await, Ok(Ok(_))) {
                capture::append_desktop_stream_diag("preview stalled waiting for viewer credits");
                return None;
            }
        }
        // Keep startup bounded independently from the live frame watchdog.
        let deadline = Instant::now() + if sent == 0 { FIRST_PACKET } else { STALL };
        let mut header = [0; 9];
        if !matches!(tokio::time::timeout_at(deadline, rx.read_exact(&mut header)).await, Ok(Ok(()))) {
            capture::append_desktop_stream_diag("preview interrupted reading frame header");
            return None;
        }
        let len = u32::from_be_bytes(header[..4].try_into().ok()?) as usize;
        let w = u16::from_be_bytes([header[5], header[6]]);
        let h = u16::from_be_bytes([header[7], header[8]]);
        if !(1..=MAX_PACKET).contains(&len)
            || !(1..=opts.width).contains(&w)
            || !(1..=opts.height).contains(&h)
            || !(header[4] == 1 || header[4] == 2 && opts.avc)
        {
            return None;
        }
        let mut data = vec![0; len + 5];
        data[..5].copy_from_slice(&header[4..]);
        tokio::time::timeout_at(deadline, rx.read_exact(&mut data[5..]))
            .await
            .ok()?
            .ok()?;
        if !active() {
            return None;
        }
        #[cfg(target_os = "macos")]
        let response = match inline_video_packet(&data) {
            Some(json) => Response::new(json),
            None => Response::new(data),
        };
        #[cfg(not(target_os = "macos"))]
        let response = Response::new(data);
        channel.send(response).ok()?;
        if sent == 0 {
            capture::append_desktop_stream_diag(&format!(
                "preview first packet codec={} size={w}x{h} bytes={len} rtt_ms={} transfer_ms={}",
                header[4], conn.rtt().as_millis(), start.elapsed().as_millis()
            ));
        }
        sent = sent.checked_add(1)?;
        conn.acknowledge_preview(opts.token, sent);
        count += 1;
        if start.elapsed() >= Duration::from_secs(5) {
            let fps = count as f64 / start.elapsed().as_secs_f64();
            capture::append_desktop_stream_diag(&format!(
                "preview direct codec={} target={} received_fps={fps:.1} rtt_ms={}",
                header[4],
                opts.fps,
                conn.rtt().as_millis()
            ));
            count = 0;
            start = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctun::{connect_pinned, pinned_client, CtunEndpoint, GrantRegistry};
    use std::sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    };

    fn options() -> Preview {
        Preview {
            token: 5,
            display: 0,
            fps: 144,
            width: 1920,
            height: 1080,
            quality: 70,
            avc: true,
        }
    }

    #[test]
    fn rejects_invalid_rate_and_geometry() {
        let mut p = options();
        assert!(p.valid());
        assert_eq!(p.period().as_nanos(), 6_944_444);
        for fps in [0, 5, 10, 15, 90, 120, 145] {
            p.fps = fps;
            assert!(!p.valid());
        }
        for fps in [30, 60, 144] {
            p.fps = fps;
            assert!(p.valid());
        }
        p.width = 0;
        assert!(!p.valid());
    }

    #[test]
    fn busy_handshake_does_not_leave_a_permanent_video_queue() {
        let mut baseline = Duration::from_millis(65);
        assert_eq!(receipt_limit(144, &mut baseline, Duration::from_secs(1)), 10);
        assert_eq!(receipt_limit(60, &mut baseline, Duration::from_millis(60)), 6);
        assert_eq!(receipt_limit(60, &mut baseline, Duration::from_millis(8)), 3);
        assert_eq!(receipt_limit(60, &mut baseline, Duration::from_millis(700)), 3);
        assert_eq!(receipt_limit(30, &mut baseline, Duration::ZERO), 3);
    }

    #[test]
    fn inline_video_fits_json_and_preserves_packet_bytes() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        for len in [1024, 1777, 6138] {
            let mut data: Vec<_> = (0..len).map(|x| x as u8).collect();
            data[0] = 2;
            let json = inline_video_packet(&data).unwrap();
            assert!(json.len() < 8192);
            let text: String = serde_json::from_str(&json).unwrap();
            assert_eq!(STANDARD.decode(text).unwrap(), data);
        }
        for len in [0, 1023, 6139, 65536] {
            assert!(inline_video_packet(&vec![2; len]).is_none());
        }
        assert!(inline_video_packet(&vec![1; 2048]).is_none());
    }

    #[test]
    fn video_budget_protects_startup_and_high_latency_links() {
        let lan = Duration::from_millis(12);
        assert_eq!(video_write_budget(false, 2048, lan), STALL);
        assert_eq!(video_write_budget(true, 128 * 1024, lan), STALL);
        assert_eq!(video_write_budget(true, 2048, lan), Duration::from_millis(750));
        assert_eq!(video_write_budget(true, 2048, Duration::from_millis(350)), Duration::from_millis(1400));
        assert_eq!(video_write_budget(true, 2048, Duration::from_secs(3)), STALL);
    }

    #[tokio::test]
    async fn preview_lane_delivers_144_packets_without_consuming_control_and_stops_on_revoke() {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = identity.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
        let server =
            CtunEndpoint::bind_pinned_identity(cert.clone(), key, "127.0.0.1:0".parse().unwrap())
                .unwrap();
        let b = GrantBinding {
            session_grant_id: "session-1".into(),
            access_grant_id: "access-1".into(),
            nonce: "0123456789abcdef".into(),
        };
        let registry = Arc::new(GrantRegistry::default());
        registry.allow(b.clone());
        let client = pinned_client(cert).unwrap();
        let (sender, receiver) = tokio::join!(
            server.accept(registry.clone()),
            connect_pinned(&client, server.local_addr().unwrap(), registry.clone())
        );
        let sender = sender.unwrap();
        let receiver = receiver.unwrap();
        // Leave a separate preview unread until its QUIC flow-control credit
        // runs out. Resetting this lane must preserve the control connection
        // and allow a new preview with its own token below.
        // A dropped cumulative acknowledgement can trigger a probe. A
        // silent viewer cannot accumulate unbounded compressed pictures.
        let mut ack = 0;
        sender.preview_credit(41, 3, &mut ack, 3).await.unwrap();
        sender.preview_credit(41, 4, &mut ack, 3).await.unwrap();
        assert_eq!(ack, 0);
        // The initial receipt may arrive after the old 1.2 s stall cutoff.
        // A wrong-token receipt must not release this subscription.
        let (credit, _) = tokio::join!(
            sender.preview_credit(41, 5, &mut ack, 3),
            async {
                receiver.acknowledge_preview(40, 5);
                tokio::time::sleep(Duration::from_millis(1600)).await;
                receiver.acknowledge_preview(41, 5);
            }
        );
        credit.unwrap();
        assert_eq!(ack, 5);
        assert!(matches!(
            sender.preview_credit(41, 10, &mut ack, 3).await,
            Err(crate::ctun::CtunError::PreviewStalled)
        ));
        receiver.acknowledge_preview(41, 10);
        sender.preview_credit(41, 10, &mut ack, 3).await.unwrap();
        assert_eq!(ack, 10);
        let mut blocked = sender.open_preview(&b).await.unwrap();
        blocked.write_all(&0u32.to_be_bytes()).await.unwrap();
        let unread = receiver.accept_preview().await.unwrap();
        let packet_data = vec![1; 32768];
        let mut expired = false;
        for _ in 0..128 {
            let budget = video_write_budget(true, packet_data.len(), sender.rtt());
            match timeout(budget, packet(&mut blocked, 2, 1920, 1080, &packet_data)).await {
                Err(_) => {
                    expired = true;
                    break;
                }
                Ok(result) => result.unwrap(),
            }
        }
        assert!(expired, "the unread stream should exhaust its receive window");
        blocked.reset(0u32.into()).unwrap();
        drop(unread);
        assert!(!sender.is_closed() && !receiver.is_closed());

        let opts = options();
        let (ack, mut feedback) = watch::channel(Some(0));
        let total = Arc::new(AtomicU32::new(0));
        let count = total.clone();
        let channel = Channel::<Response>::new(move |data| {
            let tauri::ipc::InvokeResponseBody::Raw(data) = data else {
                panic!("expected binary IPC")
            };
            assert_eq!(data.len(), 32773);
            let n = count.fetch_add(1, Ordering::Relaxed) + 1;
            if n % 3 == 0 {
                ack.send_replace(Some(n));
            }
            Ok(())
        });
        let run = async {
            let mut sub = sender.accept_preview().await.unwrap();
            let req = CtunFrame::decode(&sub.read_to_end(4096).await.unwrap()).unwrap();
            assert_eq!(req.binding, b);
            assert_eq!(req.kind, CtunStreamKind::Media);
            let negotiated: Subscription = serde_json::from_slice(&req.payload).unwrap();
            assert!(negotiated.receipts);
            let legacy: Preview = serde_json::from_slice(&req.payload).unwrap();
            assert_eq!(legacy.token, opts.token);
            let old = serde_json::to_vec(&legacy).unwrap();
            assert!(!serde_json::from_slice::<Subscription>(&old).unwrap().receipts);
            let mut tx = sender.open_preview(&b).await.unwrap();
            tx.write_all(&opts.token.to_be_bytes()).await.unwrap();
            let mut received = 0;
            receiver.acknowledge_preview(opts.token + 1, 5);
            receiver.acknowledge_preview(opts.token, 9999);
            let mut ticks = tokio::time::interval(opts.period());
            let payload = vec![7; 32768];
            for i in 0..144 {
                ticks.tick().await;
                if i == 72 {
                    sender
                        .send(CtunFrame {
                            kind: CtunStreamKind::Control,
                            binding: b.clone(),
                            payload: vec![42],
                        })
                        .await
                        .unwrap();
                    assert_eq!(receiver.recv_bound(&b).await.unwrap().payload, vec![42]);
                }
                packet(&mut tx, 2, 1920, 1080, &payload).await.unwrap();
                sender.preview_credit(opts.token, i + 1, &mut received, 5).await.unwrap();
                assert!(received <= i + 1);
            }
            assert!(received >= 140);
            while total.load(Ordering::Relaxed) < 144 {
                tokio::task::yield_now().await
            }
            registry.revoke(&b);
            assert!(sender.open_preview(&b).await.is_err());
            packet(&mut tx, 2, 1920, 1080, &payload).await.unwrap();
            let _ = tx.stopped().await;
        };
        let start = Instant::now();
        timeout(Duration::from_secs(8), async {
            tokio::join!(
                run,
                consume(opts, &receiver, b.clone(), channel, &mut feedback, || {
                    receiver.check_preview(&b).is_ok()
                })
            );
        })
        .await
        .unwrap();
        assert_eq!(total.load(Ordering::Relaxed), 144);
        eprintln!(
            "144 synthetic 32 KiB preview packets in {:?}",
            start.elapsed()
        );
    }
}
