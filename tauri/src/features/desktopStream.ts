import { Channel, invoke } from "@tauri-apps/api/core";
import type { RemoteDesktopFrame } from "../types";

type Settings = { display: number; fps: number; quality: number; width: number; height: number };
type Picture = ImageBitmap | VideoFrame;

// Submit decoded video immediately at 30/60 Hz. At 144 Hz keep only the
// newest decoded picture per display tick. Always decode deltas in order.
export function startDesktopStream(
  ctunId: string, settings: Settings, canvas: { current: HTMLCanvasElement | null; motion?: [number, number, number] },
  onSize: (frame: RemoteDesktopFrame) => void, report: (status: string) => void,
  fallback: (retryable: boolean) => void,
  retrySlowAfterMs = 10000, onPicture?: () => void,
) {
  const token = crypto.getRandomValues(new Uint32Array(1))[0];
  const channel = new Channel<ArrayBuffer | string>();
  let stopped = false, received = 0, drawn = 0, tick = 0, width = 0, height = 0;
  let decoder: VideoDecoder | undefined, latest: Picture | undefined;
  let pending: Blob | undefined, decoding = false, codec = "";
  let last = performance.now(), previous = 0;
  let sampleStart = last, painted = 0, presentation = 0, slowMs = 0;
  let extraFrames = 0, deferred = 0;
  let lastPresentation = last, firstPaint = true;
  let publishedWidth = 0, publishedHeight = 0;
  const motion = canvas.motion = [0, 0, 0] as [number, number, number];
  const feedback = (frames: number | null, drawnFps?: number) => void invoke("desktop_feedback", { token, frames, drawnFps, motion: drawnFps != null && motion[0] ? [...motion] : undefined }).catch(() => {});
  const stats = window.setInterval(() => {
    const now = performance.now(), scale = 1000 / (now - last);
    // A pending IPC call can outlive a stalled decoder or a missing first packet.
    // Hidden windows are suspended by the session owner and restart on visibility.
    // Subscription setup and the first keyframe have separate native deadlines.
    // A delayed startup must not be treated as a stalled live decoder.
    if ((firstPaint || document.visibilityState === "visible") && now - lastPresentation >= (firstPaint ? 19000 : 2500)) return fail();
    if (drawn) onPicture?.();
    if (received) report(`${codec} ↓${Math.round((received - previous) * scale)} · ${Math.round(drawn * scale)} FPS`);
    // A working but very slow fallback can otherwise strand a session on
    // CPU readback or JPEG forever. Allow the owner to back off repeat probes.
    if (!firstPaint && received && typeof VideoDecoder !== "undefined" && (received - previous) * scale < 10) {
      slowMs += now - last;
      if (slowMs >= retrySlowAfterMs) return fail();
    } else slowMs = 0;
    painted += drawn;
    if (now - sampleStart >= 4900) {
      feedback(acked, Math.round(painted * 1000 / (now - sampleStart)));
      motion.fill(0);
      sampleStart = now;
      painted = 0;
    }
    previous = received; drawn = 0; last = now;
  }, 1000);
  const stop = () => {
    if (stopped) return;
    stopped = true;
    if (canvas.motion === motion) delete canvas.motion;
    feedback(null);
    window.clearInterval(stats);
    if (deferred) window.clearTimeout(deferred);
    cancelAnimationFrame(tick);
    cancelAnimationFrame(presentation);
    latest?.close();
    pending = undefined;
    if (decoder && decoder.state !== "closed") decoder.close();
  };
  const fail = (reason?: unknown) => {
    if (!stopped) { stop(); fallback(String(reason) !== "Direct desktop unavailable"); }
  };
  const paint = () => {
    tick = 0;
    if (!latest || stopped) return;
    const node = canvas.current;
    if (!node) { tick = requestAnimationFrame(paint); return; }
    const picture = latest;
    latest = undefined;
    try {
      if (node.width !== width) node.width = width;
      if (node.height !== height) node.height = height;
      const context = node.getContext("2d");
      if (!context) return fail();
      context.drawImage(picture, 0, 0, width, height);
      // Keep a working fallback visible until the decoder actually paints.
      if (publishedWidth !== width || publishedHeight !== height) {
        publishedWidth = width; publishedHeight = height;
        onSize({ width, height, sequence: received, captured_at_micros: 0, stride: 0, pixel_format: 3, pixels: [] });
      }
      if (firstPaint) {
        firstPaint = false;
        lastPresentation = performance.now();
        onPicture?.();
      }
      // A burst may overwrite the canvas several times before a refresh.
      // Count at most one visible update per animation tick.
      if (settings.fps > 60) { drawn++; lastPresentation = performance.now(); }
      else if (!presentation) presentation = requestAnimationFrame(() => {
        if (stopped) return;
        // Two frames can arrive together after a short Wi-Fi delay. Give
        // the second picture one refresh to fill a gap. A newer arrival
        // supersedes it immediately. Larger bursts always jump to live.
        if (latest && settings.fps === 60 && extraFrames === 1) {
          deferred = window.setTimeout(() => { deferred = 0; paint(); }, 0);
        } else if (latest) paint();
        extraFrames = 0;
        presentation = 0;
        if (!stopped) { drawn++; lastPresentation = performance.now(); }
      });
    } catch { fail(); } finally { picture.close(); }
  };
  const present = (picture: Picture) => {
    if (stopped) return picture.close();
    latest?.close();
    latest = picture;
    if (deferred) {
      window.clearTimeout(deferred);
      deferred = 0;
    }
    if (presentation) extraFrames++;
    if (tick || presentation) return;
    // Hidden native windows may suspend animation callbacks. Draw the
    // first picture synchronously so the window can become visible.
    if (settings.fps <= 60 || (firstPaint && document.visibilityState === "hidden")) paint();
    else tick = requestAnimationFrame(paint);
  };
  const decodeJpeg = async () => {
    if (decoding) return;
    decoding = true;
    try {
      while (pending && !stopped) {
        const next = pending;
        pending = undefined;
        present(await createImageBitmap(next));
      }
    } catch { fail(); }
    finally { decoding = false; }
  };
  // Withhold credits during decoder initialization or congestion. Each ACK
  // releases at most the consumed frames, leaving a six-packet IPC window.
  let acked = 0;
  const acknowledge = () => {
    if (stopped || (decoder?.decodeQueueSize ?? 0) > 4 || received - acked < 3) return;
    acked = received;
    feedback(acked);
  };
  channel.onmessage = packet => {
    if (stopped) return;
    try {
      const buffer = typeof packet === "string" ? unpackInline(packet) : packet;
      const header = new DataView(buffer);
      const w = header.getUint16(1), h = header.getUint16(3);
      if (!w || !h || buffer.byteLength <= 5) return fail();
      width = w; height = h;
      received++;

      const data = new Uint8Array(buffer, 5);
      if (header.getUint8(0) === 1) {
        if (decoder && decoder.state !== "closed") decoder.close();
        codec = "JPEG";
        pending = new Blob([data], { type: "image/jpeg" });
        acknowledge();
        void decodeJpeg();
        return;
      }
      codec = "H.264";
      if (!decoder) {
        decoder = new VideoDecoder({ output: present, error: fail });
        decoder.ondequeue = acknowledge;
        decoder.configure({ codec: avcProfile(data), optimizeForLatency: true });
      }
      if (decoder.decodeQueueSize > 12) return fail();
      decoder.decode(new EncodedVideoChunk({
        type: hasIdr(data) ? "key" : "delta",
        timestamp: Math.round(received * 1_000_000 / settings.fps), data,
      }));
      acknowledge();
    } catch { fail(); }
  };
  void invoke("stream_desktop", {
    ctunId, options: { ...settings, token, avc: typeof VideoDecoder !== "undefined" }, channel,
  }).then(fail, fail);
  return stop;
}

// Native macOS sends medium-sized packets inline over the same ordered
// channel. Larger frames stay binary to avoid per-byte JavaScript work.
function unpackInline(packet: string) {
  if (packet.length > 8184) throw new Error("Oversized inline frame");
  const decoded = atob(packet);
  const bytes = new Uint8Array(decoded.length);
  for (let i = 0; i < bytes.length; i++) bytes[i] = decoded.charCodeAt(i);
  return bytes.buffer;
}

export function hasIdr(data: Uint8Array) {
  for (let i = 0; i + 3 < data.length; i++) {
    if (!data[i] && !data[i + 1] && data[i + 2] === 1 && (data[i + 3] & 31) === 5) return true;
  }
  return false;
}

// RFC 6381 uses profile_idc, constraint flags and level_idc from the SPS.
// VideoToolbox, MediaCodec and NVENC can choose different profiles.
export function avcProfile(data: Uint8Array): string {
  for (let i = 0; i + 6 < data.length; i++) {
    if (!data[i] && !data[i + 1] && data[i + 2] === 1 && (data[i + 3] & 31) === 7) {
      const bytes = data.subarray(i + 4, i + 7);
      return "avc1." + Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
    }
  }
  throw new Error("Missing H.264 parameter set");
}
