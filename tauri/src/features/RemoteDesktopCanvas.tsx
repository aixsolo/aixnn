import { useEffect, useLayoutEffect, useMemo, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { DesktopInputEvent, RemoteDesktopFrame, RemoteDisplayDescriptor } from "../types";
import { MobileGestureSurface } from "./MobileGestureSurface";
import { MobileDesktopInput, type MobileInput } from "./MobileDesktopInput";
import { tr } from "../i18n";

export function desktopKeyUsage(code: string): number | undefined {
  if (/^Key[A-Z]$/.test(code)) return 4 + code.charCodeAt(3) - 65;
  if (/^Digit[1-9]$/.test(code)) return 0x1e + Number(code[5]) - 1;
  const functionKey = /^F([1-9]|1[0-9]|2[0-4])$/.exec(code);
  if (functionKey) { const n = Number(functionKey[1]); return n <= 12 ? 0x39 + n : 0x68 + n - 13; }
  return ({ Digit0: 0x27, Enter: 0x28, Escape: 0x29, Backspace: 0x2a, Tab: 0x2b, Space: 0x2c,
    Minus: 0x2d, Equal: 0x2e, BracketLeft: 0x2f, BracketRight: 0x30, Backslash: 0x31,
    Semicolon: 0x33, Quote: 0x34, Backquote: 0x35, Comma: 0x36, Period: 0x37, Slash: 0x38,
    CapsLock: 0x39, PrintScreen: 0x46, ScrollLock: 0x47, Pause: 0x48, Insert: 0x49,
    Home: 0x4a, PageUp: 0x4b, Delete: 0x4c, End: 0x4d, PageDown: 0x4e,
    ArrowRight: 0x4f, ArrowLeft: 0x50, ArrowDown: 0x51, ArrowUp: 0x52,
    NumLock: 0x53, NumpadDivide: 0x54, NumpadMultiply: 0x55, NumpadSubtract: 0x56,
    NumpadAdd: 0x57, NumpadEnter: 0x58, Numpad1: 0x59, Numpad2: 0x5a, Numpad3: 0x5b,
    Numpad4: 0x5c, Numpad5: 0x5d, Numpad6: 0x5e, Numpad7: 0x5f, Numpad8: 0x60,
    Numpad9: 0x61, Numpad0: 0x62, NumpadDecimal: 0x63, IntlBackslash: 0x64,
    ContextMenu: 0x65, NumpadEqual: 0x67,
    ControlLeft: 0xe0, ShiftLeft: 0xe1, AltLeft: 0xe2, MetaLeft: 0xe3,
    ControlRight: 0xe4, ShiftRight: 0xe5, AltRight: 0xe6, MetaRight: 0xe7,
  } as Record<string, number>)[code];
}

const desktopRenderGeneration = new WeakMap<HTMLCanvasElement, number>();

export function renderDesktopFrame(node: HTMLCanvasElement, frame: RemoteDesktopFrame, onPaint?: () => void) {
  const generation = (desktopRenderGeneration.get(node) ?? 0) + 1;
  desktopRenderGeneration.set(node, generation);
  if (!frame.width || !frame.height) return;
  if (frame.jpeg_base64) {
    const image = new Image();
    image.onload = () => {
      if (desktopRenderGeneration.get(node) !== generation) return;
      const context = node.getContext("2d");
      if (!context) return;
      node.width = frame.width; node.height = frame.height;
      context.drawImage(image, 0, 0);
      onPaint?.();
    };
    image.src = `data:image/jpeg;base64,${frame.jpeg_base64}`;
    return;
  }
  if (frame.stride < frame.width * 4 || frame.pixels.length < frame.stride * frame.height) return;
  node.width = frame.width; node.height = frame.height;
  const context = node.getContext("2d"); if (!context) return;
  const image = context.createImageData(frame.width, frame.height);
  for (let y = 0; y < frame.height; y++) for (let x = 0; x < frame.width; x++) {
    const source = y * frame.stride + x * 4, dest = (y * frame.width + x) * 4;
    image.data[dest] = frame.pixels[source + 2]; image.data[dest + 1] = frame.pixels[source + 1];
    image.data[dest + 2] = frame.pixels[source]; image.data[dest + 3] = 255;
  }
  context.putImageData(image, 0, 0);
  onPaint?.();
}

let sequence = 0; // Survives reopening a view of the same native session.
const stamp = (event: DesktopInputEvent): DesktopInputEvent => {
  const next = ++sequence;
  if ("key" in event) return { key: { ...event.key, sequence: next } };
  if ("pointer_button" in event) return { pointer_button: { ...event.pointer_button, sequence: next } };
  if ("pointer_move" in event) return { pointer_move: { ...event.pointer_move, sequence: next } };
  return { scroll: { ...event.scroll, sequence: next } };
};
const identity = (event: DesktopInputEvent) => "key" in event ? `key:${event.key.key_code}` : "pointer_button" in event ? `button:${event.pointer_button.button}` : null;
const releaseOf = (event: DesktopInputEvent): DesktopInputEvent | null => "key" in event ? { key: { ...event.key, down: false } } : "pointer_button" in event ? { pointer_button: { ...event.pointer_button, down: false } } : null;
const isDown = (event: DesktopInputEvent) => "key" in event ? event.key.down : "pointer_button" in event && event.pointer_button.down;
type Access = { enabled: boolean; keyboardAllowed: boolean; mouseAllowed: boolean };

/** Bounded hover pipeline with serial button, drag, scroll and key barriers. */
export class DesktopInputQueue {
  private pending: { event: DesktopInputEvent; release: boolean }[] = [];
  private pressed = new Map<string, DesktopInputEvent>();
  private running = false;
  private hovering = new Set<Promise<void>>();
  private notifyIdle() {
    if (!this.running && !this.hovering.size && !this.pending.length)
      for (const resolve of this.idleWaiters.splice(0)) resolve();
  }
  // Short clicks can dispatch move/down/up together. Limit sustained traffic
  // below 120/s and leave credits for keys/buttons during continuous motion.
  private credits = 12;
  private creditedAt = performance.now();
  private delayFor(event: DesktopInputEvent) {
    const now = performance.now();
    this.credits = Math.min(12, this.credits + (now - this.creditedAt) / 10);
    this.creditedAt = now;
    const minimum = "pointer_move" in event && this.pending.length === 1 ? 5 : 1;
    if (this.credits < minimum) return Math.ceil((minimum - this.credits) * 10);
    this.credits--;
    return 0;
  }
  private idleWaiters: (() => void)[] = [];
  constructor(private dispatch: (event: DesktopInputEvent) => Promise<unknown>, private access: () => Access, private error: (reason: unknown) => void, private predecessor?: DesktopInputQueue) {}
  whenIdle(): Promise<void> {
    return !this.running && !this.hovering.size && !this.pending.length ? Promise.resolve() : new Promise(resolve => this.idleWaiters.push(resolve));
  }
  private allowed(event: DesktopInputEvent) { const a = this.access(); return a.enabled && ("key" in event ? a.keyboardAllowed : a.mouseAllowed); }
  push(event: DesktopInputEvent) {
    if (!this.allowed(event)) return;
    const last = this.pending[this.pending.length - 1];
    if ("pointer_move" in event && last && "pointer_move" in last.event) last.event = event;
    else if ("scroll" in event && last && "scroll" in last.event &&
      last.event.scroll.horizontal * event.scroll.horizontal >= 0 &&
      last.event.scroll.vertical * event.scroll.vertical >= 0 &&
      Math.abs(last.event.scroll.horizontal + event.scroll.horizontal) <= 32767 &&
      Math.abs(last.event.scroll.vertical + event.scroll.vertical) <= 32767) {
      const { horizontal, vertical } = last.event.scroll;
      last.event = { scroll: { ...event.scroll, horizontal: horizontal + event.scroll.horizontal, vertical: vertical + event.scroll.vertical } };
    } else {
      if (this.pending.length >= 64) {
        // Recover silently. A toast here steals attention during fast input.
        this.releaseAll();
        return;
      }
      this.pending.push({ event, release: false });
    }
    void this.drain();
  }
  releaseAll() {
    this.pending = [...this.pressed.values()].reverse().map(event => ({ event, release: true }));
    void this.drain();
  }
  private async drain() {
    if (this.running) return;
    this.running = true;
    try {
      const predecessor = this.predecessor; this.predecessor = undefined;
      if (predecessor) await predecessor.whenIdle();
      while (this.pending.length) {
        const next = this.pending[0];
        const hover = "pointer_move" in next.event && !this.pressed.size;
        if (this.hovering.size && (!hover || this.hovering.size >= 2)) {
          if (hover) await Promise.race(this.hovering);
          else await Promise.all(this.hovering);
          continue; // Access or the pending position may have changed.
        }
        if (!next.release) {
          const wait = this.delayFor(next.event);
          if (wait > 0) {
            await new Promise(resolve => setTimeout(resolve, wait));
            continue; // Read the latest coalesced position after the wait.
          }
        }
        const { event, release } = this.pending.shift()!;
        if (!release && !this.allowed(event)) continue;
        const key = identity(event), up = releaseOf(event);
        if (key && !isDown(event) && !this.pressed.has(key)) continue;
        // An IPC error can occur after application; retain releases until confirmed.
        if (key && isDown(event) && up) this.pressed.set(key, up);
        try {
          if (hover) {
            const job = this.dispatch(stamp(event)).then(() => {}, reason => this.error(reason));
            this.hovering.add(job);
            void job.finally(() => { this.hovering.delete(job); this.notifyIdle(); });
            continue;
          }
          await this.dispatch(stamp(event));
          if (key && !isDown(event)) this.pressed.delete(key);
        } catch (reason) {
          this.error(reason);
          if (!release) this.pending = [...this.pressed.values()].reverse().map(event => ({ event, release: true }));
        }
      }
    } finally {
      this.running = false;
      this.notifyIdle();
    }
  }
}

// A view can be remounted before its old IPC call returns. Keep the release
// barrier per native session so old keyups cannot land after a new view's downs.
const sessionQueues = new Map<string, { queue: DesktopInputQueue; mounted: boolean }>();

type Props = Access & {
  mobileInput?: MobileInput;
  mobileGestures?: boolean;
  previewCanvas?: { current: HTMLCanvasElement | null; motion?: [number, number, number] };
  onPaint?: () => void;
  ctunId: string; frame: RemoteDesktopFrame | null; descriptor?: RemoteDisplayDescriptor;
  onError: (reason: unknown) => void;
};
export function RemoteDesktopCanvas(props: Props) {
  const ownCanvas = useRef<HTMLCanvasElement>(null);
  const canvas = props.previewCanvas ?? ownCanvas;
  const current = useRef(props); current.current = props;
  const keys = useRef(new Set<number>());
  const pointers = useRef(new Set<number>());
  const entry = useMemo(() => {
    const predecessor = sessionQueues.get(props.ctunId)?.queue;
    const queue = new DesktopInputQueue(async event => {
      const motion = "pointer_move" in event && current.current.previewCanvas?.motion;
      const before = performance.now();
      if (motion) motion[1]++;
      await invoke("send_remote_ctun_desktop_input", {
        request: { ctun_id: props.ctunId, event, locally_confirmed: true },
      });
      if (motion) motion[2] = Math.max(motion[2], Math.round(performance.now() - before));
    }, () => current.current, reason => current.current.onError(reason), predecessor);
    const next = { queue, mounted: false }; sessionQueues.set(props.ctunId, next); return next;
  }, [props.ctunId]);
  const queue = entry.queue;
  useEffect(() => {
    entry.mounted = true;
    return () => {
      entry.mounted = false;
      queue.releaseAll();
      void queue.whenIdle().then(() => {
        if (!entry.mounted && sessionQueues.get(props.ctunId) === entry) sessionQueues.delete(props.ctunId);
      });
    };
  }, [entry]);
  const release = () => { keys.current.clear(); pointers.current.clear(); queue.releaseAll(); };
  useLayoutEffect(() => {
    release();
    return release;
  }, [queue, props.enabled, props.keyboardAllowed, props.mouseAllowed, props.descriptor?.index]);
  useEffect(() => {
    const visibility = () => { if (document.hidden) release(); };
    window.addEventListener("blur", release); document.addEventListener("visibilitychange", visibility);
    return () => { window.removeEventListener("blur", release); document.removeEventListener("visibilitychange", visibility); release(); };
  }, [queue]);
  useLayoutEffect(() => {
    const node = canvas.current;
    if (!node) return;
    // Streaming frames are drawn directly by the decoder. Invalidate any
    // pending legacy JPEG so it cannot overwrite the new stream.
    if (props.frame && props.frame.pixel_format !== 3) renderDesktopFrame(node, props.frame, () => current.current.onPaint?.());
    return () => { desktopRenderGeneration.set(node, (desktopRenderGeneration.get(node) ?? 0) + 1); };
  }, [canvas, props.frame]);
  useEffect(() => {
    const node = canvas.current; if (!node) return;
    const wheel = (event: WheelEvent) => {
      const access = current.current;
      if (!access.enabled || !access.mouseAllowed) return;
      event.preventDefault();
      const scale = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? node.clientHeight : 1;
      const clamp = (value: number) => Math.max(-32768, Math.min(32767, Math.round(value * scale)));
      queue.push({ scroll: { sequence: 0, horizontal: clamp(event.deltaX), vertical: clamp(event.deltaY) } });
    };
    // React's delegated wheel listener is passive in supported WebViews.
    node.addEventListener("wheel", wheel, { passive: false });
    return () => node.removeEventListener("wheel", wheel);
  }, [queue]);
  const point = (event: { clientX: number; clientY: number }) => {
    const { frame, descriptor } = current.current;
    if (!frame || !canvas.current) return null;
    const bounds = canvas.current.getBoundingClientRect();
    if (!bounds.width || !bounds.height) return null;
    const x = Math.max(0, Math.min(1, (event.clientX - bounds.left) / bounds.width));
    const y = Math.max(0, Math.min(1, (event.clientY - bounds.top) / bounds.height));
    return { pointer_move: { sequence: 0,
      x: (descriptor?.origin_x ?? 0) + Math.round(x * Math.max(0, (descriptor?.input_width ?? frame.width) - 1)),
      y: (descriptor?.origin_y ?? 0) + Math.round(y * Math.max(0, (descriptor?.input_height ?? frame.height) - 1)),
    } };
  };
  const syncModifiers = (event: { ctrlKey?: boolean; shiftKey?: boolean; altKey?: boolean; metaKey?: boolean }, ownUsage?: number) => {
    // A modifier may already be held when the canvas receives focus. Reconcile
    // the browser snapshot without duplicating left/right physical key events.
    for (const [down, left, right] of [[event.ctrlKey, 0xe0, 0xe4], [event.shiftKey, 0xe1, 0xe5],
      [event.altKey, 0xe2, 0xe6], [event.metaKey, 0xe3, 0xe7]] as const) {
      if (ownUsage === left || ownUsage === right || down === undefined) continue;
      if (down && !keys.current.has(left) && !keys.current.has(right)) {
        keys.current.add(left); queue.push({ key: { sequence: 0, key_code: left, down: true } });
      } else if (!down) for (const usage of [left, right]) {
        if (keys.current.delete(usage)) queue.push({ key: { sequence: 0, key_code: usage, down: false } });
      }
    }
  };
  const button = (value: number) => (["primary", "middle", "secondary"] as const)[value];
  const frameWidth = props.frame?.width ?? 0;
  const frameHeight = props.frame?.height ?? 0;
  const image = <canvas ref={canvas} className="connected-desktop" tabIndex={0}
    aria-label={tr("远程桌面，支持拖拽和键盘。Shift + Escape 退出控制。", "Remote desktop, supports dragging and keyboard. Shift + Escape leaves control.")}
    style={{
      touchAction: props.enabled && props.mouseAllowed ? "none" : "auto",
      ...(frameWidth > 0 && frameHeight > 0 ? { "--frame-aspect": String(frameWidth / frameHeight) } as Record<string, string> : {}),
    }}
    onBlur={release}
    onContextMenu={event => { if (props.enabled && props.mouseAllowed) event.preventDefault(); }}
    onPointerDown={event => {
      if (!props.enabled || !props.mouseAllowed || !button(event.button)) return;
      const move = point(event); if (!move) return;
      event.preventDefault(); event.currentTarget.focus();
      event.currentTarget.setPointerCapture(event.pointerId); pointers.current.add(event.pointerId);
      syncModifiers(event); queue.push(move); queue.push({ pointer_button: { sequence: 0, button: button(event.button), down: true } });
    }}
    onPointerMove={event => {
      if (!props.enabled || !props.mouseAllowed) return;
      const move = point(event);
      if (!move) return;
      if (props.previewCanvas?.motion) props.previewCanvas.motion[0]++;
      queue.push(move);
    }}
    onPointerUp={event => {
      if (!button(event.button)) return;
      const move = point(event); if (move) queue.push(move);
      queue.push({ pointer_button: { sequence: 0, button: button(event.button), down: false } });
      if (event.buttons === 0) { pointers.current.delete(event.pointerId); if (event.currentTarget.hasPointerCapture(event.pointerId)) event.currentTarget.releasePointerCapture(event.pointerId); }
    }}
    onPointerCancel={release}
    onLostPointerCapture={event => { if (pointers.current.has(event.pointerId)) release(); }}
    onKeyDown={event => {
      if (event.code === "Escape" && event.shiftKey) { event.preventDefault(); event.currentTarget.blur(); release(); return; }
      if (!props.enabled || !props.keyboardAllowed) return;
      const usage = desktopKeyUsage(event.code); if (usage === undefined) return;
      event.preventDefault(); syncModifiers(event, usage); keys.current.add(usage);
      queue.push({ key: { sequence: 0, key_code: usage, down: true } });
    }}
    onKeyUp={event => {
      const usage = desktopKeyUsage(event.code); if (usage === undefined || !keys.current.has(usage)) return;
      event.preventDefault(); keys.current.delete(usage);
      queue.push({ key: { sequence: 0, key_code: usage, down: false } });
      // Browsers on macOS may suppress other keyup events while Command is down.
      if (usage === 0xe3 || usage === 0xe7) release();
    }} />;
  const input = props.mobileInput;
  const surface = props.mobileGestures ? <MobileGestureSurface canvas={canvas} queue={queue}
    mode={input?.mode} ready={Boolean(props.frame)} canControl={props.enabled && props.mouseAllowed}
    move={(clientX, clientY) => {
      if (input?.mode === "mouse" && canvas.current) {
        const rect = canvas.current.getBoundingClientRect();
        canvas.current.dispatchEvent(new CustomEvent("remote-touch", { detail: {
          x: Math.max(0, Math.min(1, (clientX - rect.left) / rect.width)),
          y: Math.max(0, Math.min(1, (clientY - rect.top) / rect.height)),
        } }));
      }
      const event = point({ clientX, clientY });
      if (event) queue.push(event);
    }}>{image}</MobileGestureSurface> : image;
  if (!input || input.mode === "trackpad" || !props.frame || !props.enabled || !(input.mode === "mouse" ? props.mouseAllowed : props.keyboardAllowed)) return <>{surface}</>;
  return <>{surface}<MobileDesktopInput {...input} canvas={canvas} queue={queue} move={(x, y) => {
    const rect = canvas.current?.getBoundingClientRect();
    if (!rect) return;
    const event = point({ clientX: rect.left + rect.width * x, clientY: rect.top + rect.height * y });
    if (event) queue.push(event);
  }} /></>;
}
