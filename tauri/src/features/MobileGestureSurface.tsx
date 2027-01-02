import { useLayoutEffect, useRef, useState, type CSSProperties, type PointerEvent, type ReactNode, type RefObject } from "react";
import { MousePointer2 } from "lucide-react";
import { tr } from "../i18n";
import type { DesktopInputQueue } from "./RemoteDesktopCanvas";

type Point = { x: number; y: number };
type View = Point & { scale: number };
type Finger = { start: Point; at: Point };
type Action = "pending" | "drag" | "move" | "pan" | "viewport" | "scroll" | "consumed";
type Props = {
  canvas: RefObject<HTMLCanvasElement>;
  queue: DesktopInputQueue;
  canControl: boolean;
  ready: boolean;
  mode?: string;
  move: (clientX: number, clientY: number) => void;
  children: ReactNode;
};
const fit: View = { scale: 1, x: 0, y: 0 };
const distance = (a: Point, b: Point) => Math.hypot(a.x - b.x, a.y - b.y);
const center = (points: Point[]) => ({
  x: points.reduce((sum, p) => sum + p.x, 0) / points.length,
  y: points.reduce((sum, p) => sum + p.y, 0) / points.length,
});
const inside = (p: Point, r: DOMRect) => p.x >= r.left && p.x <= r.right && p.y >= r.top && p.y <= r.bottom;
const position = (e: PointerEvent) => ({ x: e.clientX, y: e.clientY });
const slop = 8;
const holdMs = 500;

// Keep the image point under the initial midpoint under the moving midpoint.
// Letterboxed axes stay centered until the scaled image fills the viewport.
export function pinchView(base: View, start: Point, at: Point, ratio: number,
  stage: DOMRect, width: number, height: number): View {
  const scale = Math.min(4, Math.max(1, base.scale * ratio));
  const axis = (offset: number, from: number, to: number, middle: number, size: number, span: number) => {
    const limit = Math.max(0, (size * scale - span) / 2);
    const next = to - middle - (from - middle - offset) * scale / base.scale;
    return Math.max(-limit, Math.min(limit, next));
  };
  return {
    scale,
    x: axis(base.x, start.x, at.x, stage.left + stage.width / 2, width, stage.width),
    y: axis(base.y, start.y, at.y, stage.top + stage.height / 2, height, stage.height),
  };
}

export function MobileGestureSurface({ canvas, queue, canControl, ready, mode, move, children }: Props) {
  const surface = useRef<HTMLDivElement>(null);
  const pad = mode === "trackpad" && canControl;
  const pointer = useRef<Point>();
  const cursor = useRef<SVGSVGElement>(null);
  const place = (delta: Point = { x: 0, y: 0 }, send = true) => {
    const rect = canvas.current?.getBoundingClientRect();
    const box = surface.current?.getBoundingClientRect();
    if (!rect?.width || !rect.height || !box) return;
    const prev = pointer.current ?? { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
    const x = Math.max(rect.left, box.left, Math.min(rect.right - .01, box.right - .01, prev.x + delta.x));
    const y = Math.max(rect.top, box.top, Math.min(rect.bottom - .01, box.bottom - .01, prev.y + delta.y));
    pointer.current = { x, y };
    if (cursor.current) {
      cursor.current.style.left = (x - box.left) + "px";
      cursor.current.style.top = (y - box.top) + "px";
    }
    if (send) move(x, y);
  };
  const [view, setView] = useState(fit);
  const live = useRef(fit);
  const apply = (next: View) => { live.current = next; setView(next); };
  const fingers = useRef(new Map<number, Finger>()).current;
  const gesture = useRef({
    action: "pending" as Action, count: 0, started: 0, anchor: fit as Point,
    previous: fit as Point, span: 0, base: fit, width: 0, height: 0, canClick: false,
  }).current;
  const lastTap = useRef<{ at: number; point: Point }>();
  const timer = useRef<number>();
  const scheduled = useRef<number>();
  const stopFrame = () => {
    if (scheduled.current !== undefined) window.cancelAnimationFrame(scheduled.current);
    scheduled.current = undefined;
  };
  const stopTimer = () => { window.clearTimeout(timer.current); timer.current = undefined; };
  const button = (down: boolean, secondary = false) => queue.push({
    pointer_button: { sequence: 0, button: secondary ? "secondary" : "primary", down },
  });
  const click = (p: Point, secondary: boolean) => {
    if (!canControl || !gesture.canClick) return;
    // A few pixels of finger jitter can span many remote pixels on a phone.
    const previous = lastTap.current;
    const now = Date.now();
    const double = !secondary && previous && now - previous.at < 350 && distance(p, previous.point) < 12;
    const target = double ? previous.point : p;
    lastTap.current = secondary || double ? undefined : { at: now, point: p };
    if (pad) place(); else move(target.x, target.y);
    button(true, secondary);
    button(false, secondary);
  };
  const finishDrag = () => { if (gesture.action === "drag") button(false); };
  const cancel = () => {
    lastTap.current = undefined;
    stopTimer();
    stopFrame();
    finishDrag();
    fingers.clear();
    gesture.action = "consumed";
  };
  useLayoutEffect(() => {
    const hide = () => { if (document.hidden) cancel(); };
    window.addEventListener("blur", cancel);
    document.addEventListener("visibilitychange", hide);
    return () => {
      window.removeEventListener("blur", cancel);
      document.removeEventListener("visibilitychange", hide);
      cancel();
    };
  }, [canControl, ready, queue, mode]);
  useLayoutEffect(() => {
    const stage = surface.current, node = canvas.current;
    if (!stage || !node) return;
    const observer = new ResizeObserver(() => {
      cancel();
      if (pad) place(undefined, false);
      const rect = stage.getBoundingClientRect();
      const mid = { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
      const image = node.getBoundingClientRect();
      const base = live.current;
      if (base.scale !== 1) apply(pinchView(base, mid, mid, 1, rect, image.width / base.scale, image.height / base.scale));
    });
    observer.observe(node);
    observer.observe(stage);
    return () => observer.disconnect();
  }, [canvas, pad]);
  useLayoutEffect(() => {
    if (pad) place(undefined, false); else pointer.current = undefined;
    canvas.current?.dispatchEvent(new Event("remote-viewport"));
  }, [view, canvas, pad, ready]);

  const down = (event: PointerEvent<HTMLDivElement>) => {
    if (event.pointerType !== "touch") return;
    event.preventDefault();
    event.stopPropagation();
    if (!ready || !canvas.current) return;
    event.currentTarget.setPointerCapture(event.pointerId);
    stopTimer();
    stopFrame();
    const p = position(event);
    const rect = canvas.current.getBoundingClientRect();
    if (!fingers.size) {
      gesture.started = Date.now();
      gesture.action = "pending";
      gesture.count = 0;
    }
    fingers.set(event.pointerId, { start: p, at: p });
    if (gesture.action === "consumed") return;
    if (gesture.action === "drag" || fingers.size > 3 || fingers.size <= gesture.count) {
      finishDrag();
      gesture.action = "consumed";
      return;
    }
    const points = Array.from(fingers.values(), f => f.at);
    for (const f of fingers.values()) f.start = f.at;
    if (points.length > 1) lastTap.current = undefined;
    gesture.count = points.length;
    gesture.action = "pending";
    gesture.base = live.current;
    gesture.width = rect.width / gesture.base.scale;
    gesture.height = rect.height / gesture.base.scale;
    gesture.anchor = gesture.previous = center(points);
    gesture.span = points.length === 2 ? Math.max(1, distance(points[0], points[1])) : 0;
    gesture.canClick = pad || inside(gesture.anchor, rect);
    if (points.length === 1 && canControl && gesture.canClick) {
      timer.current = window.setTimeout(() => {
        if (gesture.action !== "pending" || fingers.size !== 1) return;
        if (pad) {
          place();
          button(true);
          gesture.action = "drag";
          return;
        }
        click(p, true);
        gesture.action = "consumed";
      }, holdMs);
    }
  };
  const motion = (event: PointerEvent<HTMLDivElement>) => {
    if (event.pointerType !== "touch") return;
    event.stopPropagation();
    const finger = fingers.get(event.pointerId);
    if (!finger || gesture.action === "consumed" || fingers.size !== gesture.count) return;
    finger.at = position(event);
    if (distance(finger.start, finger.at) >= slop) stopTimer();
    // Android and iOS dispatch separate move events for each finger.
    // Evaluate the complete sample before choosing scroll versus pinch.
    if (scheduled.current === undefined) scheduled.current = window.requestAnimationFrame(processMotion);
  };
  const processMotion = () => {
    scheduled.current = undefined;
    if (!surface.current || !fingers.size || fingers.size !== gesture.count || gesture.action === "consumed") return;
    const all = Array.from(fingers.values());
    const points = all.map(f => f.at);
    const mid = center(points);
    const two = points.length === 2;
    const span = two ? distance(points[0], points[1]) : 0;
    const pinch = two && Math.abs(span - gesture.span) > Math.max(6, gesture.span * .08);
    if (gesture.action === "pending") {
      if (!pinch && all.every(f => distance(f.at, f.start) < slop)) return;
      stopTimer();
      lastTap.current = undefined;
      if (points.length === 1) {
        if (pad) gesture.action = "move";
        else if (canControl && gesture.canClick) {
          gesture.action = "drag";
          move(gesture.anchor.x, gesture.anchor.y);
          button(true);
        } else gesture.action = "viewport";
      } else if (pinch) {
        gesture.action = "viewport";
      } else {
        // Native pointer moves arrive one finger at a time. Wait for parallel
        // travel before sending a wheel event, even on the first fast swipe.
        if (!all.every(f => distance(f.at, f.start) >= 4) || distance(mid, gesture.anchor) < slop) return;
        if (two && gesture.base.scale > 1) {
          gesture.action = "pan";
        } else {
          if (!canControl || !gesture.canClick) { gesture.action = "consumed"; return; }
          gesture.action = "scroll";
          if (pad) place(); else move(gesture.anchor.x, gesture.anchor.y);
        }
      }
    }
    if (pad && (gesture.action === "move" || gesture.action === "drag")) {
      place({ x: mid.x - gesture.previous.x, y: mid.y - gesture.previous.y });
      gesture.previous = mid;
    } else if (gesture.action === "drag") {
      move(mid.x, mid.y);
    } else if (gesture.action === "viewport" || gesture.action === "pan") {
      const ratio = two && gesture.action === "viewport" ? span / gesture.span : 1;
      apply(pinchView(gesture.base, gesture.anchor, mid, ratio, surface.current.getBoundingClientRect(), gesture.width, gesture.height));
    } else if (gesture.action === "scroll") {
      const dx = gesture.previous.x - mid.x, dy = gesture.previous.y - mid.y;
      if (Math.hypot(dx, dy) < 4) return;
      gesture.previous = mid;
      queue.push({ scroll: { sequence: 0, horizontal: Math.round(dx), vertical: Math.round(dy) } });
    }
  };
  const up = (event: PointerEvent<HTMLDivElement>) => {
    if (event.pointerType !== "touch") return;
    event.stopPropagation();
    stopTimer();
    const finger = fingers.get(event.pointerId);
    if (!finger) return;
    if (scheduled.current !== undefined) {
      stopFrame();
      processMotion();
    }
    if (gesture.action === "drag") {
      if (!pad) move(event.clientX, event.clientY);
      finishDrag();
      gesture.action = "consumed";
    }
    if (distance(finger.start, position(event)) >= slop && gesture.action === "pending") gesture.action = "consumed";
    fingers.delete(event.pointerId);
    if (fingers.size || gesture.action !== "pending") return;
    if (Date.now() - gesture.started < holdMs) {
      if (gesture.count === 3) apply(fit);
      else click(gesture.anchor, gesture.count === 2);
    }
    gesture.action = "consumed";
  };
  const abort = (event: PointerEvent<HTMLDivElement>) => {
    if (event.pointerType === "touch" && fingers.has(event.pointerId)) cancel();
  };
  return <>
    <div ref={surface} className="mobile-gesture-surface"
      style={{ "--remote-view": `translate3d(${view.x}px, ${view.y}px, 0) scale(${view.scale})` } as CSSProperties}
      onPointerDownCapture={down} onPointerMoveCapture={motion} onPointerUpCapture={up}
      onPointerCancelCapture={abort} onLostPointerCapture={abort} onContextMenu={e => e.preventDefault()}>
      {children}
      {pad && ready && <MousePointer2 ref={cursor} className="mobile-remote-cursor" size={23} aria-hidden="true" />}
    </div>
    {view.scale > 1 && <button type="button" className="mobile-zoom-reset" onClick={() => { cancel(); apply(fit); }}
      aria-label={tr("恢复画面大小", "Fit desktop to screen")}>{Math.round(view.scale * 100)}% ↺</button>}
  </>;
}
