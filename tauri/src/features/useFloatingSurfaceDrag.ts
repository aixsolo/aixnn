import { useEffect, useRef, useState, type PointerEvent, type KeyboardEvent, type MouseEvent } from "react";
import { invoke } from "@tauri-apps/api/core";
import { localizeError, tr } from "../i18n";
export type DockEdge = "left" | "right" | "none";

/**
 * Detect pointer presses landing on a scrollable container's scrollbar gutter.
 * Because the entire floating panel surface is draggable, capturing pointer
 * events on a native scrollbar track would prevent users from dragging the thumb.
 */
export function isScrollbarPointerDown(event: PointerEvent<HTMLElement>): boolean {
  if (!Number.isFinite(event.clientX) || !Number.isFinite(event.clientY)) return false;
  let node = event.target as HTMLElement | null;
  const boundary = event.currentTarget;
  while (node && typeof node === "object") {
    if (typeof node.getBoundingClientRect === "function" && typeof node.clientWidth === "number" && typeof node.clientHeight === "number") {
      const rect = node.getBoundingClientRect();
      const hasVerticalBar = typeof node.scrollHeight === "number" && node.scrollHeight > node.clientHeight && node.clientWidth > 0 && rect.width > node.clientWidth;
      if (hasVerticalBar && event.clientX >= rect.left + node.clientWidth && event.clientX <= rect.right) return true;
      const hasHorizontalBar = typeof node.scrollWidth === "number" && node.scrollWidth > node.clientWidth && node.clientHeight > 0 && rect.height > node.clientHeight;
      if (hasHorizontalBar && event.clientY >= rect.top + node.clientHeight && event.clientY <= rect.bottom) return true;
    }
    if (node === boundary) break;
    node = (node as { parentElement?: HTMLElement | null }).parentElement ?? null;
  }
  return false;
}

/** Screen coordinates remain stable while the native webview moves beneath the pointer. */
export function useFloatingSurfaceDrag(activate: () => void, onMove: (edge: DockEdge) => void, onError: (message: string) => void) {
  const callbacks = useRef({ activate, onMove, onError }); callbacks.current = { activate, onMove, onError };
  const [dragging, setDragging] = useState(false);
  const live = useRef(true), sending = useRef(false), suppress = useRef(false);
  const drag = useRef<{ id: number; x: number; y: number; moved: boolean } | null>(null);
  const pending = useRef({ dx: 0, dy: 0, finished: false, snap: false });
  const flush = async () => {
    if (sending.current) return;
    sending.current = true;
    try {
      while (pending.current.dx || pending.current.dy || pending.current.finished) {
        const request = pending.current; pending.current = { dx: 0, dy: 0, finished: false, snap: false };
        const edge = await invoke<DockEdge>("move_floating_surface", request);
        if (live.current) callbacks.current.onMove(edge);
      }
    } catch (reason) {
      pending.current = { dx: 0, dy: 0, finished: false, snap: false };
      if (live.current) callbacks.current.onError(localizeError(reason));
    } finally { sending.current = false; }
  };
  const queue = (dx: number, dy: number, finished = false, snap = false) => {
    pending.current.dx += dx; pending.current.dy += dy;
    pending.current.finished ||= finished; pending.current.snap = snap;
    void flush();
  };
  useEffect(() => { live.current = true; return () => { live.current = false; if (drag.current?.moved) queue(0, 0, true, true); drag.current = null; }; }, []);
  const move = (event: PointerEvent<HTMLElement>) => {
    const current = drag.current; if (!current || current.id !== event.pointerId) return;
    const dx = event.screenX - current.x, dy = event.screenY - current.y;
    if (!current.moved && Math.hypot(dx, dy) < 6) return;
    current.moved = true; suppress.current = true; setDragging(true); event.preventDefault();
    current.x = event.screenX; current.y = event.screenY;
    queue(dx, dy);
  };
  const finish = (event: PointerEvent<HTMLElement>) => {
    const current = drag.current; if (!current || current.id !== event.pointerId) return;
    drag.current = null; setDragging(false);
    if (current.moved) queue(0, 0, true, true);
    if (event.currentTarget.hasPointerCapture?.(event.pointerId)) event.currentTarget.releasePointerCapture(event.pointerId);
  };
  return { dragging, nudge: (dx: number, dy: number) => queue(dx, dy, true, false), handlers: {
    title: tr("拖动调整位置；Alt + 方向键微调", "Drag to move; Alt + arrow keys to adjust"),
    onPointerDown: (event: PointerEvent<HTMLElement>) => {
      if (event.button !== 0 || drag.current) return;
      const target = event.target as { closest?: (selector: string) => unknown } | null;
      const interactive = target?.closest?.("button, input, select, textarea, a, summary, label");
      if (interactive && interactive !== event.currentTarget) return;
      // Skip drag capture when pressing a scrollable panel's scrollbar gutter.
      if (isScrollbarPointerDown(event)) return;
      suppress.current = false;
      drag.current = { id: event.pointerId, x: event.screenX, y: event.screenY, moved: false };
      event.currentTarget.setPointerCapture?.(event.pointerId);
    },
    onPointerMove: move,
    onPointerUp: (event: PointerEvent<HTMLElement>) => { move(event); finish(event); },
    onPointerCancel: finish,
    onLostPointerCapture: finish,
    onClick: (event: MouseEvent<HTMLElement>) => {
      if (suppress.current && event.detail !== 0) { suppress.current = false; event.preventDefault(); return; }
      suppress.current = false; callbacks.current.activate();
    },
    onKeyDown: (event: KeyboardEvent<HTMLElement>) => {
      if (!event.altKey || !["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(event.key)) return;
      event.preventDefault(); event.stopPropagation(); const step = event.shiftKey ? 32 : 8;
      queue(event.key === "ArrowLeft" ? -step : event.key === "ArrowRight" ? step : 0, event.key === "ArrowUp" ? -step : event.key === "ArrowDown" ? step : 0, true, false);
    },
  } };
}
