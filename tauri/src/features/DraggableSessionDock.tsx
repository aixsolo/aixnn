import { useEffect, useId, useRef, useState, type CSSProperties, type KeyboardEvent, type PointerEvent, type ReactNode } from "react";
import { ChevronDown, ChevronUp, Settings2 } from "lucide-react";
import { isScrollbarPointerDown } from "./useFloatingSurfaceDrag";
import { tr, useI18n } from "../i18n";

const HANDLE_WIDTH = 132;
const HANDLE_HEIGHT = 24;
const MARGIN = 12;
const STORAGE_KEY = "aixnn.remote.dock.position.v2";
type Viewport = { width: number; height: number };
type Point = { x: number; y: number };
const viewport = (): Viewport => ({ width: typeof window !== "undefined" && window.innerWidth > 0 ? window.innerWidth : 1024, height: typeof window !== "undefined" && window.innerHeight > 0 ? window.innerHeight : 768 });

/**
 * 将悬浮工具栏把手坐标限制在可视工作区范围内：
 * 顶部允许 `y = 0` 贴顶悬浮，左右与底部保留 `MARGIN` 安全边距。
 */
export function clampDock(point: Point, bounds: Viewport): Point {
  return {
    x: Math.max(MARGIN, Math.min(point.x, Math.max(MARGIN, bounds.width - HANDLE_WIDTH - MARGIN))),
    y: Math.max(0, Math.min(point.y, Math.max(0, bounds.height - HANDLE_HEIGHT - MARGIN))),
  };
}

function anchorDock(point: Point, bounds: Viewport): Point {
  return clampDock(point.y <= 4 ? { x: (bounds.width - HANDLE_WIDTH) / 2, y: 0 } : point, bounds);
}

function initialPosition(bounds: Viewport): Point {
  try {
    const saved = JSON.parse(globalThis.localStorage?.getItem(STORAGE_KEY) ?? "null");
    if (saved && Number.isFinite(saved.x) && Number.isFinite(saved.y) && saved.x >= 0 && saved.x <= 1 && saved.y >= 0 && saved.y <= 1) {
      return anchorDock({ x: MARGIN + saved.x * Math.max(0, bounds.width - HANDLE_WIDTH - MARGIN * 2), y: saved.y * Math.max(0, bounds.height - HANDLE_HEIGHT - MARGIN) }, bounds);
    }
  } catch { /* A blocked or invalid preference keeps the default top-center anchor. */ }
  return anchorDock({ x: 0, y: 0 }, bounds);
}

/**
 * 远程会话顶部居中悬停工具栏（原左下角 FAB）：
 * 默认贴顶居中收起为窄胶囊，鼠标悬停或点击后向下展开分类设置面板，移开后可自动收起。
 */
export function DraggableSessionDock({
  open,
  onToggle,
  onOpenChange,
  connected,
  label,
  children,
}: {
  open: boolean;
  onToggle: () => void;
  onOpenChange?: (open: boolean) => void;
  connected: boolean;
  label: string;
  children: ReactNode;
}) {
  useI18n();
  const hint = useId();
  const [autoHide, setAutoHide] = useState(() => {
    try { return globalThis.localStorage?.getItem("aixnn.remote.fab.auto-hide") !== "false"; } catch { return true; }
  });
  const [bounds, setBounds] = useState(viewport);
  const [position, setPosition] = useState(() => initialPosition(viewport()));
  const positionRef = useRef(position);
  const openRef = useRef(open);
  openRef.current = open;
  const drag = useRef<{ id: number; start: Point; origin: Point; moved: boolean } | null>(null);
  const suppressClick = useRef(false);
  const closeTimer = useRef<number | null>(null);
  const [dragging, setDragging] = useState(false);

  const clearCloseTimer = () => {
    if (closeTimer.current !== null && typeof window !== "undefined") {
      window.clearTimeout(closeTimer.current);
      closeTimer.current = null;
    }
  };

  const setMenuOpen = (next: boolean) => {
    if (next === openRef.current) return;
    if (onOpenChange) onOpenChange(next);
    else onToggle();
  };

  const move = (next: Point, persist = false) => {
    const point = clampDock(next, viewport());
    positionRef.current = point; setPosition(point);
    if (persist) {
      const view = viewport();
      try {
        globalThis.localStorage?.setItem(
          STORAGE_KEY,
          JSON.stringify({
            x: (point.x - MARGIN) / Math.max(1, view.width - HANDLE_WIDTH - MARGIN * 2),
            y: point.y / Math.max(1, view.height - HANDLE_HEIGHT - MARGIN),
          }),
        );
      } catch { /* Movement still works without storage. */ }
    }
  };

  useEffect(() => {
    const resize = () => {
      const next = viewport();
      setBounds(next);
      const point = drag.current ? clampDock(positionRef.current, next) : anchorDock(positionRef.current, next);
      positionRef.current = point;
      setPosition(point);
    };
    if (typeof window !== "undefined") window.addEventListener?.("resize", resize);
    return () => { clearCloseTimer(); if (typeof window !== "undefined") window.removeEventListener?.("resize", resize); };
  }, []);

  const edge = position.y <= 4
    ? "top"
    : position.x <= MARGIN
    ? "left"
    : position.x >= bounds.width - HANDLE_WIDTH - MARGIN
    ? "right"
    : "none";
  const above = position.y - MARGIN - 8;
  const below = bounds.height - position.y - HANDLE_HEIGHT - MARGIN - 8;
  const side = position.y <= 4 || below >= above ? "below" : "above";
  // ToDesk 风格窄主卡片宽度（约 244px），二级菜单向右侧级联浮出，靠右停靠时自动向左展开。
  const panelWidth = Math.min(252, Math.max(232, bounds.width - MARGIN * 2));
  const desiredLeft = position.x + (HANDLE_WIDTH - panelWidth) / 2;
  const panelLeft = Math.max(MARGIN, Math.min(desiredLeft, bounds.width - panelWidth - MARGIN)) - position.x;
  const flyoutSide = position.x + panelLeft + panelWidth + 276 <= bounds.width - MARGIN ? "right" : "left";
  const style = {
    left: position.x,
    top: position.y === 0 ? "var(--remote-dock-top, 0px)" : position.y,
    "--dock-panel-left": `${panelLeft}px`,
    "--dock-panel-width": `${panelWidth}px`,
    "--dock-panel-height": `${Math.max(140, side === "above" ? above : below)}px`,
  } as CSSProperties;

  const startDrag = (event: PointerEvent<HTMLElement>) => {
    if (event.button !== 0 || drag.current) return;
    const target = event.target as { closest?: (selector: string) => unknown } | null;
    const interactive = target?.closest?.("button, input, select, textarea, a, summary, label");
    if (interactive && interactive !== event.currentTarget) return;
    // Allow dragging the settings scrollbar without initiating dock movement.
    if (isScrollbarPointerDown(event)) return;
    clearCloseTimer();
    suppressClick.current = false;
    drag.current = { id: event.pointerId, start: { x: event.clientX, y: event.clientY }, origin: positionRef.current, moved: false };
    event.currentTarget.setPointerCapture?.(event.pointerId);
  };
  const moveDrag = (event: PointerEvent<HTMLElement>) => {
    const current = drag.current; if (!current || current.id !== event.pointerId) return;
    const dx = event.clientX - current.start.x, dy = event.clientY - current.start.y;
    if (!current.moved && Math.hypot(dx, dy) < 6) return;
    current.moved = true; setDragging(true); event.preventDefault();
    move({ x: current.origin.x + dx, y: current.origin.y + dy });
  };
  const endDrag = (event: PointerEvent<HTMLElement>) => {
    const current = drag.current; if (!current || current.id !== event.pointerId) return;
    suppressClick.current = current.moved; drag.current = null; setDragging(false);
    if (current.moved) {
      const point = positionRef.current, view = viewport();
      const x = point.x <= MARGIN + 24 ? MARGIN : point.x >= view.width - HANDLE_WIDTH - MARGIN - 24 ? view.width - HANDLE_WIDTH - MARGIN : point.x;
      const y = point.y <= 24 ? 0 : point.y;
      move({ x, y }, true);
    }
    if (event.currentTarget.hasPointerCapture?.(event.pointerId)) event.currentTarget.releasePointerCapture(event.pointerId);
  };
  const cancelDrag = (event: PointerEvent<HTMLElement>) => {
    if (drag.current?.id === event.pointerId) { drag.current = null; setDragging(false); }
  };
  const keyMove = (event: KeyboardEvent<HTMLElement>) => {
    if (!event.altKey || !["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(event.key)) return;
    event.preventDefault(); event.stopPropagation(); const step = event.shiftKey ? 24 : 8;
    move({ x: positionRef.current.x + (event.key === "ArrowLeft" ? -step : event.key === "ArrowRight" ? step : 0), y: positionRef.current.y + (event.key === "ArrowUp" ? -step : event.key === "ArrowDown" ? step : 0) }, true);
  };
  const dragHandlers = {
    onPointerDown: startDrag,
    onPointerMove: moveDrag,
    onPointerUp: endDrag,
    onPointerCancel: cancelDrag,
    onLostPointerCapture: cancelDrag,
    onKeyDown: keyMove,
  };

  const handleMouseEnter = () => {
    clearCloseTimer();
    if (!open && !dragging) setMenuOpen(true);
  };
  const handleMouseLeave = () => {
    clearCloseTimer();
    if (!autoHide || !open || dragging) return;
    const activeTag = typeof document !== "undefined" ? (document.activeElement as HTMLElement | null)?.tagName : undefined;
    if (activeTag === "SELECT" || activeTag === "INPUT") return;
    if (typeof window !== "undefined") {
      closeTimer.current = window.setTimeout(() => {
        closeTimer.current = null;
        if (!drag.current) setMenuOpen(false);
      }, 300);
    }
  };

  return (
    <div
      className={`remote-session-dock ${dragging ? "is-dragging" : ""}`}
      data-side={side}
      data-edge={edge}
      data-flyout-side={flyoutSide}
      data-half-hidden={autoHide && !open && !dragging && edge !== "none"}
      style={style}
      onMouseEnter={handleMouseEnter}
      onMouseLeave={handleMouseLeave}
      onKeyDown={event => { event.stopPropagation(); }}
    >
      {open && (
        <div className="remote-session-panel-shell" {...dragHandlers}>
          {children}
          <label className="remote-session-auto-hide">
            <input
              type="checkbox"
              checked={autoHide}
              onChange={event => {
                const next = event.target.checked;
                setAutoHide(next);
                try { globalThis.localStorage?.setItem("aixnn.remote.fab.auto-hide", String(next)); } catch { /* Session setting still works. */ }
              }}
            />
            {tr("移开时自动收起", "Auto-hide on mouse leave")}
          </label>
        </div>
      )}
      <button
        id="remote-session-fab"
        type="button"
        className="remote-session-fab"
        aria-label={label}
        aria-expanded={open}
        aria-controls="remote-session-settings"
        aria-describedby={hint}
        {...dragHandlers}
        onClick={event => {
          if (suppressClick.current && event?.detail !== 0) { suppressClick.current = false; return; }
          suppressClick.current = false;
          onToggle();
        }}
      >
        <Settings2 size={14} aria-hidden="true" />
        <span>{tr("工具栏", "Toolbar")}</span>
        {open ? <ChevronUp size={13} aria-hidden="true" /> : <ChevronDown size={13} aria-hidden="true" />}
        <span className={`dot ${connected ? "success" : "warning"}`} aria-hidden="true" />
      </button>
      <span id={hint} className="remote-session-drag-hint">
        {tr("鼠标悬停展开菜单；拖动调整位置，或按 Alt 加方向键移动。", "Hover to expand menu; drag to move, or use Alt plus arrow keys.")}
      </span>
    </div>
  );
}
