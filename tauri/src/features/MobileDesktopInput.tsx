import { useEffect, useRef, useState, type PointerEvent, type RefObject } from "react";
import { ChevronDown, ChevronUp, GripHorizontal, MousePointer2, X } from "lucide-react";
import { tr } from "../i18n";
import type { DesktopInputQueue } from "./RemoteDesktopCanvas";

type Mode = "mouse" | "keyboard" | "trackpad";
export type MobileInput = { mode: Mode; close: () => void };
type Props = MobileInput & {
  queue: DesktopInputQueue;
  canvas: RefObject<HTMLCanvasElement>;
  move: (x: number, y: number) => void;
};

const clamp = (x: number) => Math.max(0, Math.min(1, x));

export function MobileDesktopInput({ queue, canvas, move, mode, close }: Props) {
  const [direction, setDirection] = useState<"up" | "down">();
  const [cursor, setCursor] = useState({ x: .5, y: .5 });

  useEffect(() => {
    const node = canvas.current;
    const refresh = () => {
      const bounds = node?.getBoundingClientRect();
      const stage = node?.parentElement?.getBoundingClientRect();
      if (!stage || !bounds?.width || !bounds.height) return;
      // Panning can put the previous pointer outside the visible desktop.
      setCursor(({ x, y }) => ({
        x: clamp((Math.max(stage.left, Math.min(stage.right - 1, bounds.left + x * bounds.width)) - bounds.left) / bounds.width),
        y: clamp((Math.max(stage.top, Math.min(stage.bottom - 1, bounds.top + y * bounds.height)) - bounds.top) / bounds.height),
      }));
    };
    const followTouch = (event: Event) => {
      const { x, y } = (event as CustomEvent<{ x: number; y: number }>).detail;
      setCursor({ x, y });
    };
    refresh();
    node?.addEventListener("remote-viewport", refresh);
    node?.addEventListener("remote-touch", followTouch);
    return () => {
      node?.removeEventListener("remote-viewport", refresh);
      node?.removeEventListener("remote-touch", followTouch);
    };
  }, [canvas]);
  const drag = useRef<{ id: number; x: number; y: number }>();
  const wheel = useRef<{ id: number; y: number; moved: boolean }>();
  useEffect(() => {
    return () => { drag.current = undefined; wheel.current = undefined; queue.releaseAll(); };
  }, [queue, mode]);

  if (mode === "keyboard") return <MobileKeyboard queue={queue} close={close} />;
  const button = (name: "primary" | "secondary") => ({
    onPointerDown(event: PointerEvent<HTMLButtonElement>) {
      event.preventDefault();
      event.currentTarget.setPointerCapture(event.pointerId);
      move(cursor.x, cursor.y);
      queue.push({ pointer_button: { sequence: 0, button: name, down: true } });
    },
    onPointerUp() { queue.push({ pointer_button: { sequence: 0, button: name, down: false } }); },
    onPointerCancel() { queue.releaseAll(); },
  });
  const scroll = (vertical: number) => {
    setDirection(vertical < 0 ? "up" : "down");
    queue.push({ scroll: { sequence: 0, horizontal: 0, vertical } });
  };
  const bounds = canvas.current?.getBoundingClientRect();
  const stage = canvas.current?.parentElement?.getBoundingClientRect();
  if (!bounds || !stage) return null;
  const position = {
    left: bounds.left - stage.left + bounds.width * cursor.x,
    top: bounds.top - stage.top + bounds.height * cursor.y,
  };
  return (
    <div className="mobile-remote-mouse" style={position} onContextMenu={e => e.preventDefault()}>
      <MousePointer2 className="mobile-remote-cursor" size={23} />
      <button type="button" className="mouse-close" aria-label={tr("隐藏鼠标", "Hide mouse")} onClick={close}><X size={16} /></button>
      <button type="button" className="mouse-left" aria-label={tr("鼠标左键", "Left click")} {...button("primary")} />
      <button type="button" className="mouse-right" aria-label={tr("鼠标右键", "Right click")} {...button("secondary")} />
      <button type="button" className="mouse-wheel" data-direction={direction} onAnimationEnd={() => setDirection(undefined)} aria-label={tr("滚轮，上下滑动", "Scroll wheel, swipe vertically")}
        onPointerDown={event => {
          event.currentTarget.setPointerCapture(event.pointerId);
          move(cursor.x, cursor.y);
          const rect = event.currentTarget.getBoundingClientRect();
          setDirection(event.clientY < rect.top + rect.height / 2 ? "up" : "down");
          wheel.current = { id: event.pointerId, y: event.clientY, moved: false };
        }}
        onPointerMove={event => {
          const w = wheel.current;
          if (!w || w.id !== event.pointerId) return;
          const delta = event.clientY - w.y;
          if (Math.abs(delta) < 5) return;
          w.y = event.clientY;
          w.moved = true;
          scroll(Math.round(delta * 3));
        }}
        onPointerCancel={() => { wheel.current = undefined; setDirection(undefined); }}
        onPointerUp={event => {
          const w = wheel.current;
          if (w && !w.moved) {
            const rect = event.currentTarget.getBoundingClientRect();
            scroll(event.clientY < rect.top + rect.height / 2 ? -100 : 100);
          }
          wheel.current = undefined;
        }}>
        <ChevronUp size={15} /><GripHorizontal size={15} /><ChevronDown size={15} />
      </button>
      <button type="button" className="mouse-pad" aria-label={tr("滑动移动指针", "Slide to move pointer")}
        onPointerDown={event => {
          event.preventDefault();
          event.currentTarget.setPointerCapture(event.pointerId);
          drag.current = { id: event.pointerId, x: event.clientX, y: event.clientY };
        }}
        onPointerMove={event => {
          const d = drag.current;
          const rect = canvas.current?.getBoundingClientRect();
          if (!d || d.id !== event.pointerId || !rect?.width || !rect.height) return;
          const dx = event.clientX - d.x, dy = event.clientY - d.y;
          d.x = event.clientX; d.y = event.clientY;
          const view = canvas.current!.parentElement!.getBoundingClientRect();
          const x = clamp((Math.max(view.left, Math.min(view.right - 1, rect.left + cursor.x * rect.width + dx)) - rect.left) / rect.width);
          const y = clamp((Math.max(view.top, Math.min(view.bottom - 1, rect.top + cursor.y * rect.height + dy)) - rect.top) / rect.height);
          setCursor({ x, y });
          move(x, y);
        }}
        onLostPointerCapture={() => { drag.current = undefined; }}>
        <GripHorizontal size={24} />
      </button>
    </div>
  );
}

// Soft keyboards often emit only input events (no physical key code).
const lower = "abcdefghijklmnopqrstuvwxyz1234567890 -=[]\\;'\u0060,./";
const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*() _+{}|:"~<>?';
const usage = [...Array.from({ length: 36 }, (_, i) => i + 4), 44,45,46,47,48,49,51,52,53,54,55,56];

export function mobileKeystroke(character: string) {
  const index = lower.indexOf(character);
  const shifted = index < 0;
  const code = usage[shifted ? upper.indexOf(character) : index];
  return code ? { code, shifted } : null;
}

function MobileKeyboard({ queue, close }: Pick<Props, "queue" | "close">) {
  const [hint, setHint] = useState(false);
  const key = (key_code: number, down: boolean) => queue.push({ key: { sequence: 0, key_code, down } });
  const tap = (code: number) => { key(code, true); key(code, false); };
  const shortcuts = { Esc: 41, Tab: 43, "⌫": 42, "↵": 40 };
  return <div className="mobile-remote-keys">
    <input autoFocus autoCapitalize="off" autoCorrect="off" autoComplete="off" spellCheck={false}
      aria-label={tr("远程键盘", "Remote keyboard")} placeholder={tr("输入英文或数字", "Type letters or numbers")}
      onKeyDown={event => {
        const code = ({ Backspace: 42, Enter: 40, Escape: 41, Tab: 43 } as Record<string, number>)[event.key];
        if (code) { event.preventDefault(); tap(code); }
      }}
      onBeforeInput={event => {
        if ((event.nativeEvent as InputEvent).inputType === "deleteContentBackward") { event.preventDefault(); tap(42); }
      }}
      onInput={event => {
        if ((event.nativeEvent as InputEvent).isComposing) return;
        const value = event.currentTarget.value;
        event.currentTarget.value = "";
        const keys = Array.from(value, mobileKeystroke);
        setHint(keys.some(k => !k) || keys.length > 12);
        if (keys.length > 12 || keys.some(k => !k)) return;
        for (const k of keys) if (k) {
          if (k.shifted) key(225, true);
          tap(k.code);
          if (k.shifted) key(225, false);
        }
      }} />
    {Object.entries(shortcuts).map(([label, code]) => <button type="button" key={label} onPointerDown={e => e.preventDefault()} onClick={() => tap(code)}>{label}</button>)}
    <button type="button" aria-label={tr("关闭键盘", "Close keyboard")} onClick={close}><X size={16} /></button>
    {hint && <small>{tr("未发送。中文或长文本请用剪贴板。", "Not sent. Use the clipboard for Unicode or long text.")}</small>}
  </div>;
}
