import { useEffect, useLayoutEffect, useRef, useState, type ReactNode, type PointerEvent } from "react";
import { invoke } from "@tauri-apps/api/core";
import { tr, localizeError, useI18n } from "../i18n";
import "./RemoteCollaboration.css";
const useClientLayoutEffect = typeof window === "undefined" ? useEffect : useLayoutEffect;
export type CollaborationPoint = { x: number; y: number };
type Participant = { participant_id: number; cursor: CollaborationPoint | null; stroke: CollaborationPoint[] };
type Snapshot = { request_id: string; collaboration_id: string; display_index: number; participant_id: number; participants: Participant[]; shared_control: boolean };
type Owner = { id: string; sequence: number; stopped: boolean; timer?: number; dirty: boolean; cursor: CollaborationPoint | null; stroke?: CollaborationPoint[] };
type Props = { ctunId: string; displayIndex: number; enabled: boolean; mouseAllowed: boolean; children: ReactNode; renderControls?: (controls: ReactNode) => ReactNode; onAnnotationModeChange: (annotating: boolean) => void };
export function normalizedCollaborationPoint(x: number, y: number, bounds: { left: number; top: number; width: number; height: number }): CollaborationPoint | null {
  if (!bounds.width || !bounds.height || x < bounds.left || y < bounds.top || x > bounds.left + bounds.width || y > bounds.top + bounds.height) return null;
  return { x: Math.round((x - bounds.left) / bounds.width * 65535), y: Math.round((y - bounds.top) / bounds.height * 65535) };
}
export function RemoteCollaboration(props: Props) { return <Session key={`${props.ctunId}-${props.displayIndex}`} {...props} />; }
function Session({ ctunId, displayIndex, enabled, mouseAllowed, children, renderControls, onAnnotationModeChange }: Props) {
  useI18n();
  const [phase, setPhase] = useState<"off" | "joining" | "joined">("off"), [mode, setMode] = useState<"laser" | "annotation">("laser");
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null), [error, setError] = useState("");
  const [bounds, setBounds] = useState({ left: 0, top: 0, width: 0, height: 0 });
  const wrapper = useRef<HTMLDivElement>(null), owner = useRef<Owner | null>(null), live = useRef(true), allowed = useRef(enabled), mouse = useRef(mouseAllowed), drawing = useRef<number | null>(null);
  const serial = useRef<Promise<unknown>>(Promise.resolve()); allowed.current = enabled; mouse.current = mouseAllowed;
  const rpc = (item: Owner, operation: "join" | "poll" | "update" | "leave") => {
    const requestId = crypto.randomUUID();
    const data = operation === "update" ? { sequence: ++item.sequence, cursor: item.cursor, stroke: item.stroke ?? null } : {};
    const result = serial.current.catch(() => {}).then(async () => {
      if (operation !== "leave" && (!live.current || !allowed.current || item.stopped || owner.current !== item)) throw new Error("Collaboration stopped");
      const packet = await invoke<Snapshot>("remote_ctun_collaboration", { request: { ctun_id: ctunId, request_id: requestId, collaboration_id: item.id, display_index: displayIndex, operation, ...data } });
      const validPoint = (p: CollaborationPoint) => Number.isInteger(p.x) && Number.isInteger(p.y) && p.x >= 0 && p.x <= 65535 && p.y >= 0 && p.y <= 65535;
      if (packet.request_id !== requestId || packet.collaboration_id !== item.id || packet.display_index !== displayIndex || packet.shared_control !== true || !Array.isArray(packet.participants) || packet.participants.length > 32 || packet.participants.some(p => !Number.isInteger(p.participant_id) || !Array.isArray(p.stroke) || p.stroke.length > 64 || p.stroke.some(point => !validPoint(point)) || (p.cursor !== null && !validPoint(p.cursor)))) throw new Error("Invalid collaboration snapshot");
      return packet;
    }); serial.current = result; return result;
  };
  const leave = (item: Owner) => { if (item.stopped) return; item.stopped = true; drawing.current = null; if (item.timer !== undefined) window.clearTimeout(item.timer); if (owner.current === item) owner.current = null; void rpc(item, "leave").catch(() => {}); };
  useEffect(() => { live.current = true; return () => { live.current = false; if (owner.current) leave(owner.current); }; }, [ctunId, displayIndex]);
  useClientLayoutEffect(() => { onAnnotationModeChange(phase === "joined" && mode === "annotation" && mouseAllowed); return () => onAnnotationModeChange(false); }, [phase, mode, mouseAllowed, onAnnotationModeChange]);
  useEffect(() => { if (!enabled) { if (owner.current) leave(owner.current); setPhase("off"); setSnapshot(null); } }, [enabled]);
  useEffect(() => { if (!mouseAllowed && owner.current) { owner.current.cursor = null; owner.current.stroke = undefined; owner.current.dirty = false; drawing.current = null; setMode("laser"); } }, [mouseAllowed]);
  useClientLayoutEffect(() => {
    if (phase !== "joined") return;
    const root = wrapper.current, canvas = root?.querySelector("canvas"); if (!root || !canvas) return;
    const measure = () => { const a = root.getBoundingClientRect(), b = canvas.getBoundingClientRect(); setBounds({ left: b.left - a.left, top: b.top - a.top, width: b.width, height: b.height }); };
    measure(); const observer = new ResizeObserver(measure); observer.observe(canvas); observer.observe(root);
    canvas.addEventListener("remote-viewport", measure);
    return () => { observer.disconnect(); canvas.removeEventListener("remote-viewport", measure); };
  }, [children, phase]);
  const join = async () => {
    if (!enabled || owner.current) return;
    const item: Owner = { id: crypto.randomUUID(), sequence: 0, stopped: false, dirty: false, cursor: null }; owner.current = item; setPhase("joining"); setError("");
    const poll = async (operation: "join" | "poll" | "update") => {
      try { const packet = await rpc(item, operation); if (!live.current || item.stopped || owner.current !== item) return; setSnapshot(packet); setPhase("joined"); item.timer = window.setTimeout(() => { const next = item.dirty && mouse.current ? "update" : "poll"; item.dirty = false; void poll(next); }, 100); }
      catch (reason) { if (!item.stopped) { leave(item); if (live.current) { setPhase("off"); setSnapshot(null); setError(localizeError(reason)); } } }
    }; await poll("join");
  };
  const point = (event: PointerEvent<HTMLDivElement>) => { const canvas = wrapper.current?.querySelector("canvas"); return canvas ? normalizedCollaborationPoint(event.clientX, event.clientY, canvas.getBoundingClientRect()) : null; };
  const move = (event: PointerEvent<HTMLDivElement>) => {
    const item = owner.current; if (!item || phase !== "joined" || !mouseAllowed) return;
    const next = point(event); if (!next) return; item.cursor = next; item.dirty = true;
    if (mode === "annotation" && drawing.current === event.pointerId) { const points = item.stroke ?? []; item.stroke = points.length < 64 ? [...points, next] : [...points.slice(0, 63), next]; }
    if (mode === "annotation") { event.preventDefault(); event.stopPropagation(); }
  };
  const controls = <>
<div className="collaboration-toolbar"><button type="button" className="outline" disabled={!enabled || phase === "joining"} onClick={() => { if (owner.current) { leave(owner.current); setPhase("off"); setSnapshot(null); } else void join(); }}>{phase === "off" ? tr("进入协作", "Join collaboration") : phase === "joining" ? tr("正在加入…", "Joining…") : tr("离开协作", "Leave collaboration")}</button>
      {phase === "joined" && <><label>{tr("协作模式", "Collaboration mode")}<select value={mode} disabled={!mouseAllowed} onChange={event => { drawing.current = null; setMode(event.target.value as "laser" | "annotation"); }}><option value="laser">{tr("激光指针与控制", "Laser and control")}</option><option value="annotation">{tr("标注画笔", "Annotation pen")}</option></select></label><button type="button" className="outline" disabled={!mouseAllowed} onClick={() => { const item = owner.current; if (item) { item.stroke = []; item.dirty = true; } }}>{tr("清除我的标注", "Clear my annotation")}</button><span role="status">{tr(`共 ${snapshot?.participants.length ?? 0} 人`, `${snapshot?.participants.length ?? 0} participants`)}</span></>}
    </div>
    {phase === "joined" && <p className="hint">{tr("已授权参与者共享控制，最后收到的输入生效。标注模式只画线，不向远端发送鼠标输入。光标和标注仅在当前显示器共享。", "Authorized participants share control; the latest input takes effect. Annotation mode draws without sending mouse input. Pointers and annotations stay on this display.")}{!mouseAllowed && ` ${tr("无鼠标权限，仅查看协作。", "Mouse permission is required to publish; you can view collaboration.")}`}</p>}
  </>;
  return <section className="remote-collaboration" aria-label={tr("桌面协作", "Desktop collaboration")}>
    {renderControls ? renderControls(controls) : controls}
    <div ref={wrapper} className="collaboration-stage" onPointerMoveCapture={move} onPointerLeave={() => { if (owner.current && mouseAllowed) { owner.current.cursor = null; owner.current.dirty = true; } }}
      onPointerDownCapture={event => { if (phase !== "joined" || mode !== "annotation" || !mouseAllowed || !owner.current) return; const next = point(event); if (!next) return; drawing.current = event.pointerId; owner.current.stroke = [next]; owner.current.cursor = next; owner.current.dirty = true; event.currentTarget.setPointerCapture?.(event.pointerId); event.preventDefault(); event.stopPropagation(); }}
      onPointerUpCapture={event => { if (drawing.current === event.pointerId) { move(event); drawing.current = null; event.currentTarget.releasePointerCapture?.(event.pointerId); } }}
      onPointerCancel={() => { drawing.current = null; }} onWheelCapture={event => { if (phase === "joined" && mode === "annotation") { event.preventDefault(); event.stopPropagation(); } }}>
      {children}
      {phase === "joined" && <svg className={`collaboration-overlay ${mode === "annotation" && mouseAllowed ? "annotating" : ""}`} style={bounds} viewBox="0 0 65535 65535" preserveAspectRatio="none" aria-label={tr("共享指针和标注", "Shared pointers and annotations")}>
        {snapshot?.participants.map(participant => <g key={participant.participant_id} className={`collaborator color-${participant.participant_id % 4}`}>
          {participant.stroke.length > 0 && <polyline points={participant.stroke.map(p => `${p.x},${p.y}`).join(" ")} fill="none" stroke="currentColor" strokeWidth={3} vectorEffect="non-scaling-stroke" strokeLinecap="round" strokeLinejoin="round" />}
          {participant.cursor && <g transform={`translate(${participant.cursor.x} ${participant.cursor.y})`}><circle r={350} fill="currentColor" vectorEffect="non-scaling-stroke" /><text x={650} y={-500} fontSize={1200} fill="currentColor">{tr(`参与者 ${participant.participant_id}`, `Participant ${participant.participant_id}`)}</text></g>}
        </g>)}
      </svg>}
    </div>
    {error && <p className="connection-error" role="alert">{error}</p>}
  </section>;
}
