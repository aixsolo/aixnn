import { useEffect, useRef, useState, type ReactNode } from "react";
import { Camera, CameraOff } from "lucide-react";
import { invoke } from "@tauri-apps/api/core";
import { tr, localizeError, useI18n } from "../i18n";
import "./RemoteCamera.css";

type CameraPacket = {
  request_id: string; camera_id: string; width: number; height: number;
  sequence: number; jpeg_base64: string;
  state: "starting" | "running" | "stopped" | "unavailable" | "error";
  message: string | null;
};
type Owner = { id: string; deviceIndex: number; cancelled: boolean; timer?: number; sequence: number };
type Props = { ctunId: string; enabled: boolean; renderControls?: (controls: ReactNode) => ReactNode };
export function RemoteCamera(props: Props) { return <CameraSession key={props.ctunId} {...props} />; }
function CameraSession({ ctunId, enabled, renderControls }: Props) {
  useI18n();
  const [devices, setDevices] = useState<{index: number; name: string}[]>([]);
  const [selected, setSelected] = useState(0);
  const [listing, setListing] = useState(false);
  const [phase, setPhase] = useState<"off" | "starting" | "running">("off");
  const [frame, setFrame] = useState("");
  const [error, setError] = useState("");
  const owner = useRef<Owner | null>(null);
  const live = useRef(true), permitted = useRef(enabled);
  const serial = useRef<Promise<unknown>>(Promise.resolve());
  permitted.current = enabled;
  const rpc = (operation: "start" | "read" | "stop", item: Owner): Promise<CameraPacket> => {
    const requestId = crypto.randomUUID();
    const next = serial.current.catch(() => {}).then(async () => {
      if (operation !== "stop" && (!live.current || !permitted.current || item.cancelled || owner.current !== item)) throw new Error("Camera session was stopped");
      const packet = await invoke<CameraPacket>("remote_ctun_camera", { request: { ctun_id: ctunId, request_id: requestId, operation, camera_id: item.id, ...(operation === "start" ? { device_index: item.deviceIndex } : {}) } });
      if (packet.request_id !== requestId || packet.camera_id !== item.id || packet.width !== 640 || packet.height !== 480 || !Number.isSafeInteger(packet.sequence) || packet.sequence < 0 || typeof packet.jpeg_base64 !== "string" || packet.jpeg_base64.length > 349528 || !/^[A-Za-z0-9+/]*={0,2}$/.test(packet.jpeg_base64)) throw new Error("Invalid remote camera response");
      return packet;
    });
    serial.current = next;
    return next;
  };
  const release = (item: Owner) => {
    if (item.cancelled) return;
    item.cancelled = true;
    if (item.timer !== undefined) window.clearTimeout(item.timer);
    if (owner.current === item) owner.current = null;
    void rpc("stop", item).catch(() => {});
  };
  useEffect(() => {
    live.current = true;
    return () => { live.current = false; if (owner.current) release(owner.current); };
  }, [ctunId]);
  useEffect(() => {
    if (!enabled) { if (owner.current) release(owner.current); setFrame(""); setPhase("off"); }
  }, [enabled]);
  const refresh = async () => {
    if (!enabled || listing || owner.current) return;
    setListing(true); setError("");
    try {
      const requestId = crypto.randomUUID();
      const packet = await invoke<CameraPacket & { devices: {index: number; name: string}[] }>("remote_ctun_camera", { request: { ctun_id: ctunId, request_id: requestId, operation: "list" } });
      if (!live.current || !permitted.current) return;
      if (packet.request_id !== requestId || packet.state === "error" || !Array.isArray(packet.devices) || packet.devices.length > 32 || packet.devices.some(device => !Number.isInteger(device.index) || device.index < 0 || device.index >= 32 || typeof device.name !== "string" || device.name.length > 1024)) throw new Error(packet.message || "Invalid camera list");
      setDevices(packet.devices); setSelected(current => packet.devices.some(device => device.index === current) ? current : packet.devices[0]?.index ?? 0);
    } catch (reason) { if (live.current) setError(localizeError(reason)); }
    finally { if (live.current) setListing(false); }
  };
  const stop = () => { if (owner.current) release(owner.current); setFrame(""); setPhase("off"); };
  const start = async () => {
    if (!live.current || !permitted.current || owner.current) return;
    const item: Owner = { id: crypto.randomUUID(), deviceIndex: selected, cancelled: false, sequence: -1 };
    owner.current = item; setError(""); setPhase("starting");
    const poll = async (operation: "start" | "read") => {
      try {
        const packet = await rpc(operation, item);
        if (!live.current || item.cancelled || owner.current !== item) return;
        if (!["starting", "running"].includes(packet.state)) throw new Error(packet.message || "Remote camera is unavailable");
        if (packet.jpeg_base64 && packet.sequence > item.sequence) {
          item.sequence = packet.sequence;
          setFrame(`data:image/jpeg;base64,${packet.jpeg_base64}`);
        }
        setPhase(packet.state === "starting" ? "starting" : "running");
        item.timer = window.setTimeout(() => void poll("read"), 200);
      } catch (reason) {
        if (!item.cancelled) { release(item); if (live.current) { setFrame(""); setPhase("off"); setError(localizeError(reason)); } }
      }
    };
    await poll("start");
  };
  const controls = <div className="remote-camera" role="group" aria-label={tr("远端摄像头", "Remote camera")}>
    <label>{tr("摄像头", "Camera")} <select aria-label={tr("选择摄像头", "Select camera")} disabled={!enabled || phase !== "off" || listing} value={selected} onChange={event => setSelected(Number(event.target.value))}>
      {!devices.length && <option value={0}>{tr("默认摄像头", "Default camera")}</option>}
      {devices.map(device => <option key={device.index} value={device.index}>{device.name}</option>)}
    </select></label>
    <button type="button" className="outline" disabled={!enabled || phase !== "off" || listing} onClick={() => void refresh()}>{listing ? tr("正在刷新…", "Refreshing…") : tr("刷新摄像头", "Refresh cameras")}</button>
    <button type="button" className="outline" disabled={!enabled} aria-pressed={phase !== "off"} onClick={() => phase === "off" ? void start() : stop()}>
      {phase === "off" ? <Camera size={16} aria-hidden="true" /> : <CameraOff size={16} aria-hidden="true" />}
      {phase === "off" ? tr("查看摄像头", "View camera") : tr("停止摄像头", "Stop camera")}
    </button>
    <span className="hint" role="status">{!enabled ? tr("等待对方允许摄像头", "Waiting for camera permission") : phase === "starting" ? tr("正在连接摄像头…", "Connecting camera…") : phase === "running" ? tr("正在查看远端摄像头", "Viewing remote camera") : tr("摄像头已关闭", "Camera is off")}</span>
    {frame && <img className="remote-camera-frame" src={frame} width={640} height={480} alt={tr("远端摄像头实时画面", "Live remote camera view")} />}
    {error && <p className="connection-error" role="alert">{error}</p>}
  </div>;
  return <>{renderControls ? renderControls(controls) : controls}</>;
}
