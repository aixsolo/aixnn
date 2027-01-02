import { useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Monitor, Volume2, ExternalLink } from "lucide-react";
import { tr, localizeError } from "../i18n";
import { SystemDevices } from "./SystemDevices";

/** Local settings only: never sends a system-setting request to the remote peer. */
export function LocalSessionSettings() {
  const [extended, setExtended] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const working = useRef(false);
  const open = async (panel: "display" | "sound") => {
    if (working.current) return;
    working.current = true; setBusy(true); setError("");
    try { await invoke("open_local_media_settings", { panel }); }
    catch (reason) { setError(localizeError(reason)); }
    finally { working.current = false; setBusy(false); }
  };
  return <section className="local-session-settings" aria-label={tr("本机显示与声音", "Local display and sound")}>
    <p className="hint">{tr("以下设置作用于这台电脑。", "These settings apply to this computer.")}</p>
    <button type="button" className="local-settings-link" disabled={busy} onClick={() => void open("display")}><Monitor size={18} aria-hidden="true" /><span><strong>{tr("分辨率与显示布局", "Resolution and display layout")}</strong><small>{tr("在系统设置中切换分辨率、缩放和扩展模式", "Change resolution, scaling and extended mode in system settings")}</small></span><ExternalLink size={15} aria-hidden="true" /></button>
    <button type="button" className="local-settings-link" disabled={busy} onClick={() => void open("sound")}><Volume2 size={18} aria-hidden="true" /><span><strong>{tr("声音与输出设备", "Sound and output devices")}</strong><small>{tr("调整系统音量、扬声器和麦克风", "Adjust system volume, speakers and microphone")}</small></span><ExternalLink size={15} aria-hidden="true" /></button>
    <details className="local-extended-settings" onToggle={event => setExtended(event.currentTarget.open)}><summary>{tr("扩展屏管理", "Extended display management")}</summary>{extended && <SystemDevices compact displayOnly />}</details>
    {error && <p role="alert" className="connection-error">{error}</p>}
  </section>;
}
