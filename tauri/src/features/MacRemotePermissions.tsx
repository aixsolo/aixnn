import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { ModalShell } from "../components/ui";
import { Monitor } from "lucide-react";
import { tr, localizeError } from "../i18n";
import { isMobilePlatform } from "./platform";

type Privacy = { platform: string; screen_capture: string; accessibility_input: string };

export function MacRemotePermissions({ input, prompt = false }: { input: boolean; prompt?: boolean }) {
  const [dismissed, setDismissed] = useState(false);
  const [privacy, setPrivacy] = useState<Privacy>();
  const [error, setError] = useState("");
  useEffect(() => {
    if (typeof navigator === "undefined" || isMobilePlatform() || !/Macintosh/i.test(navigator.userAgent)) return;
    let disposed = false;
    const read = () => void invoke<Privacy>("desktop_privacy_status").then(next => {
      if (!disposed) setPrivacy(next);
    }).catch(() => {});
    read();
    const timer = window.setInterval(read, 2500);
    window.addEventListener("focus", read);
    return () => { disposed = true; window.clearInterval(timer); window.removeEventListener("focus", read); };
  }, []);
  const screen = privacy?.screen_capture === "denied";
  const control = input && privacy?.accessibility_input === "denied";
  const show = privacy?.platform === "macos" && (screen || control) && !dismissed;
  useEffect(() => {
    if (prompt && show) void invoke("present_main_prompt").catch(() => {});
  }, [prompt, show]);
  if (!show) return null;
  const open = (panel: "screen_capture" | "accessibility") => {
    setError("");
    void invoke("open_local_media_settings", { panel }).catch(reason => setError(localizeError(reason)));
  };
  const list = <div className="mac-remote-permissions">
    {!prompt && <span>{tr("在 Mac 的隐私与安全性中允许 aixnn", "Allow aixnn in Mac Privacy & Security")}</span>}
    {screen && <button type="button" className="outline" onClick={() => open("screen_capture")}>{prompt && <span>{tr("屏幕录制 · 共享本机画面", "Screen recording · Share this screen")}</span>}{prompt ? tr("去开启", "Open settings") : tr("屏幕录制", "Screen recording")}</button>}
    {control && <button type="button" className="outline" onClick={() => open("accessibility")}>{prompt && <span>{tr("辅助功能 · 允许键鼠操作", "Accessibility · Allow keyboard and mouse")}</span>}{prompt ? tr("去开启", "Open settings") : tr("辅助功能", "Accessibility")}</button>}
    {error && <span role="alert">{error}</span>}
  </div>;
  if (!prompt) return list;
  return <ModalShell title={tr("远程控制需要 Mac 权限", "Mac permissions for remote access")}
    icon={<Monitor size={18} />} className="mac-permission-dialog" close={() => setDismissed(true)}>
    <p>{tr("已建立远程连接。请在「隐私与安全性」中为 aixnn 开启以下权限。", "Connected. Allow the following permissions for aixnn in Privacy & Security.")}</p>
    {list}
    <p>{tr("权限生效后会自动更新。如果系统要求重新打开应用，请重启 aixnn 后重新连接。", "This list updates automatically. If macOS asks you to reopen aixnn, restart it and reconnect.")}</p>
  </ModalShell>;
}
