import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Monitor, MousePointer2, ScreenShare } from "lucide-react";
import { ModalShell } from "../components/ui";
import { localizeError, tr } from "../i18n";
import type { ActiveConnectionStatus } from "../types";

type Privacy = { platform: string; screen_capture: string; accessibility_input: string };

export function AndroidRemotePermissions({ sessions, paused }: {
  sessions: ActiveConnectionStatus[];
  paused: boolean;
}) {
  const [privacy, setPrivacy] = useState<Privacy>();
  const [dismissed, setDismissed] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let disposed = false, reading = false;
    const refresh = async () => {
      if (reading) return;
      reading = true;
      try {
        const next = await invoke<Privacy>("desktop_privacy_status");
        if (!disposed) setPrivacy(next);
      } catch (reason) {
        if (!disposed) setError(localizeError(reason));
      } finally { reading = false; }
    };
    void refresh();
    const timer = window.setInterval(refresh, 1500);
    window.addEventListener("focus", refresh);
    return () => {
      disposed = true;
      window.clearInterval(timer);
      window.removeEventListener("focus", refresh);
    };
  }, []);
  const interactive = sessions.filter(s => s.connection_permissions?.mouse || s.connection_permissions?.keyboard);
  const screen = privacy?.screen_capture === "granted";
  const control = privacy?.accessibility_input === "granted";
  const needsInput = interactive.length > 0 && !control;
  if (paused || dismissed || (!privacy && !error) || (privacy && privacy.platform !== "android") || (screen && !needsInput)) return null;

  const run = async (work: () => Promise<void>) => {
    setError("");
    setBusy(true);
    try { await work(); } catch (reason) { setError(localizeError(reason)); }
    finally { setBusy(false); }
  };
  const viewOnly = async () => {
    // Revoke input for the live sessions before launching the system share picker.
    for (const session of interactive) {
      await invoke("set_device_connection_permissions", {
        sessionId: session.session_id,
        permissions: { ...session.connection_permissions, mouse: false, keyboard: false },
      });
    }
    if (!screen) await invoke("request_android_screen_capture");
    if (screen) setDismissed(true);
  };
  return <ModalShell title={tr("共享这台手机", "Share this phone")} icon={<Monitor size={18} />}
    className="android-permission-dialog" closeDisabled={busy} close={() => setDismissed(true)}>
    <p>{tr("已连接。可在系统通知中随时停止共享。", "Connected. Stop sharing anytime from the system notification.")}</p>
    {!screen && <button type="button" className="primary" disabled={busy}
      onClick={() => void run(() => invoke("request_android_screen_capture"))}>
      <ScreenShare size={18} />{tr("开启屏幕共享", "Start screen sharing")}
    </button>}
    {needsInput && <>
      <p>{tr("要让对方点击、滑动和输入文字，请在系统无障碍设置中开启 Aixnn Remote Control。", "For remote taps, swipes and typing, enable Aixnn Remote Control in Accessibility settings.")}</p>
      <button type="button" className="outline" disabled={busy}
        onClick={() => void run(() => invoke("open_android_accessibility_settings"))}>
        <MousePointer2 size={18} />{tr("开启远程触控", "Enable remote input")}
      </button>
    </>}
    {interactive.length > 0 && <button type="button" className="outline" disabled={busy}
      onClick={() => void run(viewOnly)}>{sessions.length > 1 ? tr("所有桌面连接仅观看", "View only for all desktop sessions") : tr("仅观看", "View only")}</button>}
    {error && <p role="alert">{error}</p>}
  </ModalShell>;
}
