import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { EyeOff, LogOut } from "lucide-react";
import { localizeError, tr, useI18n } from "../i18n";

/**
 * 防录屏隐私遮罩窗口（`#privacy-screen`）：
 * 仅在物理显示器前全屏遮黑以防止旁人偷窥，系统底层已通过 WDA_EXCLUDEFROMCAPTURE / NSWindowSharingNone
 * 将其排除在截屏与远程桌面传输之外；同时始终保留被控端本机 Esc 与按钮一键退出兜底通道。
 */
export function PrivacyScreenOverlay() {
  useI18n();
  const [exiting, setExiting] = useState(false);
  const [error, setError] = useState("");

  const handleExit = async () => {
    if (exiting) return;
    setExiting(true);
    setError("");
    try {
      await invoke("exit_local_privacy_screen");
    } catch (reason) {
      setError(localizeError(reason));
      setExiting(false);
    }
  };

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        void handleExit();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  return (
    <main
      className="privacy-screen-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={tr("隐私屏已开启", "Privacy screen active")}
      onDoubleClick={() => void handleExit()}
    >
      <section className="privacy-screen-card">
        <span className="privacy-screen-badge" aria-hidden="true">
          <EyeOff size={24} />
        </span>
        <h1>{tr("远程隐私保护已开启", "Privacy screen active")}</h1>
        <p>
          {tr(
            "当前屏幕对现场已隐藏，远程鼠标与键盘操作可直接穿透到底层应用；如需本机立即恢复，请在始终置顶的连接控制栏或系统托盘点击「退出隐私屏」（Windows 也可用快捷键 Ctrl+Alt+Shift+P）。",
            "Your physical display is shielded while remote input passes through to underlying apps. Click Exit privacy screen in the always-on-top connection controls or system tray (or press Ctrl+Alt+Shift+P on Windows).",
          )}
        </p>
        <button
          type="button"
          className="primary privacy-screen-exit-btn"
          disabled={exiting}
          onClick={() => void handleExit()}
        >
          <LogOut size={15} aria-hidden="true" />
          <span>{exiting ? tr("正在退出…", "Exiting…") : tr("退出隐私屏 (Esc)", "Exit privacy screen (Esc)")}</span>
        </button>
        {error && (
          <p className="connection-error" role="alert">
            {error}
          </p>
        )}
      </section>
    </main>
  );
}
