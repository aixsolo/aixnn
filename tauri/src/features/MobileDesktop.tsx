import { useEffect, useRef, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { onBackButtonPress } from "@tauri-apps/api/app";
import { ModalShell } from "../components/ui";
import { createPortal } from "react-dom";
import { LogOut, Keyboard, RotateCw, Mouse, Signal, Touchpad, SlidersHorizontal, X } from "lucide-react";
import { tr } from "../i18n";
import type { MobileInput } from "./MobileDesktopInput";
import "./MobileDesktop.css";

type Props = {
  name: string;
  latency?: number | null;
  mouse: boolean;
  keyboard: boolean;
  controls: ReactNode;
  onExit: () => Promise<boolean>;
  changeTool: () => void;
  error: string;
  render: (input?: MobileInput) => ReactNode;
  loadSettings: () => void;
};

export function MobileDesktop({ name, latency, mouse, keyboard, controls, error, render, loadSettings, onExit, changeTool }: Props) {
  const android = /Android/i.test(navigator.userAgent);
  const [orientation, setOrientation] = useState("auto");
  const [mode, setMode] = useState<MobileInput["mode"] | "settings" | "exit" | null>(null);
  const [exiting, setExiting] = useState(false);
  const [exitFailed, setExitFailed] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const close = () => setMode(null);
  const requestExit = () => { setExitFailed(false); setMode("exit"); };
  const confirmExit = async () => {
    if (exiting) return;
    setExiting(true);
    setExitFailed(false);
    if (!await onExit()) { setExiting(false); setExitFailed(true); }
  };
  const back = useRef<() => void>(() => {});
  back.current = () => {
    if (exiting) return;
    if (mode) close(); else requestExit();
  };
  useEffect(() => {
    if (!android) return;
    let active = true;
    const listener = onBackButtonPress(() => { if (active) back.current(); }).catch(() => null);
    return () => {
      active = false;
      void listener.then(handle => handle?.unregister()).catch(() => {});
      void invoke("set_viewer_fullscreen", { enabled: false }).catch(() => {});
    };
  }, [android]);
  useEffect(() => {
    if (android) void invoke("set_viewer_fullscreen", { enabled: true, orientation }).catch(() => {});
  }, [android, orientation]);
  const rotate = () => setOrientation(current => {
    const landscape = current === "auto" ? window.matchMedia("(orientation: landscape)").matches : current === "landscape";
    return landscape ? "portrait" : "landscape";
  });
  useEffect(() => {
    const viewport = window.visualViewport;
    const fit = () => {
      if (!viewport || !root.current) return;
      root.current.style.height = viewport.height + "px";
      root.current.style.top = viewport.offsetTop + "px";
    };
    const escape = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      event.stopPropagation();
      back.current();
    };
    fit();
    viewport?.addEventListener("resize", fit);
    viewport?.addEventListener("scroll", fit);
    document.addEventListener("keydown", escape, true);
    return () => {
      viewport?.removeEventListener("resize", fit);
      viewport?.removeEventListener("scroll", fit);
      document.removeEventListener("keydown", escape, true);
    };
  }, []);
  useEffect(() => {
    if (((mode === "mouse" || mode === "trackpad") && !mouse) || (mode === "keyboard" && !keyboard)) close();
  }, [mode, mouse, keyboard]);

  const settings = () => {
    if (mode === "settings") return close();
    loadSettings();
    setMode("settings");
  };
  const input = mode === "mouse" || mode === "trackpad" || mode === "keyboard" ? { mode, close } as MobileInput : undefined;
  const content = <div className="mobile-desktop" data-full="true" ref={root}>
    {render(input)}
    <button type="button" className="mobile-link-state" onClick={settings} aria-label={tr("连接信息", "Connection info")}>
      <Signal size={16} />{latency != null ? latency + " ms" : tr("已连接", "Connected")}
    </button>
    {error && <span className="mobile-session-error" role="alert">{error}</span>}
    {mode !== "keyboard" && <nav className="mobile-session-tools" aria-label={tr("远程控制工具", "Remote controls")}>
      <button type="button" aria-label={tr("退出远控", "Exit remote session")} onClick={requestExit}><LogOut /></button>
      {android && <button type="button" aria-label={tr("切换横竖屏", "Rotate screen")} onClick={rotate}><RotateCw /></button>}
      {mouse && <button type="button" aria-label={tr("虚拟鼠标", "Virtual mouse")} aria-pressed={mode === "mouse"} onClick={() => setMode(mode === "mouse" ? null : "mouse")}><Mouse /></button>}
      {mouse && <button type="button" aria-label={tr("触控板", "Trackpad")} aria-pressed={mode === "trackpad"} onClick={() => setMode(mode === "trackpad" ? null : "trackpad")}><Touchpad /></button>}
      {keyboard && <button type="button" aria-label={tr("键盘", "Keyboard")} onClick={() => setMode("keyboard")}><Keyboard /></button>}
      <button type="button" aria-label={tr("画面与工具", "Display and tools")} aria-expanded={mode === "settings"} onClick={settings}><SlidersHorizontal /></button>
    </nav>}
    {mode === "settings" && <div className="mobile-settings-shade" onClick={e => { if (e.target === e.currentTarget) close(); }}>
      <section role="dialog" aria-label={tr("画面与工具", "Display and tools")} className="mobile-session-sheet">
        <header><strong>{name}</strong><button type="button" className="icon-button" aria-label={tr("关闭", "Close")} onClick={close}><X size={19} /></button></header>
        <details className="mobile-gesture-help">
          <summary>{tr("触控手势", "Touch gestures")}</summary>
          <p>{tr("双指捏合缩放，放大后双指平移。三指轻点或点击缩放比例复位。", "Pinch to zoom and pan with two fingers when zoomed. Tap with three fingers or tap the zoom level to reset.")}</p>
          {mouse && <>
            <p>{tr("单指轻点、双击或拖动。长按或双指轻点可右击。", "Tap, double-tap or drag with one finger. Hold or tap with two fingers to right-click.")}</p>
            <p>{tr("触控板模式下，单指滑动移动指针，轻点单击，长按后滑动拖拽，双指轻点右击。", "In trackpad mode, slide to move the pointer, tap to click, hold and slide to drag, or tap with two fingers to right-click.")}</p>
            <p>{tr("双指滑动滚动远端内容，放大后用三指滚动。", "Swipe with two fingers to scroll the remote desktop. Use three when zoomed.")}</p>
          </>}
        </details>
        {controls}
        <div className="mobile-session-actions">
          <button type="button" className="outline" onClick={changeTool}>{tr("切换功能", "Change tool")}</button>
          <button type="button" className="danger-button" onClick={requestExit}>{tr("断开", "Disconnect")}</button>
        </div>
      </section>
    </div>}
    {mode === "exit" && <ModalShell className="mobile-exit-dialog" title={tr("退出远控？", "Exit remote session?")}
      icon={<LogOut size={18} />} closeDisabled={exiting} close={() => { if (!exiting) close(); }}>
      <p>{tr(`将断开与「${name}」的连接并返回设备列表。`, `Disconnect from ${name} and return to Devices?`)}</p>
      {exitFailed && <p role="alert" className="connection-error">{tr("断开失败，请重试。", "Could not disconnect. Try again.")}</p>}
      <div className="modal-actions">
        <button type="button" className="outline" disabled={exiting} onClick={close}>{tr("取消", "Cancel")}</button>
        <button type="button" className="danger-button" disabled={exiting} onClick={() => void confirmExit()}>
          {exiting ? tr("正在断开…", "Disconnecting…") : tr("确认退出", "Confirm exit")}
        </button>
      </div>
    </ModalShell>}
  </div>;
  return createPortal(content, document.body);
}
