import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { tr } from "../i18n";
import type { LinuxVideoHealth } from "../types";
import "./LinuxVideoHealth.css";

// All actions are local fixed strings. Remote peers supply only capability flags.
export function linuxVideoAdvice(report: LinuxVideoHealth) {
  const { family, status, elements, gpu } = report;
  const missing = ["appsrc", "appsink", "videoconvert", "h264parse"].filter((_, i) => !(elements & (1 << i)));
  const encoders = ["NVENC", "VA-API", "VA-API", "QSV", "V4L2"].filter((_, i) => elements & (16 << i));
  const denied = tr("当前账号没有图形设备读写权限。请管理员授予渲染设备访问权限，重新登录后再试。", "Ask an administrator to grant this account read/write access to the GPU render device, then sign in again.");
  const absent = tr("未发现可用的图形设备节点。请启用显卡驱动，虚拟机或容器需要分配 GPU。", "No GPU device node was found. Enable the graphics driver or attach a GPU to the VM or container.");
  let title: string, detail = "", command = "";
  switch (status) {
    case "checking": return { title: tr("正在检测 GStreamer…", "Checking GStreamer…"), detail, command };
    case "detected": return { title: tr("已检测到编码插件", "Encoder plugins detected") + " · " + [...new Set(encoders)].join(", "), detail, command };
    case "runtime": title = tr("无法加载 GStreamer 运行库", "GStreamer runtime unavailable") + " · libgstapp-1.0.so.0"; break;
    case "incompatible": title = tr("GStreamer 初始化失败", "GStreamer initialization failed"); break;
    case "plugins": title = tr("缺少或无法加载插件", "Missing or unloadable plugins") + " · " + missing.join(", "); break;
    case "permission": return { title: tr("无法访问显卡", "GPU access denied"), detail: denied, command };
    case "no_device": return { title: tr("未检测到硬件编码设备", "No encoder device detected"), detail: absent, command };
    case "no_encoder":
      title = tr("未找到可用的 H.264 硬件编码器", "No H.264 hardware encoder found");
      detail = tr("请启用支持 H.264 编码的显卡驱动和对应插件（NVENC、VA-API、QSV 或 V4L2）。", "Enable an H.264-capable graphics driver and its NVENC, VA-API, QSV or V4L2 plugin.");
      break;
    case "start_failed": return {
      title: tr("硬件编码未启动", "Hardware encoding did not start"),
      detail: tr("已检测到插件。请关闭占用编码器的程序，改用 720p、60 FPS 后重试。", "Plugins are present. Close other encoder sessions and retry at 720p, 60 FPS."), command,
    };
    default: return { title: tr("暂时无法检测编码环境", "Encoder check unavailable"), detail: tr("稍后会自动重试。", "The check will retry automatically."), command };
  }
  if (status !== "no_encoder") {
    detail = tr("请安装或更新 GStreamer 基础插件和 Bad 插件集。", "Install or update the GStreamer Base and Bad plugin sets.");
  }
  if (gpu === "denied") detail += " " + denied;
  if (gpu === "absent") detail += " " + absent;
  switch (family) {
    case "deb": command = "sudo apt install gstreamer1.0-plugins-base gstreamer1.0-plugins-bad"; break;
    case "fedora": command = "sudo dnf install gstreamer1-plugins-base gstreamer1-plugins-bad-free"; break;
    case "arch": command = "sudo pacman -S --needed gst-plugins-base gst-plugins-bad"; break;
  }
  return { title, detail, command };
}

type Props = { report: LinuxVideoHealth; mode: "settings" | "host" | "remote"; jpeg?: boolean; retry?: () => void };

export function LinuxVideoNotice({ report, mode, jpeg, retry }: Props) {
  const [hidden, setHidden] = useState("");
  const [copied, setCopied] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);
  const status = jpeg && report.status === "detected"
    ? (report.gpu === "denied" ? "permission" : "start_failed")
    : report.status;
  const { title, detail, command } = linuxVideoAdvice({ ...report, status });
  const inline = mode === "settings";
  if (!inline && (status === "checking" || status === "detected" || hidden === title)) return null;
  return <aside className={`linux-video-notice linux-video-${mode}`} role="status">
    <div className="linux-video-summary">
      <strong>{mode === "remote" ? tr("被控端 Linux", "Remote Linux") : tr("本机 Linux", "Local Linux")} · H.264</strong>
      <span>{title}</span>
      {jpeg && <span>{tr("已回退到 JPEG", "Using JPEG fallback")}</span>}
      {!inline && <button type="button" className="text-button" onClick={() => setHidden(title)}>{tr("关闭", "Dismiss")}</button>}
    </div>
    {detail && <details open={inline}>
      <summary>{mode === "remote" ? tr("在被控端处理", "Fix on the remote host") : tr("处理方法", "How to fix")}</summary>
      <p>{detail}</p>
      {command && <div className="linux-video-command">
        <code>{command}</code>
        <button className="text-button" type="button" onClick={async () => {
          try { await navigator.clipboard.writeText(command); setCopied(true); setCopyFailed(false); }
          catch { setCopyFailed(true); }
        }}>{copyFailed ? tr("请手动复制", "Select and copy") : copied ? tr("已复制", "Copied") : tr("复制命令", "Copy command")}</button>
      </div>}
      <p>{tr("可继续使用兼容模式。修复后会自动复查，若仍未生效，请重启被控端 Aixnn。", "Compatibility mode remains available. Checks repeat automatically. Restart Aixnn on the host if needed.")}</p>
    </details>}
    {retry && <button type="button" className="text-button" onClick={retry}>{mode === "remote" ? tr("重试串流", "Retry stream") : tr("重新检测编码", "Recheck video")}</button>}
  </aside>;
}

export function LocalLinuxVideoHealth({ mode }: {mode: "settings" | "host"}) {
  const [report, setReport] = useState<LinuxVideoHealth>();
  const [nonce, setNonce] = useState(0);
  useEffect(() => {
    let disposed = false, busy = false;
    let timer: number | undefined;
    const check = async (refresh = false) => {
      if (busy || disposed) return;
      busy = true;
      if (timer !== undefined) window.clearTimeout(timer);
      let next: LinuxVideoHealth | null;
      try { next = await invoke<LinuxVideoHealth | null>("linux_video_health", { refresh }); }
      catch { next = { status: "unknown", elements: 0, gpu: "unknown", family: "other" }; }
      busy = false;
      if (disposed || !next) return;
      setReport(next);
      timer = window.setTimeout(() => void check(), next.status === "checking" ? 2000 : next.status === "detected" ? 60000 : 12000);
    };
    const focus = () => void check(true);
    void check(nonce > 0);
    window.addEventListener("focus", focus);
    return () => { disposed = true; window.removeEventListener("focus", focus); if (timer !== undefined) window.clearTimeout(timer); };
  }, [nonce]);
  return report ? <LinuxVideoNotice mode={mode} report={report} retry={() => setNonce(n => n + 1)} /> : null;
}
