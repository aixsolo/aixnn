import { Bot, Cable, Camera, Eye, Link2, Monitor, ScreenShare, Usb } from "lucide-react";
import type { DeviceOs } from "../features/devicePlatforms";
import { tr } from "../i18n";

type IconProps = {
  size?: number;
  className?: string;
  strokeWidth?: number;
};

/** 返回操作系统的可访问展示名称。 */
export function deviceOsLabel(os: DeviceOs): string {
  switch (os) {
    case "windows":
      return "Windows";
    case "macos":
      return "macOS";
    case "linux":
      return "Linux";
    case "android":
      return "Android";
    case "ios":
      return "iOS";
    default:
      return tr("设备", "Device");
  }
}

/**
 * 为 Windows / macOS / Linux / Android / iOS 五类设备提供高辨识度的专属矢量图标，
 * 确保在小尺寸列表头像与顶部标签栏中一眼即可区分目标平台。
 */
export function DeviceOsIcon({
  os,
  size = 20,
  className = "",
}: {
  os: DeviceOs;
  size?: number;
  className?: string;
}) {
  const cls = `device-os-icon is-${os}${className ? ` ${className}` : ""}`;
  switch (os) {
    case "windows":
      return (
        <svg className={cls} data-os="windows" width={size} height={size} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
          {/* Windows 经典四象限窗格轮廓，保持 1.4 单位间隙在小尺寸头像下依然锐利。 */}
          <path d="M3 4.4 11.2 3.2v8.1H3V4.4Zm9.6-1.4L21 1.8v9.5h-8.4V3ZM3 12.7h8.2v8.1L3 19.6v-6.9Zm9.6 0H21v9.5l-8.4-1.2v-8.3Z" />
        </svg>
      );
    case "macos":
      return (
        <svg className={cls} data-os="macos" width={size} height={size} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
          {/* macOS 苹果轮廓，视觉重心居中并与其它平台图标字重一致。 */}
          <path d="M15.4 2.4c.1 1.4-.4 2.7-1.2 3.6-.8.9-2.1 1.6-3.4 1.5-.1-1.3.4-2.7 1.2-3.5.8-.9 2.2-1.5 3.4-1.6ZM19.5 16.4c-.4 1-.9 1.9-1.5 2.7-.8 1.1-1.5 1.9-2.5 1.9-1 0-1.4-.6-2.7-.6-1.3 0-1.8.6-2.7.6-1 0-1.7-.9-2.5-2-1.7-2.4-2.9-6.6-1.2-9.5.8-1.4 2.2-2.3 3.7-2.3 1.1 0 2.1.7 2.8.7.7 0 1.9-.9 3.3-.8.6 0 2.2.2 3.2 1.7-.1.1-1.9 1.1-1.9 3.4 0 2.7 2.4 3.6 2.4 3.6 0 .1-.2.8-.4 1.6Z" />
        </svg>
      );
    case "linux":
      return (
        <svg className={cls} data-os="linux" width={size} height={size} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
          {/* 纯单色镂空 Tux 企鹅轮廓（evenodd 负形挖空双眼、鸟喙与胸腹），在 13px–20px 与任意明暗底色下均保持清晰辨识。 */}
          <path
            fillRule="evenodd"
            clipRule="evenodd"
            d="M12 2.3c-2.5 0-4.1 1.8-4.1 4.4 0 1.2-.4 2.1-1.4 3.6-1.1 1.7-1.9 3.6-1.6 5.7.2 1.4 1.1 2.3 2.2 2.7l-.5 1.4c-.2.5.2 1 .8 1h2.4c.5 0 .8-.3.9-.8h2.6c.1.5.4.8.9.8h2.4c.6 0 1-.5.8-1l-.5-1.4c1.1-.4 2-1.3 2.2-2.7.3-2.1-.5-4-1.6-5.7-1-1.5-1.4-2.4-1.4-3.6 0-2.6-1.6-4.4-4.1-4.4Zm-1.7 2.7a.8.8 0 1 0 0 1.6.8.8 0 0 0 0-1.6Zm3.4 0a.8.8 0 1 0 0 1.6.8.8 0 0 0 0-1.6Zm-3.4 2.5c1.1.8 2.3.8 3.4 0L12 9.1l-1.7-1.6ZM12 10.3c-1.9 0-3.5 1.8-3.5 4.1s1.6 4.1 3.5 4.1 3.5-1.8 3.5-4.1-1.6-4.1-3.5-4.1Z"
          />
        </svg>
      );
    case "android":
      return (
        <svg className={cls} data-os="android" width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
          {/* 现代 Android 机器人头部轮廓：双天线 + 半圆头冠镂空双眼，小尺寸下比全身剪影更清晰醒目。 */}
          <path d="M8.6 10.6 6.5 6.8M15.4 10.6l2.1-3.8" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" />
          <path
            fillRule="evenodd"
            clipRule="evenodd"
            fill="currentColor"
            d="M4.5 17.2a7.5 7.5 0 0 1 15 0H4.5Zm4.7-4.4a1 1 0 1 0 0 2 1 1 0 0 0 0-2Zm5.6 0a1 1 0 1 0 0 2 1 1 0 0 0 0-2Z"
          />
        </svg>
      );
    case "ios":
      return (
        <svg className={cls} data-os="ios" width={size} height={size} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
          {/* 现代 iPhone 实体剪影（圆角边框镂空屏 + 顶部灵动岛 + 底部 Home 指示条），字重与 Windows/macOS/Android 协调。 */}
          <path
            fillRule="evenodd"
            clipRule="evenodd"
            d="M8.5 2h7A3 3 0 0 1 18.5 5v14a3 3 0 0 1-3 3h-7a3 3 0 0 1-3-3V5a3 3 0 0 1 3-3Zm.4 1.7h6.2a1.7 1.7 0 0 1 1.7 1.7v13.2a1.7 1.7 0 0 1-1.7 1.7H8.9a1.7 1.7 0 0 1-1.7-1.7V5.4a1.7 1.7 0 0 1 1.7-1.7Z"
          />
          <rect x="9.6" y="4.9" width="4.8" height="1.5" rx="0.75" />
          <rect x="9.5" y="18.2" width="5" height="1.2" rx="0.6" />
        </svg>
      );
    default:
      return <Monitor className={cls} data-os="unknown" size={size} aria-hidden="true" />;
  }
}

/** 远程控制专属图标：屏幕框内含实心远程指针箭头，在 11px 徽标下仍可区分普通设备图标。 */
export function RemoteControlIcon({ size = 18, className = "", strokeWidth = 1.9 }: IconProps) {
  return (
    <svg
      className={className}
      data-tool-icon="desktop"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <rect x="2.5" y="3.5" width="19" height="13.5" rx="2.2" />
      <path d="M8.5 20.5h7" />
      <path d="M12 17v3.5" />
      <path d="m9.6 6.8 6.1 2.7-2.5.9-1 2.5-2.6-6.1Z" fill="currentColor" stroke="none" />
    </svg>
  );
}

/** SSH 终端专属图标：圆角终端框 + 加粗 `>_` 提示符，在 11px 徽标尺寸下清晰易读。 */
export function SshIcon({ size = 18, className = "", strokeWidth = 1.9 }: IconProps) {
  return (
    <svg
      className={className}
      data-tool-icon="terminal"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <rect x="2.5" y="4" width="19" height="16" rx="2.4" />
      <path d="m7.2 9.5 3.1 2.7-3.1 2.7" />
      <path d="M12.2 15h4.8" />
    </svg>
  );
}

/** FTP / 文件传输专属图标：文件夹内分列左右上传/下载垂直箭头，避免小尺寸下描边重叠糊成一团。 */
export function FtpIcon({ size = 18, className = "", strokeWidth = 1.9 }: IconProps) {
  return (
    <svg
      className={className}
      data-tool-icon="files"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M3 6.5a2 2 0 0 1 2-2h4.2l1.8 2H19a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-11Z" />
      <path d="M9.2 16v-5.8M7.2 12.1l2-1.9 2 1.9" />
      <path d="M14.8 10.2V16M12.8 14.1l2 1.9 2-1.9" />
    </svg>
  );
}

/** 按连接工具类型返回对应小尺寸图标，确保 SSH / FTP / 远程控制等在标签与徽标中清晰区分。 */
export function ToolGlyph({ tool, size = 13 }: { tool?: string; size?: number }) {
  switch (tool) {
    case "desktop":
      return <RemoteControlIcon size={size} strokeWidth={2} />;
    case "view":
      return <Eye size={size} aria-hidden="true" />;
    case "files":
      return <FtpIcon size={size} strokeWidth={2} />;
    case "terminal":
      return <SshIcon size={size} strokeWidth={2} />;
    case "mirror":
      return <ScreenShare size={size} aria-hidden="true" />;
    case "camera":
      return <Camera size={size} aria-hidden="true" />;
    case "forward":
      return <Cable size={size} aria-hidden="true" />;
    case "usb":
      return <Usb size={size} aria-hidden="true" />;
    case "control_mcp":
      return <Bot size={size} aria-hidden="true" />;
    default:
      return <Link2 size={size} aria-hidden="true" />;
  }
}

/** 返回连接状态徽标的简短中文/英文标签。 */
export function toolShortLabel(tool?: string): string {
  switch (tool) {
    case "desktop":
      return tr("远程控制", "Remote");
    case "view":
      return tr("观看", "View");
    case "files":
      return tr("FTP", "FTP");
    case "terminal":
      return tr("SSH", "SSH");
    case "mirror":
      return tr("无线投屏", "Wireless cast");
    case "camera":
      return tr("摄像头", "Camera");
    case "control_mcp":
      return tr("智能体控制", "Agent MCP");
    default:
      return tr("已连接", "Connected");
  }
}
