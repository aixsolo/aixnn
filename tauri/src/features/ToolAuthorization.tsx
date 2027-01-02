import { invoke } from "@tauri-apps/api/core";
import { KeyRound, Link2, ShieldCheck, UserCheck } from "lucide-react";
import type { RemoteCtunSession } from "../types";
import { tr } from "../i18n";
import type { ConnectionStage } from "./connectionProgress";
import "./ToolAuthorization.css";

export type DurableTool = "proxy" | "forward" | "usb" | "terminal";
export type ConnectAuthMode = "reconnect" | "same_account" | "security_code" | "temporary_password" | "auto" | "invitation";
export type ConnectAuthorization = (mode: ConnectAuthMode, credential?: string) => void;

export function connectionCredential(mode: ConnectAuthMode, credential?: string): string | null {
  return mode === "reconnect" || mode === "invitation" || mode === "same_account" ? null : credential?.trim() || null;
}

/**
 * 为长连接工具（代理 / 端口转发 / USB / 终端）发起授权与隧道建链，
 * 并在每个真实阶段触发 `onStage` 回调，避免界面统一写死“等待对方同意”。
 */
export async function authorizeTool(
  deviceId: string,
  tool: DurableTool,
  credential: string,
  remembered = false,
  options?: {
    mode?: ConnectAuthMode;
    attemptId?: string;
    onStage?: (stage: ConnectionStage) => void;
  },
) {
  const mode = options?.mode ?? (remembered ? "security_code" : credential.trim() ? "auto" : null);
  if (!mode) throw new Error(tr("请选择连接授权方式。", "Choose how to authorize the connection."));
  options?.onStage?.("authenticating");
  const { session } = await invoke<{ session: RemoteCtunSession }>("connect_device", {
    deviceId,
    displayName: deviceId,
    requestedTool: tool,
    mode,
    credential: connectionCredential(mode, credential),
    ...(options?.attemptId ? { attemptId: options.attemptId } : {}),
  });
  try {
    options?.onStage?.("verifying_permissions");
    const info = await invoke<{ permissions?: Record<string, boolean> }>("get_remote_device_info", { ctunId: session.id });
    const permission = tool === "proxy" ? "network" : tool === "terminal" ? "ssh" : tool;
    if (!info.permissions?.[permission]) throw new Error(tr("对方尚未允许此功能。", "This tool has not been approved."));
    return session;
  } catch (error) {
    await invoke("close_remote_ctun_session", { ctunId: session.id });
    throw error;
  }
}

export function ToolAuthorization({
  credential,
  onCredential,
  sameAccount = false,
  saved,
  busy,
  disabled = false,
  connect,
}: {
  credential: string;
  onCredential: (value: string) => void;
  sameAccount?: boolean;
  saved: boolean;
  busy: boolean;
  disabled?: boolean;
  connect: ConnectAuthorization;
}) {
  const unavailable = busy || disabled;
  const code = credential.trim();
  return <div className="tool-authorization">
    <div className="tool-authorization-account">
      <div className="tool-authorization-requests">
        <button type="button" className="primary" disabled={unavailable} onClick={() => connect("invitation")}>
          <UserCheck size={16} aria-hidden="true" />
          {sameAccount ? tr("申请允许一次", "Request once") : tr("发送连接请求", "Request approval")}
        </button>
        {sameAccount && <button type="button" className="outline" disabled={unavailable} onClick={() => connect("same_account")}>
          <ShieldCheck size={16} aria-hidden="true" />
          {tr("申请始终允许", "Request ongoing access")}
        </button>}
      </div>
      {sameAccount && <p className="hint">{tr("被控端或主设备均可批准。始终允许仅限这两台设备之间的这项功能，可随时撤销。", "The target or primary device can approve either request. Ongoing access applies only to this tool between these two devices and can be revoked at any time.")}</p>}
    </div>
    <form className="tool-authorization-code" onSubmit={event => {
      event.preventDefault();
      if (!unavailable && code) connect("auto", code);
    }}>
      <label>
        {tr("临时密码或安全码", "Temporary password or security code")}
        <input type="password" value={credential} autoComplete="off" disabled={unavailable}
          placeholder={tr("输入验证码", "Enter code")}
          onChange={event => onCredential(event.target.value)} />
      </label>
      <button type="submit" className="outline" disabled={unavailable || !code}>
        <Link2 size={15} aria-hidden="true" />
        {tr("使用验证码连接", "Connect with code")}
      </button>
    </form>
    {saved && <div className="tool-authorization-actions">
      <button type="button" className="outline" disabled={unavailable} onClick={() => connect("security_code")}>
        <KeyRound size={15} aria-hidden="true" />
        {tr("使用已保存的安全码连接", "Connect with saved security code")}
      </button>
    </div>}
  </div>;
}
