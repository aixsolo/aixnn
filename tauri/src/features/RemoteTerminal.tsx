import { useEffect, useState } from "react";
import { Check, Copy, KeyRound } from "lucide-react";
import "./RemoteTerminal.css";
import { tr } from "../i18n";
import type { DeviceConnectionInfo, DeviceSshTokenCreated } from "../types";
import { SSH_PORT, lanAddresses, magicDnsHost, sshCommand } from "./sshEndpoint";
import { SshTokenDrawer } from "./SshTokenDrawer";

type Props = {
  ctunId: string;
  deviceId?: string;
  serverHost?: string | null;
  enabled: boolean;
  info?: DeviceConnectionInfo | null;
  canManageTokens?: boolean;
};

/**
 * 设备详情 SSH 页：保留现有已安装客户端 MagicDNS（12 位 ID · 与客户端鉴权一致），
 * 并支持自有设备直接签发带校验的统一 SSH 直连 / WebSSH Token。
 */
export function RemoteTerminal({ ctunId, deviceId, serverHost, enabled, info, canManageTokens = false }: Props) {
  const host = magicDnsHost(deviceId, serverHost);
  const clientCmd = host ? sshCommand(host) : "";
  const lans = lanAddresses(info);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  // 仅在当前内存会话保留最近签发且未吊销的直连命令，切换设备或吊销时立即清除。
  const [latestDirectToken, setLatestDirectToken] = useState<DeviceSshTokenCreated | null>(null);

  useEffect(() => {
    setLatestDirectToken(null);
  }, [deviceId]);

  const handleCopy = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(current => (current === key ? null : current)), 2200);
    } catch {
      // Ignore clipboard failures when webview focus changes.
    }
  };

  return (
    <section className="ssh-access" aria-label={tr("SSH 连接信息", "SSH connection")} data-connection={ctunId}>
      <p className="hint">
        {tr(
          "已安装客户端的 MagicDNS 沿用本机账号授权或安全码鉴权；若需在未安装客户端的设备或 AI 中直连，可签发统一带校验 Token，公网直连会自动优先路由到边缘 Relay SSH 网关。",
          "Client MagicDNS keeps the same account/security-key authentication as the app. Issue a unified token below for zero-install or AI hosts; Direct SSH routes through the device's Relay SSH gateway when configured.",
        )}
      </p>
      {!enabled && <p>{tr("需要目标设备授予 SSH 权限", "SSH permission from the target device is required")}</p>}
      <dl className="device-information">
        <div>
          <dt>{tr("客户端 MagicDNS", "Client MagicDNS")}</dt>
          <dd className="ssh-access-copy-dd">
            <code>{clientCmd || tr("没有可用的设备名", "No usable device name")}</code>
            {clientCmd && (
              <button
                type="button"
                className="icon-button"
                aria-label={tr("复制客户端 MagicDNS SSH 命令", "Copy client MagicDNS SSH command")}
                onClick={() => void handleCopy("magicdns", clientCmd)}
              >
                {copiedKey === "magicdns" ? <Check size={14} /> : <Copy size={14} />}
              </button>
            )}
            {host && (
              <button
                type="button"
                className="text-button ssh-access-host-btn"
                aria-label={tr("复制 MagicDNS 主机名", "Copy MagicDNS hostname")}
                onClick={() => void handleCopy("magicdns-host", host)}
              >
                {copiedKey === "magicdns-host" ? <Check size={13} /> : <Copy size={13} />}
                {tr("主机名", "Host")}
              </button>
            )}
          </dd>
        </div>
        {latestDirectToken && (
          <div>
            <dt>{tr("公网直连 SSH", "Direct SSH")}</dt>
            <dd className="ssh-access-copy-dd">
              <code>{latestDirectToken.direct_ssh_command || latestDirectToken.ssh_command}</code>
              {latestDirectToken.direct_ssh_host && (
                <span className="ssh-access-gateway-badge">
                  {`${latestDirectToken.direct_ssh_host}:${latestDirectToken.direct_ssh_port ?? 2222}`}
                </span>
              )}
              <button
                type="button"
                className="icon-button"
                aria-label={tr("复制公网直连 SSH 命令", "Copy Direct SSH command")}
                onClick={() =>
                  void handleCopy(
                    "direct-ssh",
                    latestDirectToken.direct_ssh_command || latestDirectToken.ssh_command,
                  )
                }
              >
                {copiedKey === "direct-ssh" ? <Check size={14} /> : <Copy size={14} />}
              </button>
            </dd>
          </div>
        )}
        <div>
          <dt>{tr("局域网", "LAN")}</dt>
          <dd className="device-addresses">
            {lans.length
              ? lans.map(address => {
                  const cmd = sshCommand(address);
                  return (
                    <span className="ssh-access-copy-dd" key={address}>
                      <code>{cmd}</code>
                      <button
                        type="button"
                        className="icon-button"
                        aria-label={`${tr("复制", "Copy")} ${cmd}`}
                        onClick={() => void handleCopy(address, cmd)}
                      >
                        {copiedKey === address ? <Check size={14} /> : <Copy size={14} />}
                      </button>
                    </span>
                  );
                })
              : tr("没有局域网地址", "No LAN address")}
          </dd>
        </div>
        <div><dt>{tr("端口", "Port")}</dt><dd>{SSH_PORT}</dd></div>
      </dl>

      {deviceId && canManageTokens && (
        <div className="ssh-access-actions">
          <button
            type="button"
            className="primary ssh-access-issue-btn"
            onClick={() => setDrawerOpen(true)}
          >
            <KeyRound size={15} />
            {tr("签发带校验 SSH 直连 / 管理 Token", "Issue Scoped Direct SSH Token")}
          </button>
        </div>
      )}

      {deviceId && canManageTokens && (
        <SshTokenDrawer
          open={drawerOpen}
          deviceId={deviceId}
          onClose={() => setDrawerOpen(false)}
          onTokenCreated={created => setLatestDirectToken(created)}
          onTokenRevoked={tokenId =>
            setLatestDirectToken(current => (current?.token_info.id === tokenId ? null : current))
          }
        />
      )}
    </section>
  );
}
