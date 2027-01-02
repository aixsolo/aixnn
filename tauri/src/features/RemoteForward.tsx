import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Plus, Trash2 } from "lucide-react";
import { tr, localizeError, useI18n } from "../i18n";
import { isPrivateOrLoopbackHost, type PortForwardDestination } from "../types";
import {
  MappingStatusBadge,
  RemoteMappedTool,
  ResidentPolicyToggle,
  type MappedToolProps,
} from "./RemoteMappedTool";
import "./RemoteProxy.css";

/**
 * Host-side local port forwarding manager: lets the device owner enable
 * background resident port forwarding (like SSH) and manage multi-row
 * destinations with per-row status badge toggles.
 */
export function LocalForwardSettings() {
  useI18n();
  const [ownerAccountId, setOwnerAccountId] = useState<string | null>(null);
  const [destinations, setDestinations] = useState<PortForwardDestination[]>([]);
  const [label, setLabel] = useState("");
  const [host, setHost] = useState("127.0.0.1");
  const [port, setPort] = useState("");
  const [busy, setBusy] = useState(false);
  const [togglingLabel, setTogglingLabel] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const live = useRef(true);

  const load = async () => {
    const [owner, items] = await Promise.all([
      invoke<string | null>("local_device_owner"),
      invoke<PortForwardDestination[]>("local_port_forward_destinations"),
    ]);
    if (!live.current) return;
    setOwnerAccountId(owner);
    setDestinations(items);
  };

  useEffect(() => {
    live.current = true;
    void load().catch(e => {
      if (live.current) setError(localizeError(e));
    });
    return () => {
      live.current = false;
    };
  }, []);

  const addDestination = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!ownerAccountId) {
      setError(tr("请先登录账户并完成本机同步。", "Sign in and finish device sync first."));
      return;
    }
    const cleanLabel = label.trim();
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(cleanLabel)) {
      setError(
        tr(
          "名称仅支持 1-64 位字母、数字、下划线或连字符",
          "Label must be 1-64 characters (letters, digits, _ or -)",
        ),
      );
      return;
    }
    const cleanHost = host.trim();
    if (!isPrivateOrLoopbackHost(cleanHost)) {
      setError(
        tr(
          "仅允许 loopback、私有或链路本地 IP 地址",
          "Only loopback, private, or link-local IP addresses are allowed",
        ),
      );
      return;
    }
    const numericPort = Number(port.trim());
    if (!Number.isInteger(numericPort) || numericPort < 1 || numericPort > 65535) {
      setError(tr("端口必须在 1 到 65535 之间", "Port must be between 1 and 65535"));
      return;
    }
    const address =
      cleanHost.includes(":") && !cleanHost.startsWith("[")
        ? `[${cleanHost}]:${numericPort}`
        : `${cleanHost}:${numericPort}`;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await invoke("configure_port_forward_destination", {
        request: {
          account_id: ownerAccountId,
          locally_confirmed: true,
          label: cleanLabel,
          address,
        },
      });
      if (!live.current) return;
      setLabel("");
      setPort("");
      setNotice(tr(`已添加端口映射 ${cleanLabel}`, `Added port mapping ${cleanLabel}`));
      await load();
    } catch (e) {
      if (live.current) setError(localizeError(e));
    } finally {
      if (live.current) setBusy(false);
    }
  };

  const toggleDestination = async (item: PortForwardDestination) => {
    if (!ownerAccountId || busy || togglingLabel) return;
    const nextEnabled = item.enabled === false;
    setTogglingLabel(item.label);
    setError("");
    setNotice("");
    try {
      await invoke("set_port_forward_destination_enabled", {
        request: {
          account_id: ownerAccountId,
          locally_confirmed: true,
          label: item.label,
          enabled: nextEnabled,
        },
      });
      await load();
    } catch (e) {
      if (live.current) setError(localizeError(e));
    } finally {
      if (live.current) setTogglingLabel(null);
    }
  };

  const removeDestination = async (item: PortForwardDestination) => {
    if (!ownerAccountId || busy || togglingLabel) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await invoke("remove_port_forward_destination", {
        request: {
          account_id: ownerAccountId,
          locally_confirmed: true,
          label: item.label,
        },
      });
      await load();
    } catch (e) {
      if (live.current) setError(localizeError(e));
    } finally {
      if (live.current) setBusy(false);
    }
  };

  return (
    <section className="remote-proxy" aria-label={tr("本机端口转发", "Local port forwarding")}>
      <ResidentPolicyToggle
        getCommand="get_forward_resident_settings"
        setCommand="set_forward_resident_enabled"
        label={tr("后台接收端口转发", "Receive port forwarding in the background")}
        help={tr(
          "开启“接收连接”后，持有本机安全密钥的授权设备可长期连接端口转发，无需逐次确认，关闭此开关即可恢复确认。",
          "With Receive connections on, authorized devices with this device's security key can use port forwarding without per-request approval. Turn off to require approval again.",
        )}
      />

      <div className="mapping-card">
        <div className="mapping-toolbar">
          <strong>
            {tr(
              `本机端口映射 (${destinations.filter(d => d.enabled !== false).length}/${destinations.length} 已开启)`,
              `Local port mappings (${destinations.filter(d => d.enabled !== false).length}/${destinations.length} enabled)`,
            )}
          </strong>
        </div>

        {!destinations.length ? (
          <p className="hint">
            {tr(
              "暂未配置端口映射，可在下方添加本地回环或内网服务端口。",
              "No port mappings yet. Add a local loopback or private service port below.",
            )}
          </p>
        ) : (
          <div className="mapping-list" role="list" aria-label={tr("本机端口映射列表", "Local port mappings")}>
            {destinations.map(item => {
              const enabled = item.enabled !== false;
              return (
                <div
                  key={item.label}
                  role="listitem"
                  className={`mapping-row ${enabled ? "is-active" : ""}`}
                >
                  <div className="mapping-row-main">
                    <div className="mapping-row-meta">
                      <strong>{item.label}</strong>
                      <small>
                        <code>{item.address}</code>
                      </small>
                    </div>
                  </div>
                  <div className="mapping-row-controls">
                    <MappingStatusBadge
                      active={enabled}
                      busy={togglingLabel === item.label}
                      disabled={busy || !ownerAccountId}
                      activeLabel={tr("已开启", "Enabled")}
                      offLabel={tr("已关闭", "Off")}
                      ariaLabel={
                        enabled
                          ? tr(`关闭端口映射 ${item.label}`, `Disable port mapping ${item.label}`)
                          : tr(`开启端口映射 ${item.label}`, `Enable port mapping ${item.label}`)
                      }
                      onClick={() => void toggleDestination(item)}
                    />
                    <button
                      type="button"
                      className="icon-button mapping-icon-btn"
                      disabled={busy || togglingLabel !== null || !ownerAccountId}
                      aria-label={tr(`删除端口映射 ${item.label}`, `Delete port mapping ${item.label}`)}
                      onClick={() => void removeDestination(item)}
                    >
                      <Trash2 size={14} aria-hidden="true" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        <form className="mapping-add-form" onSubmit={event => void addDestination(event)}>
          <label>
            {tr("映射名称", "Label")}
            <input
              type="text"
              maxLength={64}
              value={label}
              disabled={busy || !ownerAccountId}
              placeholder={tr("例如 web_3000", "e.g. web_3000")}
              onChange={e => setLabel(e.target.value)}
            />
          </label>
          <label>
            {tr("本机或内网主机", "Private host")}
            <input
              type="text"
              value={host}
              disabled={busy || !ownerAccountId}
              placeholder="127.0.0.1"
              onChange={e => setHost(e.target.value)}
            />
          </label>
          <label>
            {tr("目标端口", "Target port")}
            <input
              type="text"
              inputMode="numeric"
              value={port}
              disabled={busy || !ownerAccountId}
              placeholder={tr("例如 8080", "e.g. 8080")}
              onChange={e => setPort(e.target.value)}
            />
          </label>
          <button
            type="submit"
            className="primary"
            disabled={busy || !ownerAccountId || !label.trim() || !host.trim() || !port.trim()}
          >
            <Plus size={14} aria-hidden="true" />
            {tr("添加端口映射", "Add port mapping")}
          </button>
        </form>
      </div>

      {!ownerAccountId && (
        <p className="hint">
          {tr(
            "请先登录账户并完成本机同步后再管理本机端口映射。",
            "Sign in and finish syncing this device before managing local port mappings.",
          )}
        </p>
      )}
      {notice && (
        <p className="mapping-toast" role="status">
          {notice}
        </p>
      )}
      {error && (
        <p role="alert" className="connection-error">
          {error}
        </p>
      )}
    </section>
  );
}

export function RemoteForward(props: MappedToolProps) {
  if (props.local) {
    const view = <LocalForwardSettings />;
    return props.renderSetup ? props.renderSetup(view) : view;
  }
  return <RemoteMappedTool {...props} kind="forward" />;
}
