import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  MappingStatusBadge,
  RemoteMappedTool,
  ResidentPolicyToggle,
  type MappedToolProps,
} from "./RemoteMappedTool";
import "./RemoteProxy.css";
import { tr, localizeError, useI18n } from "../i18n";
import "./RemoteUsb.css";

type UsbDevice = {
  busid: string;
  vendor_id: number;
  product_id: number;
  speed: number;
  device_class: number;
  interfaces: number;
  description?: string | null;
  exporter_bound?: boolean;
  exporter_attached?: boolean;
};
type Policy = { enabled: boolean; allowed_busids: string[] };
type SharingStatus = Policy & { available_devices?: UsbDevice[]; export_detail?: string | null };

const deviceCode = (device: UsbDevice) =>
  `${device.vendor_id.toString(16).padStart(4, "0")}:${device.product_id.toString(16).padStart(4, "0")}`;

const deviceTitle = (device: UsbDevice) => {
  const name = device.description?.trim();
  return name ? name : tr("USB 设备", "USB device");
};

export function RemoteUsb(props: MappedToolProps) {
  if (props.local) {
    const view = <LocalUsbHostPanel />;
    return props.renderSetup ? props.renderSetup(view) : view;
  }
  return <RemoteMappedTool {...props} kind="usb" />;
}

/**
 * Host-side per-row USB mapping manager with background residency toggle and
 * clickable status badges that persist each USB device's sharing state immediately.
 */
export function LocalUsbHostPanel({
  onStatusChange,
}: {
  onStatusChange?: (enabled: boolean, count: number) => void;
} = {}) {
  useI18n();
  const [policy, setPolicy] = useState<Policy>({ enabled: false, allowed_busids: [] });
  const [loaded, setLoaded] = useState(false);
  const [available, setAvailable] = useState<UsbDevice[]>([]);
  const [exportDetail, setExportDetail] = useState("");
  const [busy, setBusy] = useState(false);
  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [error, setError] = useState("");
  const live = useRef(true);
  const working = useRef(false);
  const generation = useRef(0);
  const statusChanged = useRef(onStatusChange);
  statusChanged.current = onStatusChange;

  const load = async () => {
    if (working.current) return;
    working.current = true;
    const request = ++generation.current;
    setBusy(true);
    setError("");
    try {
      const value = await invoke<SharingStatus>("remote_usb_policy");
      if (live.current && request === generation.current) {
        setPolicy({ enabled: value.enabled, allowed_busids: value.allowed_busids });
        setLoaded(true);
        setAvailable(value.available_devices ?? []);
        setExportDetail(value.export_detail ?? "");
        statusChanged.current?.(value.enabled, value.allowed_busids.length);
      }
    } catch (e) {
      if (live.current && request === generation.current) setError(localizeError(e));
    } finally {
      working.current = false;
      if (live.current && request === generation.current) setBusy(false);
    }
  };

  useEffect(() => {
    live.current = true;
    void load();
    return () => {
      live.current = false;
      generation.current++;
    };
  }, []);

  const persistPolicy = async (nextEnabled: boolean, nextBusids: string[], busyKey: string | null) => {
    if (working.current || busy) return;
    working.current = true;
    generation.current++;
    setBusy(true);
    setTogglingId(busyKey);
    setError("");
    try {
      const result = await invoke<Policy>("set_remote_usb_policy", {
        request: {
          enabled: nextEnabled,
          allowed_busids: nextBusids,
          local_confirmation: true,
        },
      });
      if (live.current) {
        setPolicy(result);
        // 共享启用后，后端已尝试在 Windows 上自动执行 `usbipd bind`，立即同步清除对应条目的“未绑定”标签。
        if (result.enabled && result.allowed_busids.length > 0) {
          const boundSet = new Set(result.allowed_busids);
          setAvailable(prev =>
            prev.map(item => (boundSet.has(item.busid) ? { ...item, exporter_bound: true } : item)),
          );
        }
        statusChanged.current?.(result.enabled, result.allowed_busids.length);
      }
    } catch (e) {
      if (live.current) setError(localizeError(e));
    } finally {
      working.current = false;
      if (live.current) {
        setBusy(false);
        setTogglingId(null);
      }
    }
  };

  const toggleBusid = (busid: string) => {
    const activeSet = new Set(policy.enabled ? policy.allowed_busids : []);
    if (activeSet.has(busid)) {
      activeSet.delete(busid);
    } else {
      if (activeSet.size >= 16) {
        setError(tr("最多同时共享 16 个 USB 设备", "At most 16 USB devices can be shared"));
        return;
      }
      activeSet.add(busid);
    }
    const nextBusids = [...activeSet];
    void persistPolicy(nextBusids.length > 0, nextBusids, busid);
  };

  const offline = policy.allowed_busids.filter(id => !available.some(device => device.busid === id));

  return (
    <section className="remote-usb" aria-busy={busy} aria-label={tr("本机 USB 映射", "Local USB mapping")}>
      <ResidentPolicyToggle
        getCommand="get_usb_resident_settings"
        setCommand="set_usb_resident_enabled"
        label={tr("后台接收 USB 映射", "Receive USB mapping in the background")}
        help={tr(
          "开启“接收连接”后，持有本机安全密钥的授权设备可长期访问已开启共享的 USB 设备，无需逐次确认，关闭此开关即可恢复确认。",
          "With Receive connections on, authorized devices with this device's security key can access shared USB devices without per-request approval. Turn off to require approval again.",
        )}
      />

      <div className="mapping-card">
        <div className="mapping-toolbar">
          <strong>
            {!loaded
              ? busy
                ? tr("正在读取 USB 设备…", "Loading USB devices…")
                : tr("USB 映射", "USB mapping")
              : tr(
                  `本机 USB 设备 (${policy.enabled ? policy.allowed_busids.length : 0}/${available.length + offline.length} 已共享)`,
                  `Local USB devices (${policy.enabled ? policy.allowed_busids.length : 0}/${available.length + offline.length} shared)`,
                )}
          </strong>
          <div className="mapping-toolbar-actions">
            <button type="button" className="outline" disabled={busy} onClick={() => void load()}>
              {tr("刷新设备", "Refresh devices")}
            </button>
            {policy.enabled && (
              <button
                type="button"
                className="outline"
                disabled={busy}
                onClick={() => void persistPolicy(false, policy.allowed_busids, null)}
              >
                {tr("全部关闭", "Disable all")}
              </button>
            )}
          </div>
        </div>

        {(available.length > 0 || offline.length > 0) ? (
          <div className="mapping-list" role="list" aria-label={tr("USB 设备映射列表", "USB device mappings")}>
            {available.map(device => {
              const active = policy.enabled && policy.allowed_busids.includes(device.busid);
              return (
                <div
                  key={device.busid}
                  role="listitem"
                  className={`mapping-row ${active ? "is-active" : ""}`}
                >
                  <div className="mapping-row-main">
                    <div className="mapping-row-meta">
                      <strong>
                        {deviceTitle(device)} <code>{device.busid}</code>
                        {device.exporter_bound === false && (
                          <span className="usb-bind-pill">
                            {tr("未绑定 usbipd", "Not bound in usbipd")}
                          </span>
                        )}
                      </strong>
                      <small>{tr("VID:PID", "VID:PID")} {deviceCode(device)}</small>
                    </div>
                  </div>
                  <div className="mapping-row-controls">
                    <MappingStatusBadge
                      active={active}
                      busy={togglingId === device.busid}
                      disabled={busy}
                      activeLabel={tr("已共享", "Shared")}
                      offLabel={tr("已关闭", "Off")}
                      ariaLabel={
                        active
                          ? tr(`关闭 USB ${device.busid} 共享`, `Disable USB sharing for ${device.busid}`)
                          : tr(`开启 USB ${device.busid} 共享`, `Enable USB sharing for ${device.busid}`)
                      }
                      onClick={() => toggleBusid(device.busid)}
                    />
                  </div>
                </div>
              );
            })}
            {offline.map(id => {
              const active = policy.enabled && policy.allowed_busids.includes(id);
              return (
                <div key={id} role="listitem" className={`mapping-row ${active ? "is-active" : ""}`}>
                  <div className="mapping-row-main">
                    <div className="mapping-row-meta">
                      <strong>
                        {tr("已断开的设备", "Disconnected device")} <code>{id}</code>
                      </strong>
                      <small>{tr("曾获批准，点击关闭可移除", "Previously approved. Turn off to remove.")}</small>
                    </div>
                  </div>
                  <div className="mapping-row-controls">
                    <MappingStatusBadge
                      active={active}
                      busy={togglingId === id}
                      disabled={busy}
                      activeLabel={tr("已共享", "Shared")}
                      offLabel={tr("已关闭", "Off")}
                      ariaLabel={
                        active
                          ? tr(`关闭离线 USB ${id}`, `Disable offline USB ${id}`)
                          : tr(`开启离线 USB ${id}`, `Enable offline USB ${id}`)
                      }
                      onClick={() => toggleBusid(id)}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <p className="hint" role="status">
            {busy
              ? tr("正在检查本机 USB 设备…", "Checking local USB devices…")
              : exportDetail
                // 直接展示已本地化的导出组件提示（如需要安装/启动 usbipd-win），避免被折叠在 details 内忽略。
                ? localizeError(exportDetail)
                : tr("未检测到可共享设备。接入 USB 设备后刷新。", "No shareable devices detected. Connect a USB device, then refresh.")}
          </p>
        )}

        <p className="hint usb-host-hint">
          {tr(
            "Windows 上开启未绑定设备（如鼠标/HID）共享时会自动执行 usbipd bind（可能需要一次 UAC 管理员确认）。请勿共享被控端唯一正在使用的键鼠或当前上网的 USB 网卡。",
            "Enabling an unbound Windows device (such as a mouse/HID) automatically runs usbipd bind (may prompt for UAC once). Do not share the host's only active mouse/keyboard or active USB network adapter.",
          )}
        </p>

        {exportDetail && (
          <details className="usb-details">
            <summary>{tr("共享组件检测", "Sharing component status")}</summary>
            <p className="hint">{localizeError(exportDetail)}</p>
          </details>
        )}
      </div>

      {error && (
        <p role="alert" className="connection-error">
          {error}
        </p>
      )}
    </section>
  );
}

export function UsbSharingSettings({
  onStatusChange,
}: { onStatusChange?: (enabled: boolean, count: number) => void } = {}) {
  useI18n();
  const [policy, setPolicy] = useState<Policy>({ enabled: false, allowed_busids: [] });
  const [loaded, setLoaded] = useState(false);
  const [available, setAvailable] = useState<UsbDevice[]>([]);
  const [exportDetail, setExportDetail] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const live = useRef(true);
  const working = useRef(false);
  const generation = useRef(0);
  const statusChanged = useRef(onStatusChange);
  statusChanged.current = onStatusChange;

  const load = async () => {
    if (working.current) return;
    working.current = true;
    const request = ++generation.current;
    setBusy(true);
    setError("");
    try {
      const value = await invoke<SharingStatus>("remote_usb_policy");
      if (live.current && request === generation.current) {
        setPolicy(value);
        setLoaded(true);
        setSelected(value.allowed_busids);
        setAvailable(value.available_devices ?? []);
        setExportDetail(value.export_detail ?? "");
        setConfirmed(false);
        statusChanged.current?.(value.enabled, value.allowed_busids.length);
      }
    } catch (e) {
      if (live.current && request === generation.current) setError(localizeError(e));
    } finally {
      working.current = false;
      if (live.current && request === generation.current) setBusy(false);
    }
  };

  useEffect(() => {
    live.current = true;
    void load();
    return () => {
      live.current = false;
      generation.current++;
    };
  }, []);

  const save = async (enabled: boolean) => {
    if (working.current || busy || (enabled && (!confirmed || selected.length === 0 || selected.length > 16))) return;
    working.current = true;
    generation.current++;
    setBusy(true);
    setError("");
    try {
      const result = await invoke<Policy>("set_remote_usb_policy", {
        request: {
          enabled,
          allowed_busids: enabled ? selected : policy.allowed_busids,
          local_confirmation: true,
        },
      });
      if (live.current) {
        setPolicy(result);
        setSelected(result.allowed_busids);
        setConfirmed(false);
        if (result.enabled && result.allowed_busids.length > 0) {
          const boundSet = new Set(result.allowed_busids);
          setAvailable(prev =>
            prev.map(item => (boundSet.has(item.busid) ? { ...item, exporter_bound: true } : item)),
          );
        }
        statusChanged.current?.(result.enabled, result.allowed_busids.length);
      }
    } catch (e) {
      if (live.current) setError(localizeError(e));
    } finally {
      working.current = false;
      if (live.current) setBusy(false);
    }
  };

  const choose = (busid: string, checked: boolean) => {
    setSelected(current =>
      checked ? [...new Set([...current, busid])] : current.filter(id => id !== busid),
    );
    setConfirmed(false);
  };

  // Saved IDs remain visible after disconnection, including after being unchecked.
  const offline = [...new Set([...policy.allowed_busids, ...selected])].filter(
    id => !available.some(device => device.busid === id),
  );

  return (
    <section className="remote-usb" aria-busy={busy} aria-label={tr("USB 共享", "USB sharing")}>
      <div className="remote-usb-actions usb-sharing-heading">
        <p role="status">
          {!loaded
            ? busy
              ? tr("正在读取共享状态…", "Loading sharing status…")
              : tr("共享状态尚未加载", "Sharing status not loaded")
            : policy.enabled
              ? tr("USB 共享已开启", "USB sharing is on")
              : tr("USB 共享已关闭", "USB sharing is off")}
        </p>
        <button type="button" className="text-button" disabled={busy} onClick={() => void load()}>
          {tr("刷新设备", "Refresh devices")}
        </button>
      </div>
      <p className="hint">
        {tr(
          "选择允许共享的设备。使用期间，这些设备可能暂时不能被本机应用使用。",
          "Choose devices to share. They may be unavailable to local apps while in use.",
        )}
      </p>
      {(available.length > 0 || offline.length > 0) && (
        <div className="usb-share-devices">
          {available.map(device => {
            const active = policy.enabled && policy.allowed_busids.includes(device.busid);
            return (
              <label className="usb-device-option" key={device.busid}>
                <input
                  type="checkbox"
                  checked={selected.includes(device.busid)}
                  disabled={busy || (!selected.includes(device.busid) && selected.length >= 16)}
                  onChange={e => choose(device.busid, e.target.checked)}
                />
                <span>
                  <strong>
                    {deviceTitle(device)} {device.busid}
                    {device.exporter_bound === false && (
                      <span className="usb-bind-pill">
                        {tr("未绑定 usbipd", "Not bound in usbipd")}
                      </span>
                    )}
                  </strong>
                  <small>{tr("VID:PID", "VID:PID")} {deviceCode(device)}</small>
                </span>
                <span className={`mapping-status-badge ${active ? "is-active" : "is-off"}`}>
                  <span className="mapping-badge-dot" aria-hidden="true" />
                  <span>{active ? tr("已共享", "Shared") : tr("已关闭", "Off")}</span>
                </span>
              </label>
            );
          })}
          {offline.map(id => {
            const active = policy.enabled && policy.allowed_busids.includes(id);
            return (
              <label className="usb-device-option usb-device-offline" key={id}>
                <input
                  type="checkbox"
                  checked={selected.includes(id)}
                  disabled={busy || (!selected.includes(id) && selected.length >= 16)}
                  onChange={e => choose(id, e.target.checked)}
                />
                <span>
                  <strong>
                    {tr("已断开的设备", "Disconnected device")} {id}
                  </strong>
                  <small>{tr("曾获批准，可取消选择", "Previously approved. Uncheck to remove.")}</small>
                </span>
                <span className={`mapping-status-badge ${active ? "is-active" : "is-off"}`}>
                  <span className="mapping-badge-dot" aria-hidden="true" />
                  <span>{active ? tr("已共享", "Shared") : tr("已关闭", "Off")}</span>
                </span>
              </label>
            );
          })}
        </div>
      )}
      {!available.length && (
        <p role="status">
          {busy
            ? tr("正在检查本机设备…", "Checking local devices…")
            : exportDetail
              ? tr("USB 共享组件尚未就绪，请查看下方检测详情。", "The USB sharing component needs setup. See check details below.")
              : loaded
                ? tr("未检测到可共享设备。接入 USB 设备后刷新。", "No shareable devices detected. Connect a USB device, then refresh.")
                : tr("无法读取本机 USB 设备，请重试。", "Could not read local USB devices. Try again.")}
        </p>
      )}
      {exportDetail && (
        <details className="usb-details">
          <summary>{tr("共享组件检测", "Sharing component status")}</summary>
          <p className="hint">{localizeError(exportDetail)}</p>
        </details>
      )}
      {(available.length > 0 || offline.length > 0) && (
        <label className="remote-usb-confirm">
          <input
            type="checkbox"
            checked={confirmed}
            disabled={busy}
            onChange={e => setConfirmed(e.target.checked)}
          />
          {tr("我同意将选中设备共享给获授权的电脑。", "I approve sharing the selected devices with authorized computers.")}
        </label>
      )}
      <div className="remote-usb-actions">
        <button
          type="button"
          className="primary"
          disabled={busy || !confirmed || selected.length === 0 || selected.length > 16}
          onClick={() => void save(true)}
        >
          {tr("批准并启用", "Approve and enable")}
        </button>
        <button
          type="button"
          className="outline"
          disabled={busy || !policy.enabled}
          onClick={() => void save(false)}
        >
          {tr("停止 USB 共享", "Stop USB sharing")}
        </button>
      </div>
      {error && (
        <p role="alert" className="connection-error">
          {error}
        </p>
      )}
    </section>
  );
}
