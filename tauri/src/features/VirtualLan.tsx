import { LocalDeviceNotice } from "./LocalDeviceNotice";
import { PresenceBadge } from "./PresenceBadge";
import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { ChevronRight, Plus, Network, MoreHorizontal } from "lucide-react";
import { HelpTip, ModalShell } from "../components/ui";
import { useDeviceRemarks } from "./deviceRemarks";
import type { ControlPlaneConfig, RemoteDevice } from "../types";
import { tr, useI18n, localizeMessage, localizeError } from "../i18n";

class LanFeedback extends Error {}

type Lan = {
  id: string;
  name: string;
  cidr: string;
  owner_account_id: string;
  expires_at: string;
  permanent?: boolean;
  membership_status: string;
};
type Peer = {
  tunnel_connected?: boolean | null;
  device_id: string;
  virtual_ip: string;
  account_id: string;
  display_name: string;
};
type Runtime = {
  running: boolean;
  network_id: string | null;
  virtual_ip: string | null;
  interface_name: string | null;
  provider: string | null;
  error: string | null;
};

export function VirtualLanPanel({
  deviceId,
  localName,
  receiveEnabled,
  refreshKey = 0,
  onSignIn,
  onOpenTools,
}: {
  deviceId: string;
  localName?: string;
  receiveEnabled: boolean;
  refreshKey?: number;
  onSignIn?: () => void;
  onOpenTools?: (deviceId: string, name: string, formFactor?: string | null) => void;
}) {
  useI18n();
  const [dialog, setDialog] = useState<"create" | "details" | null>(null);
  const [loading, setLoading] = useState(false);
  const [config, setConfig] = useState<ControlPlaneConfig | null>(null);
  const [networks, setNetworks] = useState<Lan[]>([]);
  const [devices, setDevices] = useState<RemoteDevice[]>([]);
  const [selected, setSelected] = useState("");
  const [peers, setPeers] = useState<Peer[]>([]);
  const [runtime, setRuntime] = useState<Runtime | null>(null);
  const [name, setName] = useState("");
  const [hours, setHours] = useState(24);
  const [invitee, setInvitee] = useState("");
  const [selectedDevices, setSelectedDevices] = useState<string[]>([]);
  const [pendingDevices, setPendingDevices] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [menu, setMenu] = useState<{ x: number; y: number; networkId: string; peer?: Peer } | null>(null);
  const [remarks, setRemarks] = useState<Record<string, string>>({});
  const { remarks: globalRemarks, saveRemark: saveGlobalRemark } = useDeviceRemarks();
  const [remarkDialog, setRemarkDialog] = useState<{ key: string; value: string } | null>(null);
  const [confirmDialog, setConfirmDialog] = useState<{ title: string; message: string; confirmLabel: string; onConfirm: () => Promise<void>; doneMessage: string } | null>(null);
  const loadSequence = useRef(0);
  const network = networks.find((item) => item.id === selected);
  const owner = network?.owner_account_id === config?.account_id;
  const accepted = network?.membership_status === "accepted";

  useEffect(() => {
    if (!config?.account_id) { setRemarks({}); return; }
    try { setRemarks(JSON.parse(localStorage.getItem(`virtual-lan-remarks:${config.account_id}`) || "{}")); }
    catch { setRemarks({}); }
  }, [config?.account_id]);
  useEffect(() => {
    if (!menu) return;
    const close = () => setMenu(null);
    const key = (event: KeyboardEvent) => { if (event.key === "Escape") { event.stopPropagation(); close(); } };
    document.addEventListener("pointerdown", close);
    document.addEventListener("keydown", key, true);
    return () => { document.removeEventListener("pointerdown", close); document.removeEventListener("keydown", key, true); };
  }, [menu]);
  const openMenu = (x: number, y: number, networkId: string, peer?: Peer) => setMenu({ x: Math.max(8, Math.min(x, window.innerWidth - 200)), y: Math.max(8, Math.min(y, window.innerHeight - 90)), networkId, peer });

  const load = async () => {
    const sequence = ++loadSequence.current;
    const cp = await invoke<ControlPlaneConfig>("control_plane_config");
    if (sequence !== loadSequence.current) return;
    if (cp.account_id !== config?.account_id) {
      setNetworks([]);
      setPeers([]);
      setDevices([]);
      setSelectedDevices([]);
      setPendingDevices([]);
      setDialog(null);
    }
    setConfig(cp);
    if (!cp.authenticated) {
      setNetworks([]);
      setPeers([]);
      setDevices([]);
      return;
    }
    const [all, owned, current] = await Promise.all([
      invoke<Lan[]>("virtual_lan_list"),
      invoke<RemoteDevice[]>("control_plane_owned_devices"),
      invoke<Runtime>("virtual_lan_status"),
    ]);
    if (sequence !== loadSequence.current) return;
    setNetworks(all);
    setDevices(owned);
    setRuntime(current);
    setSelected((previous) =>
      all.some((item) => item.id === previous) ? previous : all[0]?.id ?? "",
    );
  };
  const action = async (work: () => Promise<void>, success?: string) => {
    setBusy(true);
    setMessage("");
    try {
      await work();
      await load();
      setMessage(success ?? tr("操作完成", "Done"));
    } catch (error) {
      setMessage(error instanceof LanFeedback ? error.message : localizeError(error));
    } finally {
      setBusy(false);
    }
  };
  useEffect(() => {
    setLoading(true);
    void load().catch((error) => setMessage(localizeError(String(error)))).finally(() => setLoading(false));
    return () => { loadSequence.current += 1; };
  }, [refreshKey]);
  useEffect(() => {
    let active = true;
    if (!selected || !accepted) {
      setPeers([]);
      return;
    }
    setPeers([]);
    let sequence = 0;
    const refresh = () => {
      const request = ++sequence;
      void invoke<Peer[]>("virtual_lan_peers", { networkId: selected })
        .then((value) => {
          if (active && request === sequence) setPeers(value);
        })
        .catch((error) => {
          if (active && request === sequence)
            setMessage(localizeError(String(error)));
        });
      void invoke<Runtime>("virtual_lan_status")
        .then((value) => {
          if (active && request === sequence) setRuntime(value);
        })
        .catch((error) => {
          if (active && request === sequence)
            setMessage(localizeError(String(error)));
        });
    };
    refresh();
    const timer = window.setInterval(refresh, 5000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [selected, accepted]);
  const run = (work: () => Promise<void>, success?: string) => {
    void action(work, success);
  };
  const create = () =>
    run(async () => {
      const created = await invoke<Lan>("virtual_lan_create", {
        name: name.trim(),
        durationHours: hours,
      }).catch(error => {
        if ((hours === 0 || hours > 168) && /\((400|422)\)/.test(String(error))) {
          throw new LanFeedback(tr("服务器尚未支持 30 天或永久有效期，请升级服务端。", "Update the server to enable 30-day and permanent LANs."));
        }
        if (String(error).includes("(400)")) {
          throw new LanFeedback(tr("创建失败，请检查网络名称（1–80 个字符）、有效期及系统时间。", "Creation failed. Check the name (1–80 characters), duration and system clock."));
        }
        throw error;
      });
      setNetworks(previous => [...previous, created]);
      setPeers([]);
      setSelected(created.id);
      setName("");
      setDialog("details");
      // Keep failed additions selected so the existing group can be retried.
      setSelectedDevices([]);
      setPendingDevices(selectedDevices);
      for (const id of selectedDevices) {
        try {
          await invoke("virtual_lan_join", { networkId: created.id, deviceId: id });
        } catch (error) {
          const label = globalRemarks[id] || devices.find(item => item.id === id)?.display_name || id;
          throw new LanFeedback(tr(`局域网已创建，设备「${label}」加入失败。请重试添加。 ${localizeError(error)}`, `LAN created. Failed to add ${label}. Retry adding devices. ${localizeError(error)}`));
        }
        setPendingDevices(previous => previous.filter(item => item !== id));
      }
    }, tr("局域网已创建，可继续添加设备。", "LAN created. You can add more devices."));
  useEffect(() => {
    const ids = new Set(devices.filter(item => item.status === "active").map(item => item.id));
    setSelectedDevices(previous => previous.filter(id => ids.has(id)));
    setPendingDevices(previous => previous.filter(id => ids.has(id) && !peers.some(peer => peer.device_id === id)));
  }, [devices, peers]);
  useEffect(() => {
    if (!dialog || !config?.authenticated) return;
    let active = true;
    const refreshDevices = () => {
      void invoke<RemoteDevice[]>("control_plane_owned_devices").then(next => {
        if (active) setDevices(next);
      }).catch(() => {});
    };
    refreshDevices();
    const timer = window.setInterval(refreshDevices, 10000);
    return () => { active = false; window.clearInterval(timer); };
  }, [dialog, config]);
  const local = devices.find(item => item.id === deviceId);
  const localNotice = deviceId && !loading && !local && config?.authenticated &&
    <LocalDeviceNotice key={config.account_id} id={deviceId} name={localName} config={config} refresh={() => run(load)} />;
  const expiryLabel = (lan: Lan) => lan.permanent ? tr("永久", "Permanent") :
    tr(`到期：${new Date(lan.expires_at).toLocaleString()}`, `Expires: ${new Date(lan.expires_at).toLocaleString()}`);
  const devicePicker = (selectedIds: string[], update: (ids: string[]) => void, exclude: string[] = []) => {
    const available = devices.filter(item => item.status === "active" && !exclude.includes(item.id))
      .sort((a, b) => Number(b.id === deviceId) - Number(a.id === deviceId));
    const online = available.filter(item => item.online);
    return <fieldset className="group-device-picker" disabled={busy}>
      <legend>{tr("选择设备", "Select devices")} · {selectedIds.length}/{available.length}</legend>
      {localNotice}
      {local && local.status !== "active" && <p className="hint">{tr("本机当前不可加入", "This device is unavailable")} · {deviceId} · {local.status}</p>}
      {exclude.includes(deviceId) && <p className="hint">{tr("本机已加入", "This device is already a member")} · {deviceId}</p>}
      <div className="lan-picker-actions">
        <button className="text-button" disabled={!online.length} onClick={() => update(online.map(item => item.id))}>{tr("仅选在线", "Online only")}</button>
        <button className="text-button" disabled={!available.length} onClick={() => update(available.map(item => item.id))}>{tr("全选", "Select all")}</button>
        <button className="text-button" disabled={!selectedIds.length} onClick={() => update([])}>{tr("清空", "Clear")}</button>
      </div>
      {available.map(item => {
        const remark = globalRemarks[item.id];
        const deviceName = item.id === deviceId && localName ? localName : item.display_name;
        const checked = selectedIds.includes(item.id);
        return <label className="check-row lan-choice" key={item.id} data-checked={checked}>
          <input type="checkbox" checked={checked} onChange={() => update(checked ? selectedIds.filter(id => id !== item.id) : [...selectedIds, item.id])} />
          <span><strong>{remark || deviceName || item.id}{item.id === deviceId && tr("（本机）", " (this device)")}</strong>
            <small>{remark && deviceName ? deviceName + " · " : ""}{item.id}</small>
          </span>
          <PresenceBadge online={item.online} />
        </label>;
      })}
      {!available.length && <p className="hint">{tr("暂无可添加的设备", "No devices available to add")}</p>}
      {dialog === "create" && <p className="hint">{tr("可先创建局域网，稍后再添加设备。", "You can create a LAN and add devices later.")}</p>}
    </fieldset>;
  };
  const refreshPeers = async () => {
    if (selected)
      setPeers(
        await invoke<Peer[]>("virtual_lan_peers", { networkId: selected }),
      );
  };

  return <section className="device-section lan-groups" aria-label={tr("虚拟局域网", "Virtual LANs")}>
    <div className="section-heading"><h2>{tr("虚拟局域网", "Virtual LANs")} <span className="count-badge">{networks.length}</span></h2><div className="list-actions">
      <HelpTip text={tr("局域网内设备通过虚拟 IP 通信。每台设备都需启动网卡；入网不会自动授予远程工具权限。", "Devices communicate using virtual IPs. Each device must start its adapter. LAN membership does not grant remote tool access.")} />
      {/* 主操作“创建局域网”和空状态引导统一使用主色调按钮，突出核心入口。 */}
      <button className="primary" disabled={busy || loading} onClick={() => { setMessage(""); config?.authenticated ? setDialog("create") : onSignIn?.(); }}><Plus size={15} />{tr("创建局域网", "Create LAN")}</button>
    </div></div>
    {!dialog && localNotice}
    <div className="inventory-list" aria-busy={loading}>
      {loading ? <p className="list-empty" role="status">{tr("正在加载局域网…", "Loading Virtual LANs…")}</p> : networks.length ? networks.map(item => <div className="inventory-row" key={item.id} onContextMenu={event => { event.preventDefault(); openMenu(event.clientX, event.clientY, item.id); }}><button className="inventory-open" onClick={() => { setPendingDevices([]); setSelected(item.id); setMessage(""); setDialog("details"); }}>
        <span className="inventory-icon lan-icon"><Network size={20} /></span><span className="inventory-copy"><strong>{item.name}<span className="inline-badge">{item.membership_status === "invited" ? tr("待接受", "Invited") : runtime?.running && runtime.network_id === item.id ? tr("已连接", "Connected") : tr("已配置", "Configured")}</span></strong><small>{item.cidr} · {expiryLabel(item)}</small></span><ChevronRight size={16} />
      </button><button className="icon-button" aria-label={tr("局域网操作", "LAN actions")} onClick={event => { const rect = event.currentTarget.getBoundingClientRect(); openMenu(rect.left, rect.bottom, item.id); }}><MoreHorizontal size={18} /></button></div>) : <div className="list-empty"><Network size={24} /><strong>{tr("还没有虚拟局域网", "No Virtual LANs yet")}</strong><button className="primary" onClick={() => config?.authenticated ? setDialog("create") : onSignIn?.()}>{config?.authenticated ? tr("创建第一个局域网", "Create your first LAN") : tr("登录账户", "Sign in")}</button></div>}
    </div>
    {menu && (() => {
      const target = networks.find(item => item.id === menu.networkId);
      if (!target || !config) return null;
      const isOwner = target.owner_account_id === config.account_id;

      const label = menu.peer ? tr("移出设备", "Remove device") : isOwner ? tr("关闭此局域网", "Close this LAN") : target.membership_status === "invited" ? tr("拒绝邀请", "Decline invitation") : tr("退出此局域网", "Leave this LAN");
      return <div className="lan-context-menu" role="menu" style={{ left: menu.x, top: menu.y }} onPointerDown={event => event.stopPropagation()}>
        {menu.peer && <button role="menuitem" autoFocus onClick={() => {
          const key = `${target.id}:${menu.peer!.device_id}`;
          setMenu(null);
          setRemarkDialog({ key, value: remarks[key] || "" });
        }}>{tr("编辑备注", "Edit remark")}</button>}
        {(!menu.peer || isOwner) && <button role="menuitem" autoFocus={!menu.peer} disabled={busy} onClick={() => {
          const peer = menu.peer;
          setMenu(null);
          const confirmMessage = peer
            ? tr(`确定将 ${peer.display_name || peer.device_id} 移出局域网？`, `Remove ${peer.display_name || peer.device_id} from this LAN?`)
            : isOwner
              ? tr("确定关闭此局域网？所有成员连接将被撤销。", "Close this LAN and revoke all member connections?")
              : target.membership_status === "invited"
                ? tr("确定拒绝此局域网邀请？", "Decline this LAN invitation?")
                : tr("确定退出此局域网？本账号设备连接将被撤销。", "Leave this LAN and revoke this account's device connections?");
          const doneMessage = peer
            ? tr("设备已移出局域网。", "Device removed from the LAN.")
            : isOwner
              ? tr("局域网已关闭。", "LAN closed.")
              : tr("已退出局域网。", "Left the LAN.");
          setConfirmDialog({
            title: label,
            message: confirmMessage,
            confirmLabel: label,
            doneMessage,
            onConfirm: async () => {
              if (peer) { await invoke("virtual_lan_leave", { networkId: target.id, deviceId: peer.device_id }); await refreshPeers(); }
              else if (isOwner) { await invoke("virtual_lan_delete", { networkId: target.id }); setDialog(null); setPeers([]); }
              else { await invoke("virtual_lan_revoke_member", { networkId: target.id, accountId: config.account_id }); setDialog(null); setPeers([]); }
            },
          });
        }}>{label}</button>}
        {isOwner && menu.peer && menu.peer.account_id !== config.account_id && <button role="menuitem" disabled={busy} onClick={() => {
          const accountId = menu.peer!.account_id;
          const actionLabel = tr("移除参与账号", "Remove participant");
          setMenu(null);
          setConfirmDialog({
            title: actionLabel,
            message: tr("确定移除该参与账号？该账号的所有设备将退出局域网。", "Remove this participant and all of their devices from the LAN?"),
            confirmLabel: actionLabel,
            doneMessage: tr("参与账号已移除。", "Participant removed."),
            onConfirm: async () => { await invoke("virtual_lan_revoke_member", { networkId: target.id, accountId }); await refreshPeers(); },
          });
        }}>{tr("移除参与账号", "Remove participant")}</button>}
      </div>;
    })()}
    {message && !dialog && <div className="workspace-feedback" role="status"><HelpTip text={localizeMessage(message)} /><span>{tr("局域网状态提示", "LAN status information")}</span></div>}
    {dialog === "create" && <ModalShell title={tr("创建虚拟局域网", "Create virtual LAN")} icon={<Network />} close={() => { if (!busy) setDialog(null); }}>
          <label className="form-label">
            {tr("网络名称", "Network name")}
            <input
              value={name}
              maxLength={80}
              onChange={(event) => setName(event.target.value)}
              placeholder={tr("例如：临时协作", "e.g. temporary collaboration")}
              disabled={busy}
            />
          </label>
          <label className="form-label">
            {tr("有效期", "Duration")}
            <select
              value={hours}
              onChange={(event) => setHours(Number(event.target.value))}
              disabled={busy}
            >
              {[1, 8, 24, 72, 168, 720, 0].map((value) => (
                <option key={value} value={value}>
                  {value === 0 ? tr("永久", "Permanent") : value >= 24
                    ? tr(`${value / 24} 天`, value === 24 ? "1 day" : `${value / 24} days`)
                    : tr(`${value} 小时`, value === 1 ? "1 hour" : `${value} hours`)}
                </option>
              ))}
            </select>
          </label>
          {devicePicker(selectedDevices, setSelectedDevices)}
          <div className="modal-actions">
            <button type="button" className="outline" disabled={busy} onClick={() => setDialog(null)}>
              {tr("取消", "Cancel")}
            </button>
            <button
              className="primary"
              disabled={busy || !name.trim()}
              onClick={create}
            >
              {hours === 0 ? tr("创建永久局域网", "Create permanent LAN") : tr("创建临时局域网", "Create temporary LAN")}
            </button>
          </div>
      {message && <p role="status">{localizeMessage(message)}</p>}
    </ModalShell>}
    {dialog === "details" && network && config?.authenticated && <ModalShell wide title={network.name} icon={<Network />} close={() => { if (!busy) setDialog(null); }}>
      <div className="network-detail-meta"><span>{network.cidr} · {expiryLabel(network)}</span></div>
              {network?.membership_status === "invited" && (
                <button
                  className="primary full"
                  disabled={busy}
                  onClick={() =>
                    run(
                      async () => {
                        await invoke("virtual_lan_accept", {
                          networkId: selected,
                        });
                      },
                      tr(
                        "已接受授权，可以加入本账号设备。",
                        "Invitation accepted. This account's devices can now join.",
                      ),
                    )
                  }
                >
                  {tr("接受入网邀请", "Accept invitation")}
                </button>
              )}
              {accepted && (
                <>
                  {devicePicker(pendingDevices, setPendingDevices, peers.map(peer => peer.device_id))}
                  <button className="primary" disabled={busy || pendingDevices.length === 0} onClick={() => run(async () => {
                    for (const id of pendingDevices) {
                      await invoke("virtual_lan_join", { networkId: selected, deviceId: id });
                      setPendingDevices(previous => previous.filter(item => item !== id));
                    }
                    await refreshPeers();
                  }, tr("所选设备已加入局域网，请在各设备启动网卡。", "Selected devices added. Start the adapter on each device."))}>
                    {tr("添加所选设备", "Add selected devices")}
                  </button>
                  {owner && (
                    <>
                      <label className="form-label">
                        {tr("通过账号 ID 授权", "Authorize by account ID")}
                        <input
                          value={invitee}
                          onChange={(event) => setInvitee(event.target.value)}
                          placeholder={tr("对方账号 ID", "Other account ID")}
                          disabled={busy}
                        />
                      </label>
                      <button
                        className="primary"
                        disabled={busy || !invitee.trim()}
                        onClick={() =>
                          run(async () => {
                            await invoke("virtual_lan_invite", {
                              networkId: selected,
                              accountId: invitee.trim(),
                            });
                            setInvitee("");
                          }, tr(
                            "邀请已创建，对方接受后可加入其设备。",
                            "Invitation sent. The other account can add devices after accepting.",
                          ))
                        }
                      >
                        {tr("发送入网邀请", "Send invitation")}
                      </button>
                    </>
                  )}
                  <div className="scope-banner compact">
                    <strong>
                      {runtime?.running && runtime.network_id === selected
                        ? tr("虚拟网卡已启动", "Virtual adapter is running")
                        : tr("虚拟网卡未启动", "Virtual adapter is stopped")}
                    </strong>
                    {runtime?.running && runtime.network_id === selected && (
                      <small>
                        {runtime.interface_name} · {runtime.virtual_ip}
                        {runtime.provider === "cloudflare_turn" && tr(" · Cloudflare 加密中转", " · Cloudflare encrypted relay")}
                      </small>
                    )}
                    {runtime?.error && (
                      <small role="alert">
                        {localizeError(runtime.error)}
                      </small>
                    )}
                    <p className="hint">{tr("加入后，每台设备都要启动虚拟网卡才能互通。", "Each device must start its adapter to communicate.")}</p>
                    <HelpTip text={tr(
                        "Windows、macOS 和 Linux 均已实现本机虚拟网卡。Windows 和 macOS 启动时会请求系统管理员确认；Linux 需预先具备 TUN 权限。各成员设备都必须自行启动网卡。",
                        "Native virtual adapters are implemented for Windows, macOS, and Linux. Starting on Windows or macOS requests administrator approval; Linux requires TUN permissions. Each member device must start its own adapter.",
                      )} />
                    {!receiveEnabled && (
                      <HelpTip text={tr(
                          "本机已暂停接收，请在首页开启接收后再启动网卡。",
                          "Receiving is paused. Enable receiving on Home before starting the adapter.",
                        )} />
                    )}
                    <button
                      className="primary"
                      disabled={
                        busy ||
                        !receiveEnabled ||
                        !!runtime?.running ||
                        !peers.some((peer) => peer.device_id === deviceId)
                      }
                      onClick={() =>
                        run(async () => {
                          await invoke("virtual_lan_start", {
                            networkId: selected,
                          });
                        }, tr("本机虚拟网卡已启动。", "Virtual adapter started."))
                      }
                    >
                      {tr("启动本机网卡", "Start this adapter")}
                    </button>
                    <button
                      className="outline"
                      disabled={busy || !runtime?.running || runtime.network_id !== selected}
                      onClick={() =>
                        run(async () => {
                          await invoke("virtual_lan_stop");
                        }, tr("本机虚拟网卡已停止。", "Virtual adapter stopped."))
                      }
                    >
                      {tr("停止", "Stop")}
                    </button>
                  </div>
                  <h3>{tr("局域网中的设备", "Devices in this LAN")} <span className="count-badge">{peers.length}</span></h3>
                  {!peers.length && <p className="hint">{tr("还没有设备加入此局域网。", "No devices have joined this LAN yet.")}</p>}
                  {peers.map((peer) => (
                    <div className="list-row" key={peer.device_id} onContextMenu={event => { event.preventDefault(); openMenu(event.clientX, event.clientY, selected, peer); }}>
                      <div>
                        <button className="text-button" onClick={() => { setDialog(null); onOpenTools?.(peer.device_id, remarks[`${selected}:${peer.device_id}`] || globalRemarks[peer.device_id] || peer.display_name || peer.device_id, devices.find(d => d.id === peer.device_id)?.form_factor); }}>
                          {remarks[`${selected}:${peer.device_id}`] || globalRemarks[peer.device_id] || peer.display_name || peer.device_id}
                          {peer.device_id === deviceId
                            ? tr("（本机）", " (this device)")
                            : ""}
                        </button>
                        <span className="inline-badge">{peer.account_id === network.owner_account_id ? tr("管理员", "Administrator") : tr("参与用户", "Participant")}</span>
                        <PresenceBadge online={devices.find(item => item.id === peer.device_id)?.online} />
                        <small>{peer.tunnel_connected === true ? tr("局域网隧道已连接", "LAN tunnel connected")
                          : peer.tunnel_connected === false ? tr("局域网隧道未连接", "LAN tunnel disconnected")
                          : peer.device_id === deviceId && !(runtime?.running && runtime.network_id === selected)
                          ? tr("本机网卡未启动", "Local adapter stopped") : tr("隧道状态未知", "Tunnel status unknown")}</small>
                        {(remarks[`${selected}:${peer.device_id}`] || globalRemarks[peer.device_id]) && <small>{tr("设备名称", "Device name")}: {peer.display_name || peer.device_id}</small>}
                        <small>
                          {tr("局域网 IP", "LAN IP")}: {peer.virtual_ip} · {tr("设备 ID", "Device ID")}: {peer.device_id}
                        </small>
                      </div>
                      {<button className="icon-button" aria-label={tr("设备操作", "Device actions")} onClick={event => { const rect = event.currentTarget.getBoundingClientRect(); openMenu(rect.left, rect.bottom, selected, peer); }}><MoreHorizontal size={18} /></button>}
                    </div>
                  ))}
                </>
              )}
      {message && <p role="status">{localizeMessage(message)}</p>}
    </ModalShell>}
    {/* 使用主题化 ModalShell 替代原生 prompt/confirm 弹窗，符合 UI 组件规范与亮暗主题视觉一致。 */}
    {remarkDialog && config && (
      <ModalShell title={tr("编辑设备备注", "Edit device remark")} icon={<Network />} close={() => setRemarkDialog(null)}>
        <label className="form-label">
          {tr("设备备注（仅在本机显示，留空可清除）", "Device remark (only shown on this device; leave blank to clear)")}
          <input
            value={remarkDialog.value}
            maxLength={80}
            autoFocus
            onChange={(event) => setRemarkDialog((current) => current ? { ...current, value: event.target.value } : null)}
          />
        </label>
        <div className="modal-actions">
          <button type="button" className="outline" onClick={() => setRemarkDialog(null)}>
            {tr("取消", "Cancel")}
          </button>
          <button
            type="button"
            className="primary"
            onClick={() => {
              const trimmed = remarkDialog.value.trim().slice(0, 80);
              const next = { ...remarks, [remarkDialog.key]: trimmed };
              setRemarks(next);
              const peerDeviceId = remarkDialog.key.split(":").slice(1).join(":");
              if (peerDeviceId) void saveGlobalRemark(peerDeviceId, trimmed).catch(() => {});
              try { localStorage.setItem(`virtual-lan-remarks:${config.account_id}`, JSON.stringify(next)); }
              catch { setMessage(tr("备注无法保存到本机。", "Could not save the remark on this device.")); }
              setRemarkDialog(null);
            }}
          >
            {tr("保存", "Save")}
          </button>
        </div>
      </ModalShell>
    )}
    {confirmDialog && (
      <ModalShell title={confirmDialog.title} icon={<Network />} closeDisabled={busy} close={() => { if (!busy) setConfirmDialog(null); }}>
        <p>{confirmDialog.message}</p>
        <div className="modal-actions">
          <button type="button" className="outline" disabled={busy} onClick={() => setConfirmDialog(null)}>
            {tr("取消", "Cancel")}
          </button>
          <button
            type="button"
            className="danger-button"
            disabled={busy}
            onClick={() => {
              const item = confirmDialog;
              setConfirmDialog(null);
              run(item.onConfirm, item.doneMessage);
            }}
          >
            {confirmDialog.confirmLabel}
          </button>
        </div>
      </ModalShell>
    )}
  </section>;
}
