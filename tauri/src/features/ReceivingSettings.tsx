import { UsbSharingSettings } from "./RemoteUsb";
import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Monitor, Radio, Usb } from "lucide-react";
import { ModalShell } from "../components/ui";
import type { DirectOfferStatus, LocalEndpointStatus } from "../types";
import { DeviceAccessSettings } from "./DeviceAccessSettings";
import { tr, useI18n, localizeError } from "../i18n";
export function ReceivingSettings({ receiving, close, deviceId }: { receiving: boolean; onToggle?: () => void; close: () => void; deviceId: string }) {
  useI18n();
  const [ready, setReady] = useState(false);
  const [error, setError] = useState("");
  const [usbManaging, setUsbManaging] = useState(false);
  const [usbStatus, setUsbStatus] = useState<{enabled:boolean;count:number}|null>(null);
  useEffect(() => {
    let active = true;
    const poll = async () => { try {
      const [agent, endpoint] = await Promise.all([invoke<DirectOfferStatus>("direct_offer_agent_status"),invoke<LocalEndpointStatus>("local_direct_endpoint_status")]);
      if (active) setReady(agent.ready && endpoint.running);
    } catch (reason) { if (active) setError(localizeError(reason)); } };
    void poll(); const timer = window.setInterval(() => void poll(), 1500);
    return () => { active = false; window.clearInterval(timer); };
  }, []);
  return <ModalShell title={tr("接收连接", "Receive connections")} icon={<Monitor />} close={close}>
    <DeviceAccessSettings deviceId={deviceId} />
    <div className="usb-sharing-entry"><Usb size={17} aria-hidden="true" /><span><strong>{tr("USB 共享", "USB sharing")}</strong><small>{usbStatus ? usbStatus.enabled ? tr(`已开启 · ${usbStatus.count} 个设备`, `On · ${usbStatus.count} devices`) : tr("已关闭", "Off") : tr("选择允许共享的本机设备", "Choose local devices to share")}</small></span><button type="button" className="text-button" onClick={() => setUsbManaging(true)}>{tr("管理", "Manage")}</button></div>
    {usbManaging && <ModalShell title={tr("USB 共享", "USB sharing")} icon={<Usb />} close={() => setUsbManaging(false)}><UsbSharingSettings onStatusChange={(enabled,count) => setUsbStatus({enabled,count})} /></ModalShell>}
    <p className="connection-feedback"><Radio size={15} /> {receiving ? ready ? tr("已就绪，等待对方连接", "Ready. Waiting for connections") : tr("正在准备接收连接…", "Preparing to receive connections…") : tr("已暂停接收", "Receiving is paused")}</p>
    <p className="hint">{tr("接受后，右下角控制栏可随时调整桌面、剪贴板、文件和 SSH 权限。", "After accepting, use the bottom-right controls to change desktop, clipboard, file and SSH permissions.")}</p>
    {error && <p role="alert">{error}</p>}
  </ModalShell>;
}
