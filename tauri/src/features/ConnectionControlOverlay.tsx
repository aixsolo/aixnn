import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { DirectOfferStatus, ConnectionPermissions } from "../types";
import { ConnectionControlBar, ConnectionInvitation, summarizeConnectedContent, type AiShareGrantConfig, type UsbShareGrantConfig } from "./ConnectionConsent";
import { ConnectionActivity, ConnectionSidebarTab, SensitiveAlertPopup, UsbLockAlertCard, type SensitiveAlert, type TransferNotice, type UsbLockAlert } from "./ConnectionActivity";
import { useFloatingSurfaceDrag, type DockEdge } from "./useFloatingSurfaceDrag";
import { ChevronRight, Bell, EyeOff } from "lucide-react";
import { localizeError, tr, useI18n } from "../i18n";

type ActivitySnapshot = {
  transfers: TransferNotice[];
  alerts?: SensitiveAlert[];
  active_alerts?: SensitiveAlert[];
  usb_lock_alerts?: UsbLockAlert[];
};

type WindowPresentation = {
  collapsed: boolean;
  detail_expanded?: boolean;
  auto_hide?: boolean;
  dock_edge?: DockEdge;
  device_id?: string | null;
  app_version?: string | null;
};

export function ConnectionControlOverlay() {
  useI18n();
  const [status, setStatus] = useState<DirectOfferStatus | null>(null);
  const [collapsed, setCollapsed] = useState(false);
  const [detailExpanded, setDetailExpanded] = useState(false);
  const [edge, setEdge] = useState<DockEdge>("right");
  const [autoHide, setAutoHide] = useState(true);
  const [deviceId, setDeviceId] = useState<string | null>(null);
  const [appVersion, setAppVersion] = useState<string | null>(null);
  const [transfers, setTransfers] = useState<TransferNotice[]>([]);
  const [alerts, setAlerts] = useState<SensitiveAlert[]>([]);
  const [activeAlerts, setActiveAlerts] = useState<SensitiveAlert[]>([]);
  const [usbLockAlerts, setUsbLockAlerts] = useState<UsbLockAlert[]>([]);
  const [privacyScreenActive, setPrivacyScreenActive] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const working = useRef(false);
  const revision = useRef(0);
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    let disposed = false, polling = false;
    const poll = async () => {
      if (polling || working.current) return;
      polling = true;
      const generation = revision.current;
      try {
        const [next, presentation, activity, hostState] = await Promise.all([
          invoke<DirectOfferStatus>("direct_offer_agent_status"),
          invoke<WindowPresentation>("device_control_window_state"),
          invoke<ActivitySnapshot>("connection_activity_snapshot"),
          invoke<{ privacy_screen_active?: boolean }>("get_local_host_control_state").catch(() => null),
        ]);
        if (!disposed && !working.current && generation === revision.current) {
          setStatus(next);
          setCollapsed(presentation.collapsed);
          setDetailExpanded(presentation.detail_expanded ?? false);
          setAutoHide(presentation.auto_hide ?? true);
          setEdge(presentation.dock_edge ?? "right");
          setDeviceId(presentation.device_id ?? null);
          setAppVersion(presentation.app_version ?? null);
          setTransfers(activity.transfers);
          setAlerts(activity.alerts ?? []);
          setActiveAlerts(activity.active_alerts ?? []);
          setUsbLockAlerts(activity.usb_lock_alerts ?? []);
          setPrivacyScreenActive(Boolean(hostState?.privacy_screen_active));
        }
      } catch (reason) { if (!disposed) setError(localizeError(reason)); }
      finally { polling = false; }
    };
    void poll();
    const timer = window.setInterval(() => void poll(), 750);
    return () => { disposed = true; mounted.current = false; window.clearInterval(timer); };
  }, []);
  const action = async (work: () => Promise<void>) => {
    if (working.current) return;
    working.current = true; revision.current += 1; setBusy(true); setError("");
    try {
      await work();
      await invoke("synchronize_device_control_window", { collapsed: null });
      const [next, presentation, activity, hostState] = await Promise.all([
        invoke<DirectOfferStatus>("direct_offer_agent_status"),
        invoke<WindowPresentation>("device_control_window_state"),
        invoke<ActivitySnapshot>("connection_activity_snapshot"),
        invoke<{ privacy_screen_active?: boolean }>("get_local_host_control_state").catch(() => null),
      ]);
      if (mounted.current) {
        setStatus(next);
        setCollapsed(presentation.collapsed);
        setDetailExpanded(presentation.detail_expanded ?? false);
        setAutoHide(presentation.auto_hide ?? true);
        setEdge(presentation.dock_edge ?? "right");
        setDeviceId(presentation.device_id ?? null);
        setAppVersion(presentation.app_version ?? null);
        setTransfers(activity.transfers);
        setAlerts(activity.alerts ?? []);
        setActiveAlerts(activity.active_alerts ?? []);
        setUsbLockAlerts(activity.usb_lock_alerts ?? []);
        setPrivacyScreenActive(Boolean(hostState?.privacy_screen_active));
      }
    } catch (reason) { if (mounted.current) setError(localizeError(reason)); }
    finally { working.current = false; if (mounted.current) setBusy(false); }
  };
  const panelDrag = useFloatingSurfaceDrag(() => {}, setEdge, setError);
  const incoming = status?.pending_direct_session;
  const activeConnections = status?.active_connections?.filter(item => item.capability === "device.connect") ?? [];
  const connected = Boolean(activeConnections.length || status?.active_direct_session && status.capability === "device.connect");
  const requester = incoming
    ? status?.pending_requester
    : activeConnections.map(item => item.requester?.trim()).filter(Boolean).join(" / ") || status?.active_requester;
  const contentSummary = summarizeConnectedContent(
    activeConnections,
    incoming ? status?.pending_requested_tool ?? null : null,
    incoming ? status?.pending_capability ?? null : status?.capability ?? null,
    status?.connection_permissions ?? null,
  );
  const hasUsbLock = usbLockAlerts.length > 0;
  // 轮询会替换状态对象，仅在会话集合变化时重新计时。
  const sessionKey = activeConnections.map(item => item.session_id).sort().join(",") || status?.active_direct_session;
  const canAutoCollapse = connected && !incoming && !collapsed && !detailExpanded && !busy
    && !panelDrag.dragging && !hasUsbLock && !activeAlerts.length;
  useEffect(() => {
    if (!canAutoCollapse) return;
    const timer = window.setTimeout(() => {
      void action(() => invoke("synchronize_device_control_window", { collapsed: true }));
    }, 60_000);
    return () => window.clearTimeout(timer);
  }, [canAutoCollapse, sessionKey]);
  if (!incoming && !connected && !hasUsbLock) return null;
  const accept = (permissions: ConnectionPermissions, aiGrant?: AiShareGrantConfig, usbGrant?: UsbShareGrantConfig, remember = false) => {
    if (!status || !incoming) return;
    const capability = status.pending_capability;
    void action(async () => {
      if (capability === "device.connect") {
        // 仅在启用 ai_share / usb 且带有明确授权清单时附加字段，保持既有默认连接载荷形态。
        const payload = {
          sessionId: incoming,
          ...(remember ? { remember: true } : {}),
          permissions,
          ...(permissions.ai_share && aiGrant
            ? { aiTools: aiGrant.aiTools, defaultTokenLimit: aiGrant.defaultTokenLimit }
            : {}),
          ...(permissions.usb && usbGrant && usbGrant.usbBusids.length > 0
            ? { usbBusids: usbGrant.usbBusids }
            : {}),
        };
        await invoke("accept_device_connection", payload);
      } else {
        if (capability === "desktop.control" || capability === "screen.share") await invoke("configure_desktop_consent", { locallyConfirmed: true });
        if (capability?.startsWith("clipboard.")) await invoke("configure_clipboard_consent", { locallyConfirmed: true });
        await invoke("decide_pending_direct_offer", { sessionId: incoming, locallyConfirmed: true });
      }
    });
  };
  const togglePanel = () => void action(async () => {
    await invoke("synchronize_device_control_window", { collapsed: !collapsed });
  });
  const clearActivity = () => void action(() => invoke("clear_connection_activity"));
  const dismissAlert = (alertId: string) => void action(() => invoke("dismiss_sensitive_alert", { alertId }));
  const resolveUsbLock = (alertId: string) => void action(async () => {
    await invoke("resolve_usb_lock_alert", { alertId });
  });
  const dismissUsbLock = (alertId: string) => void action(() => invoke("dismiss_usb_lock_alert", { alertId }));
  const disconnectAlertSession = (sessionId: string) => void action(() => invoke("end_device_connection", { sessionId }));
  const exitPrivacyScreen = () => void action(() => invoke("exit_local_privacy_screen"));
  const count = activeConnections.length || (connected ? 1 : 0);
  const topAlert = activeAlerts[0] ?? null;
  const topUsbLock = usbLockAlerts[0] ?? null;
  const hasAlert = Boolean(topAlert);
  return <div data-dock-edge={edge} data-auto-hide={autoHide} data-has-alert={hasAlert || hasUsbLock ? "true" : "false"} className={`control-overlay connection-sidebar ${collapsed ? "connection-sidebar-collapsed" : ""}`}>
    {collapsed && (
      <div className="connection-collapsed-stack">
        {topUsbLock && (
          <UsbLockAlertCard
            key={topUsbLock.id}
            alert={topUsbLock}
            busy={busy}
            onResolve={() => resolveUsbLock(topUsbLock.id)}
            onDismiss={() => dismissUsbLock(topUsbLock.id)}
          />
        )}
        {topAlert && (
          <SensitiveAlertPopup
            key={topAlert.id}
            alert={topAlert}
            extraCount={activeAlerts.length - 1}
            busy={busy}
            onDismiss={() => dismissAlert(topAlert.id)}
            onOpenControls={togglePanel}
            onDisconnect={() => disconnectAlertSession(topAlert.session_id)}
          />
        )}
        <ConnectionSidebarTab
          pending={Boolean(incoming)}
          requester={requester}
          contentSummary={contentSummary}
          deviceId={deviceId}
          dockEdge={edge}
          hasAlert={hasAlert}
          hasUsbLock={hasUsbLock}
          privacyActive={privacyScreenActive}
          count={count + transfers.length + usbLockAlerts.length}
          busy={busy}
          onOpen={togglePanel}
          onMove={setEdge}
          onError={setError}
        />
      </div>
    )}
    <div className="connection-sidebar-surface" hidden={collapsed} data-dragging={panelDrag.dragging} {...panelDrag.handlers}>
      {!collapsed && (topUsbLock || topAlert) && (incoming || connected) && (
        <div className="connection-expanded-alert-slot">
          {topUsbLock && (
            <UsbLockAlertCard
              key={topUsbLock.id}
              alert={topUsbLock}
              compact
              busy={busy}
              onResolve={() => resolveUsbLock(topUsbLock.id)}
              onDismiss={() => dismissUsbLock(topUsbLock.id)}
            />
          )}
          {topAlert && (
            <SensitiveAlertPopup
              key={topAlert.id}
              alert={topAlert}
              extraCount={activeAlerts.length - 1}
              compact
              busy={busy}
              onDismiss={() => dismissAlert(topAlert.id)}
              onDisconnect={() => disconnectAlertSession(topAlert.session_id)}
            />
          )}
        </div>
      )}
      <div className="connection-sidebar-content">
        {connected && privacyScreenActive && (
          <div className="connection-privacy-banner" role="status">
            <span><EyeOff size={13} aria-hidden="true" />{tr("本机隐私屏已开启", "Local privacy screen is active")}</span>
            <button type="button" className="outline" disabled={busy} onClick={exitPrivacyScreen}>
              {tr("退出隐私屏", "Exit privacy screen")}
            </button>
          </div>
        )}
        {!incoming && !connected && topUsbLock ? (
          <UsbLockAlertCard
            key={topUsbLock.id}
            alert={topUsbLock}
            compact
            busy={busy}
            onResolve={() => resolveUsbLock(topUsbLock.id)}
            onDismiss={() => dismissUsbLock(topUsbLock.id)}
          />
        ) : status && incoming ? <ConnectionInvitation key={incoming} status={status} busy={busy} error={error} onAccept={accept} onCollapse={togglePanel} onDecline={() => void action(() => invoke("decide_pending_direct_offer", { sessionId: incoming, locallyConfirmed: false }))} />
          : status && connected ? <ConnectionControlBar
              status={status}
              collapsed={false}
              busy={busy}
              error={error}
              transfers={transfers}
              alerts={alerts}
              deviceId={deviceId}
              appVersion={appVersion}
              dockEdge={edge}
              detailExpanded={detailExpanded}
              autoHide={autoHide}
              onAutoHideChange={checked => void action(() => invoke("configure_device_control_dock", { autoHide: checked }))}
              onToggleDetail={next => void action(() => invoke("synchronize_device_control_window", { collapsed: false, detailExpanded: next }))}
              onClearActivity={clearActivity}
              onPermissions={(permissions, sessionId, aiGrant, usbGrant) => {
                const payload = {
                  sessionId,
                  permissions,
                  ...(permissions.ai_share && aiGrant
                    ? { aiTools: aiGrant.aiTools, defaultTokenLimit: aiGrant.defaultTokenLimit }
                    : {}),
                  ...(permissions.usb && usbGrant && usbGrant.usbBusids.length > 0
                    ? { usbBusids: usbGrant.usbBusids }
                    : {}),
                };
                void action(() => invoke("set_device_connection_permissions", payload));
              }}
              onCollapse={togglePanel}
              onEnd={sessionId => void action(() => invoke("end_device_connection", { sessionId }))}
            />
          : <section className="connection-activity-panel"><header className="connection-panel-header"><Bell size={17} /><strong>{tr("连接通知", "Connection activity")}</strong><button type="button" className="icon-button" disabled={busy} onClick={togglePanel} aria-label={tr("收起连接面板", "Collapse connection panel")}><ChevronRight size={18} /></button></header><div className="connection-panel-body"><ConnectionActivity transfers={transfers} alerts={alerts} onClear={clearActivity} />{error && <p className="connection-error" role="alert">{error}</p>}</div><label className="surface-auto-hide"><input type="checkbox" checked={autoHide} disabled={busy} onChange={event => void action(() => invoke("configure_device_control_dock", { autoHide: event.target.checked }))} />{tr("收起时贴边半隐藏", "Half-hide the connection tab")}</label></section>}
      </div>
    </div>
  </div>;
}
