import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Archive,
  ChevronRight,
  HardDrive,
  History,
  KeyRound,
  Link2,
  LockKeyhole,
  Pause,
  RefreshCw,
  RotateCcw,
  Settings2,
  ShieldAlert,
  ShieldOff,
} from "lucide-react";
import type { Account, Grant, Snapshot } from "../types";
import { capabilityLabel, formatDate, shortId } from "../types";
import { Drawer, Empty, HelpTip, ModalShell } from "../components/ui";
import { localizeError, localizeMessage, tr, useI18n } from "../i18n";

type EndpointCleanupStatus = { remote_cleanup_pending: boolean };
type LocalLifecycleStatus =
  | "Unclaimed"
  | "Active"
  | "Isolated"
  | "Suspended"
  | "Retired"
  | "Revoked";

const lifecycleLabel = (status: LocalLifecycleStatus) =>
  ({
    Unclaimed: tr("待同步", "Pending sync"),
    Active: tr("活动", "Active"),
    Isolated: tr("已隔离", "Isolated"),
    Suspended: tr("已暂停", "Suspended"),
    Retired: tr("已退役", "Retired"),
    Revoked: tr("已吊销", "Revoked"),
  })[status];

/**
 * 「设备安全与审计」统一卡片（设置页「连接与安全」标签页）：
 * - 行 1：本机状态与身份（设备代码、状态徽标、重置代码确认框、治理操作 Drawer）；
 * - 行 2：本机管理授权（数量徽标、授权管理 Drawer）；
 * - 行 3：活动与审计记录（记录数量徽标、查看审计弹窗）。
 */
export function LocalDeviceGovernance({
  snapshot,
  accounts = [],
  grants = [],
  ownerAccountId = null,
  auditCount = 0,
  onAudit,
  onResetDeviceId,
  onGrant,
  onLifecycleCleanup,
  onRevoke,
  busy = false,
  onLocalChanged,
}: {
  snapshot: Snapshot | null;
  accounts?: Account[];
  grants?: Grant[];
  ownerAccountId?: string | null;
  auditCount?: number;
  onAudit?: () => void;
  onResetDeviceId?: () => Promise<void>;
  onGrant?: () => void;
  onLifecycleCleanup?: (remoteCleanupPending: boolean) => void;
  onRevoke?: (grant: Grant) => void;
  busy?: boolean;
  onLocalChanged?: () => Promise<void>;
}) {
  useI18n();
  const [governanceDrawerOpen, setGovernanceDrawerOpen] = useState(false);
  const [grantsDrawerOpen, setGrantsDrawerOpen] = useState(false);
  const [confirmResetOpen, setConfirmResetOpen] = useState(false);
  const [resetBusy, setResetBusy] = useState(false);
  const [resetError, setResetError] = useState("");
  const [localConfirmed, setLocalConfirmed] = useState(false);
  const [localBusy, setLocalBusy] = useState(false);
  const [localMessage, setLocalMessage] = useState("");
  const [transferTarget, setTransferTarget] = useState("");

  const deviceStatus =
    (snapshot?.device_status as LocalLifecycleStatus | undefined) ?? "Unclaimed";
  const owner = accounts.find((a) => a.id === ownerAccountId);
  const claimed =
    deviceStatus === "Active" ||
    deviceStatus === "Isolated" ||
    deviceStatus === "Suspended";

  const localAction = async (work: () => Promise<void>) => {
    if (!localConfirmed) {
      setLocalMessage(tr("请先勾选本机确认", "Check the local confirmation first"));
      return;
    }
    setLocalBusy(true);
    setLocalMessage("");
    try {
      await work();
      if (onLocalChanged) await onLocalChanged();
      setLocalConfirmed(false);
    } catch (error) {
      setLocalMessage(localizeError(String(error)));
    } finally {
      setLocalBusy(false);
    }
  };

  const handleResetCode = async () => {
    if (!onResetDeviceId || resetBusy) return;
    setResetBusy(true);
    setResetError("");
    try {
      await onResetDeviceId();
      setConfirmResetOpen(false);
    } catch (error) {
      setResetError(localizeError(error));
    } finally {
      setResetBusy(false);
    }
  };

  const changeLifecycle = (status: LocalLifecycleStatus) =>
    void localAction(async () => {
      const result = await invoke<EndpointCleanupStatus>("set_device_lifecycle", {
        request: { status, locally_confirmed: true },
      });
      if (status !== "Active") onLifecycleCleanup?.(result.remote_cleanup_pending);
      setLocalMessage(
        result.remote_cleanup_pending
          ? tr(
              `设备状态已更新为 ${lifecycleLabel(status)}；本机访问已关闭，远程撤回待重试。`,
              "Device lifecycle changed; local access closed and remote withdrawal is pending retry.",
            )
          : tr(
              `设备状态已更新为 ${lifecycleLabel(status)}；旧授权与派生会话已撤销。`,
              "Device lifecycle changed; old grants and derived sessions were revoked.",
            ),
      );
    });

  const transfer = () =>
    void localAction(async () => {
      if (!ownerAccountId || !transferTarget) {
        throw new Error(tr("请选择新的所有者", "Select a new owner"));
      }
      const result = await invoke<EndpointCleanupStatus>("transfer_local_device", {
        request: {
          from_account_id: ownerAccountId,
          to_account_id: transferTarget,
          locally_confirmed: true,
        },
      });
      onLifecycleCleanup?.(result.remote_cleanup_pending);
      setTransferTarget("");
      setLocalMessage(
        result.remote_cleanup_pending
          ? tr(
              "设备所有权已转移；本机访问已关闭，远程撤回待重试。",
              "Ownership transferred; local access closed and remote withdrawal is pending retry.",
            )
          : tr(
              "设备所有权已转移；旧授权与会话已关闭。",
              "Device ownership transferred; old grants and sessions were closed.",
            ),
      );
    });

  const unbind = () =>
    void localAction(async () => {
      if (!ownerAccountId) {
        throw new Error(tr("设备当前没有所有者", "Device has no current owner"));
      }
      const result = await invoke<EndpointCleanupStatus>("unbind_local_device", {
        request: { owner_account_id: ownerAccountId, locally_confirmed: true },
      });
      onLifecycleCleanup?.(result.remote_cleanup_pending);
      setLocalMessage(
        result.remote_cleanup_pending
          ? tr(
              "设备已解绑；本机访问已关闭，远程撤回待重试。",
              "Device unbound; local access closed and remote withdrawal is pending retry.",
            )
          : tr(
              "设备已解绑；旧授权与会话已关闭。",
              "Device unbound; old grants and sessions were closed.",
            ),
      );
    });

  const lifecycleButtons =
    deviceStatus === "Active" ? (
      <>
        <button
          type="button"
          className="outline"
          disabled={busy || localBusy || !localConfirmed}
          onClick={() => changeLifecycle("Suspended")}
        >
          <Pause size={14} aria-hidden="true" />
          {tr("暂停", "Suspend")}
        </button>
        <button
          type="button"
          className="outline"
          disabled={busy || localBusy || !localConfirmed}
          onClick={() => changeLifecycle("Isolated")}
        >
          <ShieldOff size={14} aria-hidden="true" />
          {tr("隔离", "Isolate")}
        </button>
        <button
          type="button"
          className="danger-button"
          disabled={busy || localBusy || !localConfirmed}
          onClick={() => changeLifecycle("Retired")}
        >
          <Archive size={14} aria-hidden="true" />
          {tr("退役", "Retire")}
        </button>
      </>
    ) : deviceStatus === "Suspended" || deviceStatus === "Isolated" ? (
      <>
        <button
          type="button"
          className="primary"
          disabled={busy || localBusy || !localConfirmed}
          onClick={() => changeLifecycle("Active")}
        >
          <RotateCcw size={14} aria-hidden="true" />
          {tr("恢复活动", "Resume")}
        </button>
        {deviceStatus === "Suspended" && (
          <button
            type="button"
            className="outline"
            disabled={busy || localBusy || !localConfirmed}
            onClick={() => changeLifecycle("Isolated")}
          >
            <ShieldOff size={14} aria-hidden="true" />
            {tr("隔离", "Isolate")}
          </button>
        )}
        <button
          type="button"
          className="danger-button"
          disabled={busy || localBusy || !localConfirmed}
          onClick={() => changeLifecycle("Retired")}
        >
          <Archive size={14} aria-hidden="true" />
          {tr("退役", "Retire")}
        </button>
      </>
    ) : null;

  const ownerTip = owner
    ? tr(
        `所有者：${owner.display_name}。登录后本机会自动关联到你的账户。`,
        `Owner: ${owner.display_name}. This device is linked to your account automatically after sign-in.`,
      )
    : tr(
        "登录后本机会自动关联到你的账户。",
        "This device is linked to your account automatically after sign-in.",
      );

  const deviceInfoTip = typeof navigator !== "undefined" && /Android/i.test(navigator.userAgent)
    ? ownerTip + " " + tr(
        "要保留设备 ID，请直接覆盖安装。若必须卸载，请在系统提示时勾选「保留应用数据」，这也会保留登录信息。清除数据会生成新 ID。",
        "Update in place to keep your device ID. If uninstalling, choose Keep app data when offered. This also retains sign-in data. Clearing storage generates a new ID.",
      )
    : ownerTip;

  return (
    <div className="local-governance">
      <section className="settings-card" aria-label={tr("设备安全与审计", "Device security & audit")}>
        {/* 行 1：本机状态与身份 */}
        <div className="local-governance-row">
          <span className="local-governance-icon" aria-hidden="true">
            <HardDrive size={16} />
          </span>
          <div className="local-governance-meta">
            <div className="setting-label-with-tip">
              <strong>{tr("本机状态与身份", "Device status & identity")}</strong>
              <HelpTip text={deviceInfoTip} />
            </div>
            <small className="local-governance-id-line">
              <code>{snapshot?.device_id ?? tr("未读取", "Unread")}</code>
              <span className={`inline-badge ${deviceStatus === "Active" ? "success-text" : "warning-text"}`}>
                {lifecycleLabel(deviceStatus)}
              </span>
            </small>
          </div>
          <div className="local-governance-row-actions">
            {onResetDeviceId && (
              <button
                type="button"
                className="outline local-governance-btn"
                disabled={busy || !snapshot?.device_id}
                onClick={() => {
                  setResetError("");
                  setConfirmResetOpen(true);
                }}
              >
                <RefreshCw size={13} aria-hidden="true" />
                {tr("重置代码", "Reset code")}
              </button>
            )}
            {claimed && (
              <button
                type="button"
                className="outline local-governance-btn"
                onClick={() => setGovernanceDrawerOpen(true)}
              >
                <Settings2 size={13} aria-hidden="true" />
                {tr("治理", "Govern")}
              </button>
            )}
          </div>
        </div>

        {/* 行 2：本机管理授权（详情收进 Drawer） */}
        <div className="local-governance-row">
          <span className="local-governance-icon" aria-hidden="true">
            <KeyRound size={16} />
          </span>
          <div className="local-governance-meta">
            <div className="setting-label-with-tip">
              <strong>{tr("本机管理授权", "Local management grants")}</strong>
              <span className="count-badge">{grants.length}</span>
              <HelpTip
                text={tr(
                  "仅对本机多账户协作生效；需要登录并同步本机后创建。",
                  "Applies to local multi-account administration after sign-in and device sync.",
                )}
              />
            </div>
          </div>
          <button
            type="button"
            className="outline local-governance-btn"
            onClick={() => setGrantsDrawerOpen(true)}
          >
            {tr("管理", "Manage")}
            <ChevronRight size={13} aria-hidden="true" />
          </button>
        </div>

        {/* 行 3：活动与审计记录 */}
        {onAudit && (
          <div className="local-governance-row">
            <span className="local-governance-icon" aria-hidden="true">
              <History size={16} />
            </span>
            <div className="local-governance-meta">
              <div className="setting-label-with-tip">
                <strong>{tr("活动与审计记录", "Activity & audit trail")}</strong>
                <span className="count-badge">{auditCount}</span>
                <HelpTip
                  text={tr(
                    `当前已记录 ${auditCount} 条本地安全事件。`,
                    `${auditCount} local security events recorded.`,
                  )}
                />
              </div>
            </div>
            <button
              type="button"
              className="outline local-governance-btn"
              onClick={onAudit}
            >
              {tr("查看", "View")}
              <ChevronRight size={13} aria-hidden="true" />
            </button>
          </div>
        )}
      </section>

      {/* 重置设备代码确认弹窗 */}
      {confirmResetOpen && (
        <ModalShell
          title={tr("重置设备代码", "Reset device code")}
          icon={<RefreshCw size={16} aria-hidden="true" />}
          closeDisabled={resetBusy}
          close={() => {
            if (!resetBusy) setConfirmResetOpen(false);
          }}
        >
          <p className="hint">
            {tr(
              "将生成全新的 12 位设备代码与安装凭据，并关闭当前所有远程连接；旧设备代码、旧的 MagicDNS 域名及此前保存的安全密钥都将失效。",
              "This generates a new 12-digit device code and installation credential, and closes all active remote connections. The previous code, MagicDNS hostname, and saved security keys will stop working.",
            )}
          </p>
          {resetError && <p className="connection-error" role="alert">{resetError}</p>}
          <div className="modal-actions">
            <button
              type="button"
              className="outline"
              disabled={resetBusy}
              onClick={() => setConfirmResetOpen(false)}
            >
              {tr("取消", "Cancel")}
            </button>
            <button
              type="button"
              className="primary"
              disabled={resetBusy}
              onClick={() => void handleResetCode()}
            >
              {resetBusy ? tr("重置中…", "Resetting…") : tr("确认重置", "Reset code")}
            </button>
          </div>
        </ModalShell>
      )}

      {/* 右侧抽屉：本机治理操作 */}
      <Drawer
        open={governanceDrawerOpen}
        title={tr("本机治理操作", "Local device governance")}
        icon={<ShieldAlert size={16} aria-hidden="true" />}
        closeDisabled={localBusy}
        close={() => setGovernanceDrawerOpen(false)}
      >
        <p className="hint">
          <ShieldAlert size={14} aria-hidden="true" />
          {tr(
            "暂停、隔离和退役会立即撤销授权并关闭派生会话；每次操作都必须再次确认。",
            "Suspend, isolate, and retire revoke grants and derived sessions; every action needs fresh confirmation.",
          )}
        </p>
        <label className="check-row">
          <input
            type="checkbox"
            checked={localConfirmed}
            onChange={(event) => setLocalConfirmed(event.target.checked)}
            disabled={busy || localBusy}
          />
          <span>
            {tr(
              "我正在此设备上确认治理操作。",
              "I confirm this governance action on this device.",
            )}
          </span>
        </label>
        <div className="local-governance-actions">{lifecycleButtons}</div>
        <div className="divider" />
        <div className="local-governance-transfer">
          <label className="form-label">
            {tr("转移给账户", "Transfer to")}
            <select
              value={transferTarget}
              onChange={(event) => setTransferTarget(event.target.value)}
              disabled={busy || localBusy}
            >
              <option value="">{tr("选择账户", "Select account")}</option>
              {accounts
                .filter((account) => account.id !== ownerAccountId)
                .map((account) => (
                  <option key={account.id} value={account.id}>
                    {account.display_name} · {shortId(account.id)}
                  </option>
                ))}
            </select>
          </label>
          <button
            type="button"
            className="outline"
            disabled={
              busy ||
              localBusy ||
              !localConfirmed ||
              !transferTarget ||
              deviceStatus !== "Active"
            }
            onClick={transfer}
          >
            <Link2 size={14} aria-hidden="true" />
            {tr("转移所有权", "Transfer")}
          </button>
        </div>
        <button
          type="button"
          className="danger-button full"
          disabled={busy || localBusy || !localConfirmed}
          onClick={unbind}
        >
          <Link2 size={14} aria-hidden="true" />
          {tr("解绑设备", "Unbind device")}
        </button>
        {localMessage && <p className="profile-audit">{localizeMessage(localMessage)}</p>}
      </Drawer>

      {/* 右侧抽屉：本机管理授权列表与新建 */}
      <Drawer
        open={grantsDrawerOpen}
        title={tr("本机管理授权", "Local management grants")}
        icon={<KeyRound size={16} aria-hidden="true" />}
        close={() => setGrantsDrawerOpen(false)}
      >
        <div className="local-governance-section-head">
          <span className="hint" style={{ margin: 0 }}>
            {tr(
              "用于本机多账户协作的限时限次管理授权。",
              "Scoped local grants for multi-account administration.",
            )}
          </span>
          <button
            type="button"
            className="primary local-governance-btn"
            disabled={!claimed || accounts.length < 2 || !onGrant}
            onClick={() => {
              setGrantsDrawerOpen(false);
              onGrant?.();
            }}
          >
            {tr("新建", "New")}
          </button>
        </div>
        <section className="grant-list">
          {grants.length ? (
            grants.map((g) => {
              const tipParts = [
                g.requires_local_confirmation
                  ? tr("每次使用需本机确认", "Local confirmation required")
                  : tr("无需额外本机确认", "No extra confirmation"),
              ];
              if (g.starts_at && new Date(g.starts_at) > new Date()) {
                tipParts.push(
                  `${tr("计划于", "Scheduled to start")} ${formatDate(g.starts_at)}`,
                );
              }
              if (g.expires_at) {
                tipParts.push(
                  `${tr("到期", "Expires")} ${formatDate(g.expires_at)} · ${
                    g.max_uses === null
                      ? tr(`${g.uses} 次已用`, `${g.uses} uses`)
                      : tr(`${g.uses} / ${g.max_uses} 次已用`, `${g.uses} / ${g.max_uses} uses`)
                  }`,
                );
              }
              return (
                <div className="grant-row local-grant-row" key={g.id}>
                  <KeyRound size={15} aria-hidden="true" />
                  <div>
                    <div className="setting-label-with-tip">
                      <strong>
                        {shortId(g.id)} · {g.revoked ? tr("已撤销", "Revoked") : tr("有效", "Active")}
                      </strong>
                      <HelpTip text={tipParts.join(" · ")} />
                    </div>
                    <small>
                      {g.capabilities.map((c) => capabilityLabel(c)).join(" · ") ||
                        tr("无能力", "No scope")}
                    </small>
                  </div>
                  {!g.revoked && onRevoke && (
                    <button
                      type="button"
                      className="danger-button local-governance-btn"
                      disabled={busy}
                      onClick={() => onRevoke(g)}
                    >
                      {tr("撤销", "Revoke")}
                    </button>
                  )}
                </div>
              );
            })
          ) : (
            <Empty
              icon={<LockKeyhole size={16} aria-hidden="true" />}
              text={
                claimed
                  ? tr("暂无本机管理授权", "No local management grants")
                  : tr("登录并同步本机后可创建管理授权", "Sign in and sync this device first")
              }
            />
          )}
        </section>
      </Drawer>
    </div>
  );
}
