import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Tag } from "lucide-react";
import { ModalShell } from "../components/ui";
import { localizeError, tr, useI18n } from "../i18n";

export type DeviceRemarksMap = Record<string, string>;
export const DEVICE_REMARKS_CHANGED = "aixnn-device-remarks-changed-local";
const REMARKS_STORAGE_KEY = "aixnn.device.remarks";

/** 通过 __TAURI_INTERNALS__ 判断原生运行时，避免单测仅 mock invoke 时缺少 isTauri/event 导致崩溃。 */
export const hasTauriInternals = () =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

let cachedRemarks: DeviceRemarksMap = {};
let initialized = false;
const listeners = new Set<(next: DeviceRemarksMap) => void>();

function readLocalRemarks(): DeviceRemarksMap {
  if (typeof localStorage === "undefined") return {};
  try {
    const raw = localStorage.getItem(REMARKS_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const out: DeviceRemarksMap = {};
    for (const [key, value] of Object.entries(parsed)) {
      if (typeof key === "string" && typeof value === "string" && value.trim()) {
        out[key] = value.trim();
      }
    }
    return out;
  } catch {
    return {};
  }
}

function writeLocalRemarks(map: DeviceRemarksMap) {
  if (typeof localStorage === "undefined") return;
  try {
    localStorage.setItem(REMARKS_STORAGE_KEY, JSON.stringify(map));
  } catch {
    // 忽略无可用 localStorage 的沙箱环境。
  }
}

function publishRemarks(next: DeviceRemarksMap) {
  cachedRemarks = next;
  initialized = true;
  for (const listener of listeners) listener(next);
}

/** 仅在测试重置或显式切换作用域时同步刷新内存缓存。 */
export function resetDeviceRemarksCache() {
  cachedRemarks = {};
  initialized = false;
}

export function getDeviceRemark(deviceId: string, remarks: DeviceRemarksMap): string {
  return remarks[deviceId]?.trim() ?? "";
}

/** 优先展示用户为设备设置的全局备注，未设置时回退到设备原名或设备 ID。 */
export function resolveDeviceLabel(
  deviceId: string,
  remarks: DeviceRemarksMap,
  fallbackName?: string | null,
): string {
  const remark = getDeviceRemark(deviceId, remarks);
  if (remark) return remark;
  const fallback = fallbackName?.trim();
  return fallback || deviceId;
}

export async function loadDeviceRemarks(): Promise<DeviceRemarksMap> {
  const next = hasTauriInternals()
    ? await invoke<DeviceRemarksMap>("list_device_remarks")
    : readLocalRemarks();
  publishRemarks(next);
  return next;
}

export async function saveDeviceRemark(deviceId: string, remark: string): Promise<DeviceRemarksMap> {
  const normalized = remark.trim().slice(0, 80);
  if (hasTauriInternals()) {
    const next = await invoke<DeviceRemarksMap>("set_device_remark", {
      deviceId,
      remark: normalized,
    });
    publishRemarks(next);
    return next;
  }
  const current = { ...readLocalRemarks() };
  if (normalized) current[deviceId] = normalized;
  else delete current[deviceId];
  writeLocalRemarks(current);
  publishRemarks(current);
  if (typeof window !== "undefined" && typeof window.dispatchEvent === "function") {
    window.dispatchEvent(new CustomEvent(DEVICE_REMARKS_CHANGED, { detail: current }));
  }
  return current;
}

/**
 * 订阅全局设备备注映射：所有页面与独立/多标签远程窗口共享同一份实时备注状态。
 */
export function useDeviceRemarks() {
  const [remarks, setRemarks] = useState<DeviceRemarksMap>(() =>
    initialized ? cachedRemarks : readLocalRemarks(),
  );

  useEffect(() => {
    listeners.add(setRemarks);
    if (!initialized) {
      void loadDeviceRemarks().catch(() => {});
    } else {
      setRemarks(cachedRemarks);
    }

    const onLocalChange = (event: Event) => {
      const custom = event as CustomEvent<DeviceRemarksMap>;
      if (custom.detail && typeof custom.detail === "object") {
        publishRemarks(custom.detail);
      } else {
        publishRemarks(readLocalRemarks());
      }
    };
    const onStorage = (event: StorageEvent) => {
      if (event.key === REMARKS_STORAGE_KEY || event.key === null) {
        publishRemarks(readLocalRemarks());
      }
    };
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      window.addEventListener(DEVICE_REMARKS_CHANGED, onLocalChange);
      window.addEventListener("storage", onStorage);
    }

    let disposed = false;
    let unlistenTauri: (() => void) | undefined;
    if (hasTauriInternals()) {
      void import("@tauri-apps/api/event")
        .then(({ listen }) =>
          listen<DeviceRemarksMap>("aixnn-device-remarks-changed", ({ payload }) => {
            if (!disposed && payload && typeof payload === "object") {
              publishRemarks(payload);
            }
          }),
        )
        .then((stop) => {
          if (disposed) stop();
          else unlistenTauri = stop;
        })
        .catch(() => {});
    }

    return () => {
      disposed = true;
      listeners.delete(setRemarks);
      unlistenTauri?.();
      if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
        window.removeEventListener(DEVICE_REMARKS_CHANGED, onLocalChange);
        window.removeEventListener("storage", onStorage);
      }
    };
  }, []);

  return {
    remarks,
    saveRemark: saveDeviceRemark,
    getRemark: (deviceId: string) => getDeviceRemark(deviceId, remarks),
    formatLabel: (deviceId: string, fallbackName?: string | null) =>
      resolveDeviceLabel(deviceId, remarks, fallbackName),
  };
}

/** 统一设备备注编辑弹窗，支持跨所有设备入口（我的设备、最近连接、共享、附近设备、远程控制标签栏）复用。 */
export function DeviceRemarkModal({
  deviceId,
  deviceName,
  currentRemark,
  onSave,
  onClose,
}: {
  deviceId: string;
  deviceName?: string;
  currentRemark: string;
  onSave: (remark: string) => Promise<void>;
  onClose: () => void;
}) {
  useI18n();
  const [value, setValue] = useState(currentRemark);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const original = deviceName?.trim();

  const submit = async (nextValue: string) => {
    setBusy(true);
    setError("");
    try {
      await onSave(nextValue.trim());
      onClose();
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusy(false);
    }
  };

  return (
    <ModalShell
      title={tr("设备备注", "Device remark")}
      icon={<Tag />}
      className="device-remark-modal"
      closeDisabled={busy}
      close={() => {
        if (!busy) onClose();
      }}
    >
      <div className="device-dialog-context">
        <div className="device-dialog-identity">
          <strong>{original && original !== deviceId ? original : deviceId}</strong>
          <code>{deviceId}</code>
        </div>
      </div>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void submit(value);
        }}
      >
        <label className="form-label">
          {tr("备注名称（留空则清除备注）", "Remark name (leave blank to clear)")}
          <input
            autoFocus
            value={value}
            maxLength={80}
            disabled={busy}
            placeholder={tr(
              "例如：公司主机、测试机、家里的 Mac…",
              "e.g. Office PC, Test server, Home Mac…",
            )}
            aria-label={tr("设备备注", "Device remark")}
            onChange={(event) => setValue(event.target.value)}
          />
        </label>
        {error && (
          <p className="connection-error" role="alert">
            {error}
          </p>
        )}
        <div className="modal-actions">
          {currentRemark && (
            <button
              type="button"
              className="outline"
              disabled={busy}
              onClick={() => void submit("")}
            >
              {tr("清除备注", "Clear remark")}
            </button>
          )}
          <button type="button" className="outline" disabled={busy} onClick={onClose}>
            {tr("取消", "Cancel")}
          </button>
          <button type="submit" className="primary" disabled={busy}>
            {tr("保存", "Save")}
          </button>
        </div>
      </form>
    </ModalShell>
  );
}
