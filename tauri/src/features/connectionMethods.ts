import type { ConnectionMethods } from "../types";
export const defaultConnectionMethods: ConnectionMethods = { security_code: true, password: true, invitation: true };
export const connectionMethodOptions = [
  { kind: "security_code", mode: "security_code", zh: "安全密钥", en: "Security key" },
  { kind: "password", mode: "temporary_password", zh: "临时密码", en: "Temporary password" },
  { kind: "invitation", mode: "invitation", zh: "手动审批", en: "Manual approval" },
] as const;
export const CONNECTION_SETTINGS_CHANGED = "aixnn:connection-settings-changed";

// Ignore timer ticks during a slow read. A settings change invalidates that
// read and needs exactly one fresh result, even if several events arrive.
export function watchConnectionSettings(read: (current: () => boolean) => Promise<void>) {
  let stopped = false, busy = false, changed = false;
  const poll = async () => {
    if (stopped || busy) return;
    busy = true;
    try {
      do {
        changed = false;
        await read(() => !stopped && !changed);
      } while (changed && !stopped);
    } finally {
      busy = false;
    }
  };
  const refresh = () => { changed = true; void poll(); };
  const timer = window.setInterval(poll, 5000);
  window.addEventListener(CONNECTION_SETTINGS_CHANGED, refresh);
  void poll();
  return () => {
    stopped = true;
    window.clearInterval(timer);
    window.removeEventListener(CONNECTION_SETTINGS_CHANGED, refresh);
  };
}
