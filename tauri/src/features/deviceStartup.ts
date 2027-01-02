import { invoke, isTauri } from "@tauri-apps/api/core";
import { useEffect, useRef, useState } from "react";
import { isMobilePlatform } from "./platform";

type StartupResult = "locked" | "unavailable" | "account_ready" | "ready";
export type DeviceStartup = "checking" | "unlocking" | StartupResult;

export function useDeviceStartup() {
  const [phase, setPhase] = useState<DeviceStartup>(() =>
    isTauri() && typeof navigator !== "undefined" && !isMobilePlatform()
      && /Macintosh|MacIntel/i.test(navigator.userAgent + navigator.platform)
      ? "checking" : "ready");
  const [restored, setRestored] = useState(false);
  const pending = useRef<Promise<boolean> | null>(null);
  const ready = phase === "ready";
  const start = (interactive: boolean): Promise<boolean> => {
    if (ready) return Promise.resolve(true);
    if (pending.current) return pending.current;
    if (interactive) setPhase("unlocking");
    const task = invoke<StartupResult>("start_local_device", { interactive })
      .then(result => {
        if (result === "account_ready") setRestored(true);
        setPhase(result);
        return result === "ready";
      }, () => { setPhase("unavailable"); return false; })
      .finally(() => { pending.current = null; });
    pending.current = task;
    return task;
  };
  // Only at mount. Focus, account refresh and online events must not retry a denied prompt.
  useEffect(() => { if (!ready) void start(false); }, []);
  return { phase, ready, accountReady: ready || restored, unlock: () => start(true) };
}
