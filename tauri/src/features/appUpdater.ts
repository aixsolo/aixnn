import { useEffect, useSyncExternalStore } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { check, type Update, type DownloadEvent } from "@tauri-apps/plugin-updater";
import { relaunch } from "@tauri-apps/plugin-process";
import { isMobilePlatform } from "./platform";

export type UpdateStatus = "idle" | "checking" | "current" | "available" | "installing" | "ready" | "error" | "unsupported" | "disabled" | "unavailable";
export type UpdateInstallMode = "desktop" | "android_apk" | "external";
export type UpdateFailure = { phase: "check" | "install"; code: "disabled" | "platform" | "timeout" | "network" | "signature" | "permission" | "manifest" | "package" | "unknown"; detail: string };
export function updateFailure(error: unknown, phase: UpdateFailure["phase"]): UpdateFailure {
  const raw = error instanceof Error ? error.message : typeof error === "string" ? error : String(error);
  const message = raw.toLowerCase();
  let code: UpdateFailure["code"] = "unknown";
  if (/no endpoints|any endpoints|emptyendpoints/.test(message)) code = "disabled";
  else if (/platform.*not found|fallback platforms|unsupported.*architecture|unsupported os/.test(message)) code = "platform";
  else if (/timed out|timeout/.test(message)) code = "timeout";
  else if (/signature|minisign|public key/.test(message)) code = "signature";
  else if (/not allowed|permission|denied|authentication.*cancel/.test(message)) code = "permission";
  else if (/json|deserialize|release.*not.*found|error fetching release|semver|missing field/.test(message)) code = "manifest";
  else if (/network|dns|connect|certificate|error sending request|http|download/.test(message)) code = "network";
  else if (/archive|extract|binary format|install.*package/.test(message)) code = "package";
  const detail = raw.replace(/https?:\/\/[^\s"<>]+/g, value => {
    try { const url = new URL(value); url.username = ""; url.password = ""; url.search = ""; url.hash = ""; return url.toString(); } catch { return "[URL]"; }
  }).slice(0, 800);
  return { phase, code, detail };
}
type UpdateHandle = Pick<Update, "version" | "currentVersion" | "body" | "downloadAndInstall" | "close" | "rawJson"> & {
  installMode?: UpdateInstallMode;
  downloadUrl?: string;
  sizeBytes?: number;
  reopenInstaller?: () => Promise<void>;
};
export type UpdatePolicy = { mode: "prompt" | "auto" | "force"; install_delay_seconds: number };
export function readUpdatePolicy(raw: Record<string, unknown>): UpdatePolicy {
  const policy = raw.update_policy as Partial<UpdatePolicy> | undefined;
  if (!policy || !["prompt", "auto", "force"].includes(policy.mode ?? "") || !Number.isInteger(policy.install_delay_seconds) || Number(policy.install_delay_seconds) < 15 || Number(policy.install_delay_seconds) > 3600) return { mode: "prompt", install_delay_seconds: 60 };
  return { mode: policy.mode!, install_delay_seconds: policy.install_delay_seconds! };
}
export type UpdateState = {
  status: UpdateStatus;
  version?: string;
  currentVersion?: string;
  notes?: string;
  downloaded: number;
  total?: number;
  downloadFinished: boolean;
  dismissed: boolean;
  policy: UpdatePolicy;
  installAt?: number;
  restartFailed?: boolean;
  failure?: UpdateFailure;
  installMode?: UpdateInstallMode;
  downloadUrl?: string;
  packageSizeBytes?: number;
};
type Dependencies = { supported: () => boolean; check: () => Promise<UpdateHandle | null>; restart: () => Promise<void>; now: () => number };
const CHECK_INTERVAL = 6 * 60 * 60 * 1000;
const RETRY_INTERVAL = 15 * 60 * 1000;

// One owner keeps the native updater resource alive across navigation and dialogs.
export class AppUpdater {
  private state: UpdateState = { status: "idle", downloaded: 0, downloadFinished: false, dismissed: false, policy: { mode: "prompt", install_delay_seconds: 60 } };
  private update: UpdateHandle | null = null;
  private listeners = new Set<() => void>();
  private busy = false;
  private nextCheckAt = 0;
  constructor(private deps: Dependencies) {}
  snapshot = () => this.state;
  subscribe = (listener: () => void) => { this.listeners.add(listener); return () => { this.listeners.delete(listener); }; };
  private publish(patch: Partial<UpdateState>) {
    this.state = { ...this.state, ...patch };
    this.listeners.forEach(listener => listener());
  }
  dismiss = () => { if (this.state.policy.mode !== "force") this.publish({ dismissed: true, installAt: undefined }); };
  tick = () => {
    if (this.state.status === "available" && !this.state.dismissed && this.state.installAt !== undefined && this.deps.now() >= this.state.installAt) void this.install();
  };
  checkForUpdates = async (automatic = false) => {
    if (this.busy || this.state.status === "ready") return;
    if (automatic && this.deps.now() < this.nextCheckAt) return;
    if (!this.deps.supported()) { if (!automatic) this.publish({ status: "unsupported" }); return; }
    this.busy = true;
    const previous = this.update;
    if (!automatic || !previous) this.publish({ status: "checking", failure: undefined });
    try {
      const next = await this.deps.check();
      this.nextCheckAt = this.deps.now() + CHECK_INTERVAL;
      this.update = next;
      const policy = readUpdatePolicy(next?.rawJson ?? {});
      const sameOffer = next?.version === previous?.version && policy.mode === this.state.policy.mode;
      const dismissed = policy.mode !== "force" && sameOffer && this.state.dismissed;
      const installAt = next && policy.mode !== "prompt" && !dismissed ? sameOffer ? this.state.installAt : this.deps.now() + policy.install_delay_seconds * 1000 : undefined;
      this.publish({
        status: next ? "available" : "current",
        version: next?.version,
        currentVersion: next?.currentVersion,
        notes: next?.body,
        installMode: next?.installMode,
        downloadUrl: next?.downloadUrl,
        packageSizeBytes: next?.sizeBytes,
        downloaded: 0,
        total: undefined,
        downloadFinished: false,
        dismissed,
        policy,
        installAt,
        restartFailed: false,
        failure: undefined,
      });
      if (previous && previous !== next) await previous.close().catch(() => {});
    } catch (error) {
      const failure = updateFailure(error, "check");
      this.nextCheckAt = this.deps.now() + RETRY_INTERVAL;
      // An offline background check must not hide a previously discovered update.
      this.publish({ status: previous ? "available" : failure.code === "disabled" ? "disabled" : failure.code === "platform" ? "unavailable" : "error", failure });
    } finally { this.busy = false; }
  };
  install = async () => {
    if (this.busy || !this.update || this.state.status === "ready") return;
    this.busy = true;
    this.publish({ status: "installing", downloaded: 0, total: undefined, downloadFinished: false, failure: undefined });
    try {
      await this.update.downloadAndInstall((event: DownloadEvent) => {
        if (event.event === "Started") this.publish({ total: event.data.contentLength });
        if (event.event === "Progress") this.publish({ downloaded: this.state.downloaded + event.data.chunkLength });
        if (event.event === "Finished") this.publish({ downloadFinished: true });
      }, { timeout: 120_000 });
      this.publish({ status: "ready", installAt: undefined });
      if (this.state.policy.mode !== "prompt") {
        try { await this.deps.restart(); } catch { this.publish({ restartFailed: true }); }
      }
    } catch (error) { this.publish({ status: "error", failure: updateFailure(error, "install") }); }
    finally { this.busy = false; }
  };
  restart = async () => {
    if (this.busy || this.state.status !== "ready") return;
    this.busy = true;
    try {
      // Android APK mode re-opens the system installer for the verified APK instead of restarting.
      if (this.update?.reopenInstaller) {
        await this.update.reopenInstaller();
      } else {
        await this.deps.restart();
      }
      this.publish({ restartFailed: false });
    }
    catch { this.publish({ restartFailed: true }); }
    finally { this.busy = false; }
  };
}

const MOBILE_UPDATE_PROGRESS_EVENT = "aixnn-mobile-update-progress";
type MobileUpdateCheckResult = {
  available: boolean;
  currentVersion: string;
  version?: string | null;
  notes?: string | null;
  downloadUrl?: string | null;
  sizeBytes?: number | null;
  sha256?: string | null;
  canDirectInstall: boolean;
};

// Routes mobile update checks and downloads through Rust (WebPKI + SHA-256 verification) because
// tauri-plugin-updater is desktop-only and WebView CSP restricts direct fetch(). Mobile always uses
// empty rawJson so policy stays "prompt" and never triggers unattended installs or restarts.
async function checkMobileUpdate(): Promise<UpdateHandle | null> {
  const result = await invoke<MobileUpdateCheckResult>("check_mobile_update");
  if (!result.available || !result.version) return null;
  let cachedApkPath: string | null = null;
  const installMode: UpdateInstallMode = result.canDirectInstall ? "android_apk" : "external";
  return {
    version: result.version,
    currentVersion: result.currentVersion,
    body: result.notes ?? undefined,
    rawJson: {},
    installMode,
    downloadUrl: result.downloadUrl ?? undefined,
    sizeBytes: result.sizeBytes ?? undefined,
    downloadAndInstall: async (onEvent?: (event: DownloadEvent) => void) => {
      if (!result.canDirectInstall || !result.downloadUrl || !result.sha256 || !result.sizeBytes) {
        throw new Error("no endpoints available for direct mobile install");
      }
      const unlisten = await listen<DownloadEvent>(MOBILE_UPDATE_PROGRESS_EVENT, event => {
        onEvent?.(event.payload);
      });
      try {
        cachedApkPath = await invoke<string>("download_and_install_mobile_update", {
          url: result.downloadUrl,
          sha256: result.sha256,
          sizeBytes: result.sizeBytes,
        });
      } finally {
        unlisten();
      }
    },
    reopenInstaller: result.canDirectInstall
      ? async () => {
          if (!cachedApkPath) throw new Error("cached apk path unavailable");
          await invoke("open_mobile_update_installer", { path: cachedApkPath });
        }
      : undefined,
    close: async () => { cachedApkPath = null; },
  };
}

// Desktop uses tauri-plugin-updater (and explicit child-process cleanup before relaunch);
// mobile uses the Rust-backed official release feed checker and verified Android APK installer.
export const appUpdater = new AppUpdater({
  supported: () => isTauri(),
  check: () => (isMobilePlatform() ? checkMobileUpdate() : check({ timeout: 15_000 })),
  restart: async () => {
    await invoke("prepare_app_exit").catch(() => {});
    await relaunch();
  },
  now: Date.now,
});
export function useAppUpdater(automatic = false) {
  const state = useSyncExternalStore(appUpdater.subscribe, appUpdater.snapshot, appUpdater.snapshot);
  useEffect(() => {
    if (!automatic || !isTauri()) return;
    const poll = () => { if (document.visibilityState === "visible") void appUpdater.checkForUpdates(true); };
    const startup = window.setTimeout(poll, 8_000);
    const timer = window.setInterval(poll, 60_000);
    const installTimer = window.setInterval(appUpdater.tick, 1_000);
    window.addEventListener("online", poll);
    document.addEventListener("visibilitychange", poll);
    return () => { window.clearTimeout(startup); window.clearInterval(timer); window.clearInterval(installTimer); window.removeEventListener("online", poll); document.removeEventListener("visibilitychange", poll); };
  }, [automatic]);
  return { ...state, checkForUpdates: appUpdater.checkForUpdates, install: appUpdater.install, restart: appUpdater.restart, dismiss: appUpdater.dismiss };
}
