import { useCallback, useEffect, useState, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { messages, type Locale } from "./i18n";
import { type ThemePreference, usePreferences } from "./preferences";
import "./styles.css";
import bundledAndroid from "./android-release.json";
import { AccountRecovery } from "./AccountRecovery";
import {
  ComicPanelArt,
  FeatureTabArt,
  HeroHolePunchScene,
  MiniSpiderMascot,
  SPIDER_LOGO_DATA_URI,
  type FeatureTabKind,
} from "./cartoon/Illustrations";

type IconName =
  | "arrow"
  | "check"
  | "copy"
  | "languages"
  | "lock"
  | "network"
  | "shield"
  | "spark"
  | "terminal"
  | "menu"
  | "close"
  | "sun"
  | "moon"
  | "system";
type Page = "home" | "download" | "privacy" | "terms";
type Copy = (typeof messages)[Locale];
type ToastItem = { id: number; kind: "ok" | "error"; text: string };

type ReleaseStatus = "published" | "unpublished";
type VerificationStatus = "verified" | "unverified" | "unavailable";
type ReleasePlatform = "macos" | "windows" | "linux";

type DownloadPackage = {
  version: string;
  platform: ReleasePlatform;
  architecture: "x86_64" | "aarch64";
  url: string;
  sizeBytes: number;
  sha256: string;
  updaterPayloadUrl?: string | null;
  updaterSignatureUrl: string | null;
  publishedAt: string;
  knownLimitations: string[];
  codeSigning: VerificationStatus;
  notarization: VerificationStatus;
  status: ReleaseStatus;
};

type ReleaseManifest = {
  schemaVersion: 1;
  channel: "stable";
  generatedAt: string;
  releases: DownloadPackage[];
};

const MANIFEST_URL = "/releases/stable.json";
const AIXNN_ORIGIN = "https://aixnn.com";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasOnlyKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(value).every(key => keys.includes(key));
}

// 严格校验下载及更新链接必须指向官方 aixnn.com 域名且无 userinfo/query/hash 注入。
function isAixnnUrl(value: unknown, allowedPrefixes: string[]): value is string {
  if (typeof value !== "string") return false;
  try {
    const url = new URL(value);
    return !url.username && !url.password && url.origin === AIXNN_ORIGIN && allowedPrefixes.some(prefix => url.pathname.startsWith(prefix)) && !url.search && !url.hash;
  } catch {
    return false;
  }
}

function isVerificationStatus(value: unknown): value is VerificationStatus {
  return value === "verified" || value === "unverified" || value === "unavailable";
}

function isDateTime(value: unknown): value is string {
  return typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value) && !Number.isNaN(Date.parse(value));
}

function isDownloadPackage(value: unknown): value is DownloadPackage {
  if (!isRecord(value) || !hasOnlyKeys(value, ["version", "platform", "architecture", "url", "sizeBytes", "sha256", "updaterPayloadUrl", "updaterSignatureUrl", "publishedAt", "knownLimitations", "codeSigning", "notarization", "status"])) return false;
  const knownLimitations = value.knownLimitations;
  const updaterPayloadUrl = value.updaterPayloadUrl;
  const updaterSignatureUrl = value.updaterSignatureUrl;
  return typeof value.version === "string" && /^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$/.test(value.version)
    && (value.platform === "macos" || value.platform === "windows" || value.platform === "linux")
    && (value.architecture === "x86_64" || value.architecture === "aarch64")
    && isAixnnUrl(value.url, ["/downloads/"]) && !value.url.includes("/downloads/updater/")
    && typeof value.sizeBytes === "number" && Number.isSafeInteger(value.sizeBytes) && value.sizeBytes > 0
    && typeof value.sha256 === "string" && /^[a-f0-9]{64}$/.test(value.sha256)
    && (updaterPayloadUrl === undefined || updaterPayloadUrl === null || isAixnnUrl(updaterPayloadUrl, ["/downloads/updater/"]))
    && (updaterSignatureUrl === null || isAixnnUrl(updaterSignatureUrl, ["/downloads/updater/"]))
    && ((updaterPayloadUrl === undefined || updaterPayloadUrl === null) === (updaterSignatureUrl === null))
    && isDateTime(value.publishedAt)
    && Array.isArray(knownLimitations) && knownLimitations.every(item => typeof item === "string" && item.length > 0 && item.length <= 500)
    && isVerificationStatus(value.codeSigning) && isVerificationStatus(value.notarization)
    && (value.status === "published" || value.status === "unpublished");
}

function parseReleaseManifest(value: unknown): ReleaseManifest | null {
  if (!isRecord(value) || !hasOnlyKeys(value, ["schemaVersion", "channel", "generatedAt", "releases"]) || value.schemaVersion !== 1 || value.channel !== "stable" || !isDateTime(value.generatedAt) || !Array.isArray(value.releases) || !value.releases.every(isDownloadPackage)) return null;
  return { schemaVersion: 1, channel: "stable", generatedAt: value.generatedAt, releases: value.releases };
}

function compareNumericIdentifiers(left: string, right: string): number {
  const normalizedLeft = left.replace(/^0+(?=\d)/, "");
  const normalizedRight = right.replace(/^0+(?=\d)/, "");
  return normalizedLeft.length === normalizedRight.length
    ? (normalizedLeft < normalizedRight ? -1 : normalizedLeft > normalizedRight ? 1 : 0)
    : normalizedLeft.length - normalizedRight.length;
}

function compareSemVer(left: string, right: string): number {
  const parse = (value: string) => {
    const version = value.split("+")[0];
    const dash = version.indexOf("-");
    const core = dash < 0 ? version : version.slice(0, dash);
    return {
      core: core.split("."),
      prerelease: dash < 0 ? [] : version.slice(dash + 1).split("."),
      hasPrerelease: dash >= 0
    };
  };
  const a = parse(left);
  const b = parse(right);
  for (let index = 0; index < 3; index += 1) {
    const difference = compareNumericIdentifiers(a.core[index], b.core[index]);
    if (difference !== 0) return difference;
  }
  if (a.hasPrerelease !== b.hasPrerelease) return a.hasPrerelease ? -1 : 1;
  for (let index = 0; index < Math.min(a.prerelease.length, b.prerelease.length); index += 1) {
    const leftId = a.prerelease[index];
    const rightId = b.prerelease[index];
    const leftNumeric = /^\d+$/.test(leftId);
    const rightNumeric = /^\d+$/.test(rightId);
    const difference = leftNumeric && rightNumeric
      ? compareNumericIdentifiers(leftId, rightId)
      : leftNumeric !== rightNumeric ? (leftNumeric ? -1 : 1) : (leftId < rightId ? -1 : leftId > rightId ? 1 : 0);
    if (difference !== 0) return difference;
  }
  if (a.prerelease.length !== b.prerelease.length) return a.prerelease.length - b.prerelease.length;
  return 0;
}

function latestPackagesPerPlatform(releases: DownloadPackage[]): DownloadPackage[] {
  const latestVersion = new Map<ReleasePlatform, string>();
  for (const release of releases) {
    const current = latestVersion.get(release.platform);
    if (current === undefined || compareSemVer(release.version, current) > 0) {
      latestVersion.set(release.platform, release.version);
    }
  }
  return releases.filter(release => compareSemVer(release.version, latestVersion.get(release.platform)!) === 0);
}

function downloadPagePackages(releases: DownloadPackage[]): DownloadPackage[] {
  const latest = latestPackagesPerPlatform(releases.filter(download =>
    download.status === "published" && (download.platform === "macos" || download.architecture === "x86_64"),
  ));
  const platformPriority: Record<ReleasePlatform, number> = { macos: 0, windows: 1, linux: 2 };
  const architecturePriority = (download: DownloadPackage) =>
    download.architecture === "aarch64" ? 0 : 1;
  return latest.sort((left, right) =>
    platformPriority[left.platform] - platformPriority[right.platform]
    || (left.platform === "macos" && right.platform === "macos"
      ? architecturePriority(left) - architecturePriority(right)
      : 0),
  );
}

function packageLabel(content: Copy["download"], download: DownloadPackage): string {
  if (download.platform === "macos") {
    return download.architecture === "aarch64" ? content.macosArm64 : content.macosX64;
  }
  return download.platform === "windows" ? content.windows : download.url.endsWith(".deb") ? content.linuxDeb : content.linux;
}

function linuxDebFilename(download: DownloadPackage): string | null {
  if (download.platform !== "linux" || download.architecture !== "x86_64" || download.status !== "published") return null;
  const pathname = new URL(download.url).pathname;
  const filename = pathname.startsWith("/downloads/") ? pathname.slice("/downloads/".length) : "";
  // 同版本重新打包时，架构前可以带 Git 短提交号。安装命令保留实际下载文件名。
  const canonical = filename.replace(/_[a-f0-9]{7,12}_(amd64|x86_64)\.deb$/, "_$1.deb");
  return (
    canonical === `AixNN_${download.version}_amd64.deb`
    || canonical === `AixNN_${download.version}_x86_64.deb`
    || canonical === `aixnn_${download.version}_amd64.deb`
    || canonical === `aixnn_${download.version}_x86_64.deb`
  ) ? filename : null;
}

function linuxInstallCommand(download: DownloadPackage): string | null {
  const filename = linuxDebFilename(download);
  if (!filename) return null;
  return `curl -fL '${download.url.replace(/'/g, "'\"'\"'")}' -o ${filename} &&\necho '${download.sha256}  ${filename}' | sha256sum --check &&\nsudo apt install ./${filename} &&\naixnn`;
}

// 为各桌面端发布包提取安全文件名，供生成跨平台单行 CLI 安装及校验命令使用。
function packageFilename(download: DownloadPackage): string | null {
  if (download.status !== "published" || !isAixnnUrl(download.url, ["/downloads/"])) return null;
  const pathname = new URL(download.url).pathname;
  const filename = pathname.startsWith("/downloads/") ? pathname.slice("/downloads/".length) : "";
  // 同时接受历史 `aixnn_` 与品牌更名后的 `AixNN_` 安装包前缀，避免下载页过滤掉新旧任一版本
  return /^(?:AixNN|aixnn)_[0-9A-Za-z._-]+\.(?:dmg|exe|deb|AppImage)$/.test(filename) ? filename : null;
}

// 生成优先面向终端的一键安装命令（macOS curl+hdiutil、Windows PowerShell、Linux apt）。
function packageCliInstallCommand(download: DownloadPackage): string | null {
  if (download.platform === "linux") return linuxInstallCommand(download);
  const filename = packageFilename(download);
  if (!filename) return null;
  if (download.platform === "macos") {
    return `curl -fL '${download.url.replace(/'/g, "'\"'\"'")}' -o ${filename} && echo '${download.sha256}  ${filename}' | shasum -a 256 -c - && hdiutil attach ${filename}`;
  }
  if (download.platform === "windows") {
    return `& { $ErrorActionPreference='Stop'; $file=Join-Path $env:TEMP '${filename}'; Invoke-WebRequest -UseBasicParsing -Uri '${download.url.replace(/'/g, "''")}' -OutFile $file; if ((Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash -ne '${download.sha256}') { throw 'SHA256 mismatch' }; Start-Process -FilePath $file }`;
  }
  return null;
}

// 生成可直接粘贴给 Claude Code / Codex / Cursor 等 AI Agent 的安装与使用指引。
// 显式包含安装命令、无交互设备码授权方式及常用 JSON/SSH/文件子命令，避免 Agent 盲猜参数。
function buildCliAgentPrompt(
  content: Pick<
    Copy["download"],
    | "cliCommand"
    | "agentPromptHeader"
    | "agentPromptInstallStep"
    | "agentPromptAuthNote"
    | "agentPromptUsageStep"
    | "agentPromptCommands"
  >,
): string {
  return [
    content.agentPromptHeader,
    "",
    content.agentPromptInstallStep,
    "```bash",
    content.cliCommand,
    "```",
    "",
    content.agentPromptAuthNote,
    "",
    content.agentPromptUsageStep,
    "```bash",
    ...content.agentPromptCommands,
    "```",
  ].join("\n");
}

function downloadLabel(content: Copy["download"], download: DownloadPackage): string {
  if (download.platform === "macos") {
    return download.architecture === "aarch64" ? content.downloadMacosArm64 : content.downloadMacosX64;
  }
  return download.platform === "windows" ? content.downloadWindows : content.downloadLinux;
}

function statusLabel(content: Copy["download"], status: VerificationStatus): string {
  return status === "verified" ? content.statusVerified : status === "unverified" ? content.statusUnverified : content.statusUnavailable;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

type ExtraPackage = typeof bundledAndroid;

function isExtraPackage(value: unknown, kind: "android" | "cli"): value is ExtraPackage {
  if (!isRecord(value) || typeof value.version !== "string" || !/^\d+\.\d+\.\d+$/.test(value.version)) return false;
  const filename = kind === "android" ? `AixNN_${value.version}_arm64.apk` : `AixNN-v${value.version}-cli-linux-x64.tar.gz`;
  return value.url === `/downloads/${filename}` && typeof value.sha256 === "string" && /^[a-f0-9]{64}$/.test(value.sha256)
    && typeof value.sizeBytes === "number" && Number.isSafeInteger(value.sizeBytes) && value.sizeBytes > 0;
}

function useExtraPackages() {
  const [packages, setPackages] = useState<{androidRelease: ExtraPackage; cli?: ExtraPackage}>({ androidRelease: bundledAndroid });
  useEffect(() => {
    const controller = new AbortController();
    fetch("/releases/github.json", { signal: controller.signal, cache: "no-store" })
      .then(response => response.ok ? response.json() : null)
      .then(data => {
        if (!isRecord(data)) return;
        setPackages({
          androidRelease: isExtraPackage(data.android, "android") && compareSemVer(data.android.version, bundledAndroid.version) >= 0
            ? data.android : bundledAndroid,
          cli: isExtraPackage(data.cli, "cli") ? data.cli : undefined,
        });
      })
      .catch(() => { /* Keep the bundled APK if the mirror is unavailable. */ });
    return () => controller.abort();
  }, []);
  return packages;
}

function useReleaseManifest() {
  const [state, setState] = useState<{ loading: boolean; manifest: ReleaseManifest | null; error: boolean }>({ loading: true, manifest: null, error: false });
  useEffect(() => {
    const controller = new AbortController();
    fetch(MANIFEST_URL, { headers: { accept: "application/json" }, signal: controller.signal, cache: "no-store" })
      .then(response => response.ok ? response.json() as Promise<unknown> : Promise.reject(new Error(`Manifest request failed: ${response.status}`)))
      .then(payload => {
        const manifest = parseReleaseManifest(payload);
        setState(manifest ? { loading: false, manifest, error: false } : { loading: false, manifest: null, error: true });
      })
      .catch(error => { if (error.name !== "AbortError") setState({ loading: false, manifest: null, error: true }); });
    return () => controller.abort();
  }, []);
  return state;
}

function Icon({ name, size = 18 }: { name: IconName; size?: number }) {
  const common = { width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.5, strokeLinecap: "round" as const, strokeLinejoin: "round" as const, "aria-hidden": true };
  const paths: Record<IconName, ReactNode> = {
    arrow: <><path d="M5 12h13" /><path d="m13 6 6 6-6 6" /></>,
    check: <path d="m5 12 4 4L19 6" />,
    copy: <><rect x="9" y="9" width="11" height="11" rx="2" /><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" /></>,
    languages: <><path d="m5 8 6 6" /><path d="m4 14 6-6 2-3" /><path d="M2 5h12" /><path d="M7 2h1" /><path d="m22 22-5-10-5 10" /><path d="M14 18h6" /></>,
    lock: <><rect x="4" y="10" width="16" height="10" rx="2" /><path d="M8 10V7a4 4 0 0 1 8 0v3" /></>,
    network: <><circle cx="12" cy="5" r="2.5" /><circle cx="5" cy="18" r="2.5" /><circle cx="19" cy="18" r="2.5" /><path d="m10.5 7-4 8.5M13.5 7l4 8.5M7.5 18h9" /></>,
    shield: <><path d="M12 3 19 6v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3Z" /><path d="m9 12 2 2 4-4" /></>,
    spark: <path d="m12 3-1.5 6.5L4 11l6.5 1.5L12 19l1.5-6.5L20 11l-6.5-1.5L12 3Z" />,
    terminal: <><path d="m5 7 5 5-5 5" /><path d="M13 17h6" /></>,
    menu: <><path d="M4 6h16M4 12h16M4 18h16" /></>,
    close: <><path d="m6 6 12 12M18 6 6 18" /></>,
    sun: <><circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" /></>,
    moon: <path d="M20.5 14.2A8.5 8.5 0 0 1 9.8 3.5 8.5 8.5 0 1 0 20.5 14.2Z" />,
    system: <><rect x="3" y="4" width="18" height="13" rx="2" /><path d="M8 21h8M12 17v4" /></>
  };
  return <svg {...common}>{paths[name]}</svg>;
}

/** 全局 Sonner 风格消息提示栈，确保所有复制/校验操作均有可感知 UI 反馈。 */
function ToastStack({ toasts }: { toasts: ToastItem[] }) {
  if (toasts.length === 0) return null;
  return (
    <div className="site-toast-stack" aria-live="polite" aria-atomic="true">
      {toasts.map(item => (
        <div key={item.id} className={`site-toast ${item.kind}`} role="status">
          <Icon name={item.kind === "ok" ? "check" : "close"} size={16} />
          <span>{item.text}</span>
        </div>
      ))}
    </div>
  );
}

/** 通用滑出抽屉容器：支持 Escape 键与蒙层点击关闭，内嵌 shadcn 风格标签页。 */
function SiteDrawer({
  open,
  title,
  closeLabel,
  onClose,
  children,
}: {
  open: boolean;
  title: string;
  closeLabel: string;
  onClose: () => void;
  children: ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div
      className="site-drawer-backdrop"
      onClick={event => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <aside className="site-drawer" role="dialog" aria-modal="true" aria-label={title}>
        <div className="site-drawer-head">
          <div className="site-drawer-brand">
            <MiniSpiderMascot mood="guard" />
            <div>
              <h2>{title}</h2>
            </div>
          </div>
          <button type="button" className="drawer-close-btn" onClick={onClose} aria-label={closeLabel}>
            <Icon name="close" size={18} />
          </button>
        </div>
        <div className="site-drawer-body">{children}</div>
      </aside>
    </div>
  );
}

function Logo({ t }: { t: Copy }) {
  return (
    <a className="brand" href="/" aria-label={t.common.home}>
      {/* 直接内嵌统一 Aix 蓝青黑洞漩涡 WebP 数据 URI，零延迟渲染且避开 CDN 旧缓存 */}
      <img src={SPIDER_LOGO_DATA_URI} className="brand-spider-logo" alt="" />
      <span className="brand-text">
        <strong>{t.common.brand}</strong>
        <small className="brand-badge">{t.common.tagline}</small>
      </span>
    </a>
  );
}

// 单图标轻量化开关：分别以一枚太阳/月亮按钮和一枚双语图标按钮完成明暗主题与中英文直切，替代繁琐按钮组。
function Preferences({
  t,
  locale,
  chooseLocale,
  resolvedTheme,
  chooseTheme,
}: {
  t: Copy;
  locale: Locale;
  chooseLocale: (locale: Locale) => void;
  resolvedTheme: "light" | "dark";
  chooseTheme: (theme: ThemePreference) => void;
}) {
  const nextTheme = resolvedTheme === "dark" ? "light" : "dark";
  const themeLabel = resolvedTheme === "dark" ? t.common.switchToLight : t.common.switchToDark;
  const nextLocale: Locale = locale === "zh-CN" ? "en" : "zh-CN";
  return (
    <div className="preferences">
      <button
        className="icon-toggle-btn theme-toggle-btn"
        type="button"
        aria-pressed={resolvedTheme === "dark"}
        aria-label={themeLabel}
        title={themeLabel}
        onClick={() => chooseTheme(nextTheme)}
      >
        <Icon name={resolvedTheme === "dark" ? "sun" : "moon"} size={16} />
      </button>
      <button
        className="icon-toggle-btn language-toggle-btn"
        type="button"
        aria-label={t.common.switchLanguage}
        title={t.common.switchLanguage}
        onClick={() => chooseLocale(nextLocale)}
      >
        <Icon name="languages" size={16} />
      </button>
    </div>
  );
}

function GitHubLink({ header = false }: { header?: boolean }) {
  const [stars, setStars] = useState<number | null>(null);
  useEffect(() => {
    if (!header) return;
    const controller = new AbortController();
    fetch("/releases/repo.json", { signal: controller.signal, cache: "no-cache" })
      .then(response => response.ok ? response.json() : null)
      .then(data => {
        if (Number.isSafeInteger(data?.stars) && data.stars >= 0) setStars(data.stars);
      })
      .catch(() => { /* The repository link works without statistics. */ });
    return () => controller.abort();
  }, [header]);
  return (
    <a
      className={header ? "github-button" : undefined}
      href="https://github.com/aixsolo/aixnn"
      target="_blank"
      rel="noopener noreferrer"
      aria-label={stars === null ? "GitHub · aixsolo/aixnn" : `GitHub · aixsolo/aixnn · ${stars} stars`}
      title="GitHub · aixsolo/aixnn"
    >
      <svg aria-hidden="true" width="18" height="18" viewBox="0 0 16 16" fill="currentColor">
        <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82A7.65 7.65 0 0 1 8 3.86c.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
      </svg>
      GitHub
      {stars !== null && <span className="github-stars"><span aria-hidden="true">★</span> {stars.toLocaleString()}</span>}
    </a>
  );
}

function Header({ t, locale, chooseLocale, resolvedTheme, chooseTheme }: { t: Copy; locale: Locale; chooseLocale: (locale: Locale) => void; resolvedTheme: "light" | "dark"; chooseTheme: (theme: ThemePreference) => void }) {
  const [open, setOpen] = useState(false);
  const closeMenu = () => setOpen(false);
  return (
    <header className="site-header">
      <div className="container header-inner">
        <Logo t={t} />
        <nav id="site-nav" className={open ? "site-nav open" : "site-nav"} aria-label={t.common.learnMore}>
          <a href="/#features" onClick={closeMenu}>{t.nav.features}</a>
          <a href="/#faq" onClick={closeMenu}>{t.nav.questions}</a>
          <a href="/download/" onClick={closeMenu} aria-current={location.pathname.startsWith("/download") ? "page" : undefined}>{t.common.download}</a>
          <a href="/dashboard/" onClick={closeMenu}>{t.nav.dashboard}</a>
        </nav>
        <div className="header-controls">
          <Preferences t={t} locale={locale} chooseLocale={chooseLocale} resolvedTheme={resolvedTheme} chooseTheme={chooseTheme} />
          <button className="menu-button" type="button" aria-expanded={open} aria-controls="site-nav" onClick={() => setOpen(!open)}>
            <Icon name={open ? "close" : "menu"} size={18} />
            <span className="sr-only">{open ? t.common.menuClose : t.common.menuOpen}</span>
          </button>
          <GitHubLink header />
        </div>
      </div>
    </header>
  );
}

function SectionIntro({ eyebrow, title, copy }: { eyebrow: string; title: string; copy: string }) {
  return (
    <div className="section-intro">
      <p className="eyebrow">{eyebrow}</p>
      <h2>{title}</h2>
      <p className="section-copy">{copy}</p>
    </div>
  );
}

function Hero({
  t,
  onOpenArchitecture,
  onCopyCommand,
}: {
  t: Copy;
  onOpenArchitecture: () => void;
  onCopyCommand: (text: string) => void;
}) {
  const content = t.home.hero;
  return (
    <section className="hero container">
      <div className="hero-copy">
        <p className="eyebrow hero-pill-badge">
          <Icon name="spark" size={14} />
          <span>{content.eyebrow}</span>
        </p>
        <h1>
          {content.titleStart}
          <br />
          <em>{content.titleEmphasis}</em>
        </h1>
        <p className="hero-lede">{content.copy}</p>
        <div className="hero-actions">
          <a className="button button-primary" href="/download/">
            {content.primary} <Icon name="arrow" size={17} />
          </a>
          <button className="button button-quiet" type="button" onClick={onOpenArchitecture}>
            {content.secondary} <Icon name="shield" size={17} />
          </button>
        </div>
        {/* 首页紧凑型一键 CLI 安装条，方便开发者与 AI Agent 无需跳转即可复制 */}
        <div className="hero-cli-strip" aria-label={content.quickCliLabel}>
          <span className="hero-cli-label">{content.quickCliLabel}</span>
          <CliCommandBar
            command={content.quickCliCmd}
            copyLabel={t.common.copy}
            copiedLabel={t.common.copied}
            onCopy={onCopyCommand}
            compact
          />
        </div>
        <ul className="hero-pills" aria-label={t.common.learnMore}>
          {content.pills.map(pill => (
            <li key={pill}>
              <Icon name="check" size={14} />
              <span>{pill}</span>
            </li>
          ))}
        </ul>
      </div>
      <HeroHolePunchScene
        centerLabel={content.visualCenter}
        aiNodeTitle={content.visualAiTitle}
        aiNodeSub={content.visualAiSub}
        cloudNodeTitle={content.visualCloudTitle}
        cloudNodeSub={content.visualCloudSub}
        desktopNodeTitle={content.visualDesktopTitle}
        desktopNodeSub={content.visualDesktopSub}
        natBadge={content.visualNatBadge}
        caption={content.visualCaption}
        ariaLabel={content.visualLabel}
      />
    </section>
  );
}

/** 三格漫画故事区：用直觉化的卡通画面讲清穿墙打洞、全网 AI 互联与零信任开关。 */
function HolePunchStory({ t }: { t: Copy }) {
  const content = t.home.story;
  const panels = [
    { kind: "wall" as const, tag: content.wallTag, title: content.wallTitle, copy: content.wallCopy },
    { kind: "mesh" as const, tag: content.meshTag, title: content.meshTitle, copy: content.meshCopy },
    { kind: "shield" as const, tag: content.shieldTag, title: content.shieldTitle, copy: content.shieldCopy },
  ];
  return (
    <section className="section section-comic" id="story">
      <div className="container">
        <SectionIntro eyebrow={content.eyebrow} title={content.title} copy={content.copy} />
        <div className="comic-grid">
          {panels.map(panel => (
            <article className="comic-card" key={panel.kind}>
              <div className="comic-art-frame">
                <ComicPanelArt kind={panel.kind} />
              </div>
              <span className="comic-tag">{panel.tag}</span>
              <h3>{panel.title}</h3>
              <p>{panel.copy}</p>
            </article>
          ))}
        </div>
      </div>
    </section>
  );
}

/** 交互式功能介绍区（shadcn Tabs 布局）：覆盖 AI 任意打洞、全能远程工具、零信任边界、CLI/无头节点。 */
function FeaturesShowcase({ t, onCopyCommand }: { t: Copy; onCopyCommand: (text: string) => void }) {
  const content = t.home.features;
  const [activeTab, setActiveTab] = useState<FeatureTabKind>("ai");
  const tabOrder: FeatureTabKind[] = ["ai", "remote", "security", "cli"];
  const current = content.tabs[activeTab];

  return (
    <section className="section container" id="features">
      <SectionIntro eyebrow={content.eyebrow} title={content.title} copy={content.copy} />
      <div className="shadcn-tabs" role="tablist" aria-label={content.eyebrow}>
        {tabOrder.map(tabKey => (
          <button
            key={tabKey}
            type="button"
            role="tab"
            aria-selected={activeTab === tabKey}
            className={activeTab === tabKey ? "shadcn-tab active" : "shadcn-tab"}
            onClick={() => setActiveTab(tabKey)}
          >
            {content.tabs[tabKey].label}
          </button>
        ))}
      </div>

      <div className="feature-stage-panel" role="tabpanel">
        <div className="feature-stage-header">
          <div className="feature-stage-copy">
            <span className="cartoon-pill">{current.badge}</span>
            <h3>{current.headline}</h3>
            <p>{current.summary}</p>
          </div>
          <div className="feature-stage-art">
            <FeatureTabArt tab={activeTab} />
          </div>
        </div>

        <div className="feature-grid">
          {current.cards.map((card, index) => (
            <article className="feature-card" key={card.title}>
              <div className="feature-icon">
                <Icon name={index === 0 ? "network" : index === 1 ? "terminal" : "shield"} size={20} />
              </div>
              <h4>{card.title}</h4>
              <p>{card.copy}</p>
            </article>
          ))}
        </div>

        <div className="feature-command-bar">
          <div className="feature-command-meta">
            <span>{current.commandLabel}</span>
            <code>{current.command}</code>
          </div>
          <button type="button" className="button button-quiet copy-chip-btn" onClick={() => onCopyCommand(current.command)}>
            <Icon name="copy" size={15} />
            <span>{t.common.copy}</span>
          </button>
        </div>
      </div>
    </section>
  );
}

function Security({ t, onOpenArchitecture }: { t: Copy; onOpenArchitecture: () => void }) {
  const content = t.home.security;
  const items = [
    { icon: "shield" as IconName, title: content.scopeTitle, copy: content.scopeCopy },
    { icon: "lock" as IconName, title: content.confirmationTitle, copy: content.confirmationCopy },
    { icon: "network" as IconName, title: content.separationTitle, copy: content.separationCopy },
  ];
  return (
    <section className="section section-security" id="security">
      <div className="container">
        <SectionIntro eyebrow={content.eyebrow} title={content.title} copy={content.copy} />
        <div className="feature-grid">
          {items.map(item => (
            <article className="feature-card" key={item.title}>
              <div className="feature-icon"><Icon name={item.icon} size={20} /></div>
              <h3>{item.title}</h3>
              <p>{item.copy}</p>
            </article>
          ))}
        </div>
        <div className="security-callout">
          <div className="security-callout-copy">
            <Icon name="spark" size={20} />
            <p><strong>{content.calloutTitle}</strong>{" "}{content.calloutCopy}</p>
          </div>
          <button type="button" className="button button-primary" onClick={onOpenArchitecture}>
            {content.openDrawerBtn} <Icon name="arrow" size={16} />
          </button>
        </div>
      </div>
    </section>
  );
}

function Path({ t }: { t: Copy }) {
  const content = t.home.path;
  const steps = [
    { title: content.stepOneTitle, copy: content.stepOneCopy },
    { title: content.stepTwoTitle, copy: content.stepTwoCopy },
    { title: content.stepThreeTitle, copy: content.stepThreeCopy },
  ];
  return (
    <section className="section container path">
      <SectionIntro eyebrow={content.eyebrow} title={content.title} copy={content.copy} />
      <ol className="path-grid">
        {steps.map((step, index) => (
          <li className="path-step" key={step.title}>
            <span>0{index + 1}</span>
            <h3>{step.title}</h3>
            <p>{step.copy}</p>
          </li>
        ))}
      </ol>
    </section>
  );
}

function FAQ({ t }: { t: Copy }) {
  const content = t.home.faq;
  const questions = [
    { q: content.firstQ, a: content.firstA },
    { q: content.secondQ, a: content.secondA },
    { q: content.thirdQ, a: content.thirdA },
    { q: content.fourthQ, a: content.fourthA },
  ];
  return (
    <section className="section container faq" id="faq">
      <SectionIntro eyebrow={content.eyebrow} title={content.title} copy={content.copy} />
      <div className="faq-list">
        {questions.map(item => (
          <details key={item.q}>
            <summary>{item.q}<span aria-hidden="true">+</span></summary>
            <p>{item.a}</p>
          </details>
        ))}
      </div>
    </section>
  );
}

function FinalCtaBanner({ t, onOpenArchitecture }: { t: Copy; onOpenArchitecture: () => void }) {
  const content = t.home.cta;
  return (
    <section className="section container final-cta-wrap">
      <div className="final-cta-card">
        <div className="final-cta-body">
          <MiniSpiderMascot mood="happy" />
          <div>
            <p className="eyebrow">{content.eyebrow}</p>
            <h2>{content.title}</h2>
            <p>{content.copy}</p>
          </div>
        </div>
        <div className="hero-actions">
          <a className="button button-primary" href="/download/">{content.primary} <Icon name="arrow" size={16} /></a>
          <button type="button" className="button button-quiet" onClick={onOpenArchitecture}>{content.secondary}</button>
        </div>
      </div>
    </section>
  );
}

function Footer({ t }: { t: Copy }) {
  return (
    <footer className="site-footer">
      <div className="container footer-grid">
        <div>
          <Logo t={t} />
          <p>{t.footer.description}</p>
          <div className="footer-social">
            <GitHubLink />
            <a href="https://discord.gg/AMDPKXAGw" target="_blank" rel="noopener noreferrer">
              <svg aria-hidden="true" width="19" height="19" viewBox="0 0 24 24" fill="currentColor">
                <path d="M20.317 4.37a19.79 19.79 0 0 0-4.885-1.515.074.074 0 0 0-.079.037c-.211.375-.445.865-.608 1.25a18.27 18.27 0 0 0-5.487 0 12.64 12.64 0 0 0-.617-1.25.077.077 0 0 0-.079-.037A19.74 19.74 0 0 0 3.677 4.37a.07.07 0 0 0-.032.027C.533 9.046-.32 13.58.099 18.057a.082.082 0 0 0 .031.056 19.9 19.9 0 0 0 5.993 3.03.078.078 0 0 0 .084-.028 14.3 14.3 0 0 0 1.226-1.994.076.076 0 0 0-.041-.106 13.1 13.1 0 0 1-1.872-.892.077.077 0 0 1-.008-.128c.126-.094.252-.192.372-.291a.074.074 0 0 1 .078-.01c3.927 1.793 8.18 1.793 12.061 0a.074.074 0 0 1 .079.01c.12.099.246.198.373.292a.077.077 0 0 1-.007.128 12.3 12.3 0 0 1-1.873.891.077.077 0 0 0-.042.107c.36.698.772 1.363 1.225 1.993a.076.076 0 0 0 .084.028 19.84 19.84 0 0 0 6.002-3.03.077.077 0 0 0 .032-.055c.5-5.177-.839-9.674-3.549-13.66a.061.061 0 0 0-.031-.03ZM8.02 15.33c-1.182 0-2.157-1.085-2.157-2.419s.956-2.42 2.157-2.42c1.21 0 2.176 1.096 2.157 2.42 0 1.334-.956 2.419-2.157 2.419Zm7.975 0c-1.182 0-2.157-1.085-2.157-2.419s.956-2.42 2.157-2.42c1.21 0 2.176 1.096 2.157 2.42 0 1.334-.946 2.419-2.157 2.419Z" />
              </svg>
              Discord
            </a>
          </div>
        </div>
        <div>
          <h2>{t.footer.product}</h2>
          <a href="/#story">{t.nav.story}</a>
          <a href="/#features">{t.nav.features}</a>
          <a href="/#security">{t.nav.security}</a>
          <a href="/download/">{t.common.download}</a>
          <a href="/dashboard/">{t.common.dashboard}</a>
        </div>
        <div>
          <h2>{t.footer.legal}</h2>
          <a href="/privacy/">{t.common.privacy}</a>
          <a href="/terms/">{t.common.terms}</a>
          <a href="mailto:hello@aixnn.com">{t.common.contact}</a>
        </div>
      </div>
      <div className="container footer-bottom">
        <span>{t.footer.copyright}</span>
        <span>{t.footer.statement}</span>
      </div>
    </footer>
  );
}

function Home({
  t,
  onCopyCommand,
}: {
  t: Copy;
  onCopyCommand: (text: string) => void;
}) {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerTab, setDrawerTab] = useState<"tunnel" | "matrix">("tunnel");
  const drawerCopy = t.home.drawer;

  return (
    <>
      <Hero t={t} onOpenArchitecture={() => setDrawerOpen(true)} onCopyCommand={onCopyCommand} />
      <HolePunchStory t={t} />
      <FeaturesShowcase t={t} onCopyCommand={onCopyCommand} />
      <Security t={t} onOpenArchitecture={() => setDrawerOpen(true)} />
      <Path t={t} />
      <FAQ t={t} />
      <FinalCtaBanner t={t} onOpenArchitecture={() => setDrawerOpen(true)} />

      <SiteDrawer
        open={drawerOpen}
        title={drawerCopy.title}
        closeLabel={t.common.closeDrawer}
        onClose={() => setDrawerOpen(false)}
      >
        <div className="shadcn-tabs drawer-tabs" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={drawerTab === "tunnel"}
            className={drawerTab === "tunnel" ? "shadcn-tab active" : "shadcn-tab"}
            onClick={() => setDrawerTab("tunnel")}
          >
            {drawerCopy.tabTunnel}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={drawerTab === "matrix"}
            className={drawerTab === "matrix" ? "shadcn-tab active" : "shadcn-tab"}
            onClick={() => setDrawerTab("matrix")}
          >
            {drawerCopy.tabMatrix}
          </button>
        </div>

        {drawerTab === "tunnel" ? (
          <div className="drawer-stack">
            <p className="drawer-intro">{drawerCopy.tunnelIntro}</p>
            {drawerCopy.tunnelSteps.map(item => (
              <div className="drawer-step-card" key={item.step}>
                <span className="drawer-step-num">{item.step}</span>
                <div>
                  <strong>{item.title}</strong>
                  <p>{item.desc}</p>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="drawer-stack">
            <p className="drawer-intro">{drawerCopy.matrixIntro}</p>
            <div className="drawer-matrix">
              {drawerCopy.permissions.map(permission => (
                <div className="drawer-matrix-item" key={permission.name}>
                  <strong>{permission.name}</strong>
                  <span>{permission.desc}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </SiteDrawer>
    </>
  );
}

function LegalPage({ kind, t }: { kind: "privacy" | "terms"; t: Copy }) {
  const content = t.legal[kind];
  return (
    <main className="legal-page container">
      <a className="back-link" href="/"><Icon name="arrow" size={16} />{t.common.backHome}</a>
      <div className="legal-header">
        <MiniSpiderMascot mood="guard" />
        <div>
          <p className="eyebrow">{content.eyebrow}</p>
          <h1>{content.title}</h1>
        </div>
      </div>
      <p className="legal-lede">{content.lede}</p>
      <div className="legal-content">
        <h2>{content.firstTitle}</h2>
        <p>{content.firstCopy}</p>
        <h2>{content.secondTitle}</h2>
        <p>{content.secondCopy}</p>
        <h2>{content.thirdTitle}</h2>
        <p>{content.thirdCopy}</p>
      </div>
    </main>
  );
}

/**
 * 类 Claude Code / Codex 终端指令条：突出单行命令并带一键复制与即时状态反馈。
 */
function CliCommandBar({
  command,
  prompt = "$",
  copyLabel,
  copiedLabel,
  onCopy,
  compact = false,
}: {
  command: string;
  prompt?: string;
  copyLabel: string;
  copiedLabel: string;
  onCopy: (value: string) => void;
  compact?: boolean;
}) {
  const [justCopied, setJustCopied] = useState(false);

  const handleCopy = () => {
    onCopy(command);
    setJustCopied(true);
    window.setTimeout(() => setJustCopied(false), 1800);
  };

  return (
    <div className={compact ? "cli-terminal-box compact" : "cli-terminal-box"}>
      <span className="cli-terminal-prompt" aria-hidden="true">{prompt}</span>
      <code className="cli-terminal-code">{command}</code>
      <button
        type="button"
        className={justCopied ? "cli-copy-btn copied" : "cli-copy-btn"}
        aria-label={copyLabel}
        title={copyLabel}
        onClick={handleCopy}
      >
        <Icon name={justCopied ? "check" : "copy"} size={14} />
        <span>{justCopied ? copiedLabel : copyLabel}</span>
      </button>
    </div>
  );
}

function PlatformIcon({ platform }: { platform: ReleasePlatform | "android" | "ios" }) {
  const icons = {
    windows: <path fill="#1689ed" d="M2 2h9v9H2zm11 0h9v9h-9zM2 13h9v9H2zm11 0h9v9h-9z" />,
    macos: <path d="M16.8 1c.2 2.6-1.9 5.1-4.6 5.2C12 3.9 14.1 1.3 16.8 1ZM20.7 8.4c-4 2.4-3.4 7.4.7 9-1 2.4-2.8 5.6-5 5.6-1.5 0-2.4-1-4.2-1s-2.9 1-4.2 1C5 23 1 15.8 2.4 10.9 3.3 7.6 6.2 6 8.5 6.2c1.6 0 2.8 1 3.9 1 1 0 2.7-1.2 4.6-1.1 1.5.1 2.8.8 3.7 2.3Z" />,
    android: <g fill="#24b578">
      <path d="M1 18a11 11 0 0 1 22 0Z" />
      <path d="m5 4 3 5m11-5-3 5" stroke="#24b578" strokeWidth="1.5" strokeLinecap="round" />
      <circle cx="7" cy="13" r="1.1" fill="white" /><circle cx="17" cy="13" r="1.1" fill="white" />
    </g>,
    linux: <>
      <path fill="#172335" d="M12 1c6 0 4.6 6 6.5 9.4 1 1.9 4.1 6.6 1.3 9.4C18 22 6 22 4.2 19.8c-2.8-2.8.3-7.5 1.3-9.4C7.4 7 6 1 12 1Z" />
      <g fill="white"><ellipse cx="12" cy="15" rx="5.5" ry="6"/><ellipse cx="10" cy="7" rx="1.6" ry="2"/><ellipse cx="14" cy="7" rx="1.6" ry="2"/></g>
      <g fill="#172335"><circle cx="10.5" cy="7" r=".8"/><circle cx="13.5" cy="7" r=".8"/></g>
      <path fill="#ffb422" d="m8.5 9 3.5-1.5L15.5 9 12 11ZM2 21l3-5 5 6-1 1zm20 0-3-5-5 6 1 1z"/>
    </>,
  };
  return <span className={`platform-icon ${platform}`}><svg viewBox="0 0 24 24" width="26" height="26" fill="currentColor" aria-hidden="true">{icons[platform === "ios" ? "macos" : platform]}</svg></span>;
}

function DownloadArt() {
  return (
    <svg className="download-art" viewBox="0 0 300 140" aria-hidden="true">
      <defs>
        <linearGradient id="screen" x2="1" y2="1"><stop stopColor="#0d336f"/><stop offset="1" stopColor="#0564e8"/></linearGradient>
      </defs>
      <g fill="none" stroke="currentColor" opacity=".28" transform="rotate(-13 150 70)">
        <ellipse cx="150" cy="70" rx="146" ry="44" strokeDasharray="4 5" />
        <ellipse cx="150" cy="70" rx="126" ry="37" />
      </g>
      <circle cx="31" cy="73" r="4" fill="#38bdf8"/><circle cx="268" cy="68" r="5" fill="#317ef9"/>
      <g transform="rotate(-6 150 70)">
        <rect x="72" y="20" width="151" height="95" rx="9" fill="url(#screen)" stroke="#88baff" strokeWidth="4"/>
        <path d="M55 113h185q-1 9-12 9H67q-11 0-12-9" fill="#7aaafa"/>
        <path d="M55 113h185" stroke="#d2eaff" strokeWidth="4"/>
        <image href={SPIDER_LOGO_DATA_URI} x="122" y="42" width="50" height="50"/>
      </g>
      <g transform="rotate(9 220 80)">
        <rect x="202" y="44" width="43" height="81" rx="8" fill="#1150bd" stroke="#a5d7ff" strokeWidth="3"/>
        <path d="M217 50h13m-7 20v23m-9-9 9 9 9-9m-19 16h20" stroke="white" strokeWidth="3" strokeLinecap="round" fill="none"/>
      </g>
    </svg>
  );
}

function DownloadPage({ t, pushToast }: { t: Copy; pushToast: (kind: "ok" | "error", text: string) => void }) {
  const content = t.download;
  const [agentCopied, setAgentCopied] = useState(false);
  const [rawCopied, setRawCopied] = useState(false);
  const [selected, setSelected] = useState<DownloadPackage | null>(null);
  const { loading, manifest, error } = useReleaseManifest();
  const { androidRelease, cli } = useExtraPackages();
  const publishedPackages = downloadPagePackages(manifest?.releases ?? []);

  const installCommand = selected && packageCliInstallCommand(selected);
  const agentPrompt = buildCliAgentPrompt(content);

  const copyTextWithToast = async (value: string, successMessage = t.common.copied): Promise<boolean> => {
    try {
      await navigator.clipboard.writeText(value);
      pushToast("ok", successMessage);
      return true;
    } catch {
      pushToast("error", t.common.copyError);
      return false;
    }
  };

  const handleCopyAgentPrompt = async () => {
    if (await copyTextWithToast(agentPrompt, content.copyAgentSuccess)) {
      setAgentCopied(true);
      window.setTimeout(() => setAgentCopied(false), 1800);
    }
  };

  const handleCopyRawCommand = async () => {
    if (await copyTextWithToast(content.cliCommand, content.copyRawSuccess)) {
      setRawCopied(true);
      window.setTimeout(() => setRawCopied(false), 1800);
    }
  };

  const canDownload = !loading && !error && publishedPackages.length > 0;
  const renderDownloadAction = (download: DownloadPackage, className = "button button-quiet") =>
    canDownload
      ? <a className={className} href={download.url} download>{downloadLabel(content, download)} <Icon name="arrow" size={16} /></a>
      : <button className={className} type="button" disabled>{loading ? content.manifestLoading : content.manifestError} <Icon name="arrow" size={16} /></button>;

  return (
    <main className="download-page container">
      <header className="download-header">
        <p className="eyebrow">{content.eyebrow}</p>
        <h1>{content.titleStart}<em>{content.titleEmphasis}</em></h1>
        <p className="download-subtitle">{content.copy}</p>
        <DownloadArt />
      </header>

      <section id="desktop-packages" aria-label={content.packagesTitle}>
        <div className="download-toolbar">
          <h2 className="download-options-title">{content.packagesTitle}</h2>
        </div>

        <div className="download-actions download-grid">
          {publishedPackages.map((download) => (
            <div className="download-option" key={download.url}>
              <div className="download-option-meta">
                <PlatformIcon platform={download.platform} />
                <h3>{packageLabel(content, download)}</h3>
                <span className="version-badge">v{download.version}</span>
                <span className="size-badge">{formatBytes(download.sizeBytes)}</span>
              </div>
              <div className="download-card-footer">
                {renderDownloadAction(download, "button button-primary")}
                <button type="button" className="button button-quiet" aria-haspopup="dialog"
                  onClick={() => setSelected(download)}>
                  <Icon name="terminal" size={15} /> {content.agentInstall}
                </button>
              </div>
            </div>
          ))}
          {publishedPackages.length === 0 && (
            <button className="button button-primary manifest-state-button" type="button" disabled aria-live="polite">
              {loading ? content.manifestLoading : error ? content.manifestError : content.noPackages}
            </button>
          )}
        </div>
        <p className="download-safety-note">{content.safetyCopy}</p>
      </section>

      <section id="mobile-packages" aria-labelledby="mobile-heading">
        <div className="download-toolbar">
          <h2 id="mobile-heading" className="download-options-title">{content.mobileTitle}</h2>
        </div>
        <div className="download-actions download-grid">
          <article className="download-option">
            <div className="download-option-meta">
              <PlatformIcon platform="android" />
              <h3>Android</h3>
              <span className="version-badge">v{androidRelease.version}</span>
              <span className="size-badge">{formatBytes(androidRelease.sizeBytes)}</span>
            </div>
            <p className="download-subtitle">{content.androidSupport}</p>
            <div className="download-card-footer">
              <a className="button button-primary" href={androidRelease.url} download>{content.androidDownload}</a>
            </div>
          </article>
          <article className="download-option">
            <div className="download-option-meta">
              <PlatformIcon platform="ios" />
              <h3>iOS</h3>
              <span className="size-badge">{content.iosStatus}</span>
            </div>
            <p className="download-subtitle">{content.iosInfo}</p>
          </article>
        </div>
      </section>

      {/* CLI 与 AI Agent 快速安装主卡片：一键复制含使用指引的完整提示词，或仅复制单行安装命令。 */}
      <section id="cli-quickstart" className="cli-quickstart-card" aria-label={content.cliQuickstartTitle}>
        <div className="cli-quickstart-top">
          <div className="cli-title-badges">
            <div className="download-panel-icon"><Icon name="terminal" size={18} /></div>
            <h2>{content.cliQuickstartTitle}</h2>
            <span className="cli-recommend-badge">{content.cliQuickstartBadge}</span>
          </div>
          <a className="text-link" href="/dashboard/">
            {content.openDashboard} <Icon name="arrow" size={15} />
          </a>
        </div>
        <p className="cli-quickstart-sub">{content.cliQuickstartCopy}</p>
        <div className="cli-terminal-box">
          <span className="cli-terminal-prompt" aria-hidden="true">$</span>
          <code className="cli-terminal-code">{content.cliCommand}</code>
          <div className="cli-terminal-actions">
            <button
              type="button"
              className={agentCopied ? "cli-copy-btn primary copied" : "cli-copy-btn primary"}
              onClick={() => void handleCopyAgentPrompt()}
            >
              <Icon name={agentCopied ? "check" : "copy"} size={14} />
              <span>{agentCopied ? t.common.copied : content.copyAgentPrompt}</span>
            </button>
            <button
              type="button"
              className={rawCopied ? "cli-copy-btn copied" : "cli-copy-btn"}
              onClick={() => void handleCopyRawCommand()}
            >
              <Icon name={rawCopied ? "check" : "terminal"} size={14} />
              <span>{rawCopied ? t.common.copied : content.copyRawCommand}</span>
            </button>
          </div>
        </div>
        {cli && (
          <details className="agent-prompt-details">
            <summary>{content.cliArchive}</summary>
            <div className="cli-stage-footer">
              <a className="text-link" href={cli.url} download>Linux x64 CLI v{cli.version} · tar.gz · {formatBytes(cli.sizeBytes)}</a>
              <button type="button" className="button button-quiet" onClick={() => void copyTextWithToast(cli.sha256, t.common.copied)}>
                <Icon name="copy" size={14} /> SHA-256
              </button>
            </div>
          </details>
        )}
        <details className="agent-prompt-details">
          <summary>{content.agentPromptPreviewToggle}</summary>
          <pre className="agent-prompt-preview"><code>{agentPrompt}</code></pre>
        </details>
      </section>

      {selected && (
        <SiteDrawer
          open
          title={content.agentInstall}
          closeLabel={t.common.closeDrawer}
          onClose={() => setSelected(null)}
        >
          <section className="desktop-install-card">
            <h2>{packageLabel(content, selected)} · v{selected.version}</h2>
            {installCommand ? <>
              <p>{selected.platform === "linux" ? content.linuxInstallCopy
                : selected.platform === "windows" ? content.windowsInstallCopy : content.macInstallCopy}</p>
              <pre><code>{installCommand}</code></pre>
              <button className="button button-primary" type="button"
                onClick={() => void copyTextWithToast(installCommand, content.copySuccess)}>
                <Icon name="copy" size={15} /> {content.copyInstallCommand}
              </button>
            </> : <p>{content.manualInstall}</p>}
            <details className="agent-prompt-details">
              <summary>{content.checksumLabel} · {content.codeSigningLabel}</summary>
              <pre><code>{selected.sha256}</code></pre>
              <button type="button" className="button button-quiet"
                onClick={() => void copyTextWithToast(selected.sha256, content.checksumCopied)}>
                <Icon name="copy" size={14} /> {content.copyChecksum}
              </button>
              <p>{content.codeSigningLabel} · {statusLabel(content, selected.codeSigning)}<br />
                {content.notarizationLabel} · {statusLabel(content, selected.notarization)}</p>
            </details>
            {selected.knownLimitations.length > 0 && (
              <ul>{selected.knownLimitations.map(item => <li key={item}>{item}</li>)}</ul>
            )}
          </section>
        </SiteDrawer>
      )}
    </main>
  );
}

function useMetadata(t: Copy, page: Page, resolvedTheme: "light" | "dark") {
  useEffect(() => {
    const metadata = t.metadata[page];
    document.title = metadata.title;
    const description = document.querySelector('meta[name="description"]');
    if (description) description.setAttribute("content", metadata.description);
    const themeColor = document.querySelector('meta[name="theme-color"]');
    if (themeColor) themeColor.setAttribute("content", resolvedTheme === "dark" ? "#060b14" : "#f6f9fd");
  }, [page, resolvedTheme, t]);
}

function App() {
  const preferences = usePreferences();
  const t = messages[preferences.locale];
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const pushToast = useCallback((kind: "ok" | "error", text: string) => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts(prev => [...prev, { id, kind, text }]);
    window.setTimeout(() => {
      setToasts(prev => prev.filter(item => item.id !== id));
    }, 3200);
  }, []);

  const copyCommandWithToast = useCallback((value: string) => {
    navigator.clipboard.writeText(value)
      .then(() => pushToast("ok", t.common.copied))
      .catch(() => pushToast("error", t.common.copyError));
  }, [pushToast, t.common.copied, t.common.copyError]);

  const path = window.location.pathname.replace(/\/+$/, "") || "/";
  const page: Page = path === "/download" ? "download" : path === "/privacy" ? "privacy" : path === "/terms" ? "terms" : "home";
  useMetadata(t, page, preferences.resolvedTheme);

  const content = path === "/verify" || path === "/password-reset"
    ? <AccountRecovery mode={path === "/verify" ? "verify" : "reset"} locale={preferences.locale} />
    : page === "download"
      ? <DownloadPage t={t} pushToast={pushToast} />
      : page === "privacy" || page === "terms"
        ? <LegalPage kind={page} t={t} />
        : <Home t={t} onCopyCommand={copyCommandWithToast} />;

  return (
    <>
      <Header t={t} {...preferences} />
      {content}
      <Footer t={t} />
      <ToastStack toasts={toasts} />
    </>
  );
}

// A slow first request and the one-time network retry may finish together.
const root = document.getElementById("root")!;
if (!root.hasAttribute("data-mounted")) {
  const app = createRoot(root);
  root.setAttribute("data-mounted", "");
  app.render(<App />);
}
