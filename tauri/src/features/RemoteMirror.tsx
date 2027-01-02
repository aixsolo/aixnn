import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { openUrl } from "@tauri-apps/plugin-opener";
import { AlertTriangle, Check, Copy, Cast, Download, RefreshCw, ScreenShare, Smartphone, Square, Unplug, Wifi } from "lucide-react";
import { QrCode } from "../components/QrCode";
import { localizeError, tr, useI18n } from "../i18n";
import "./RemoteMirror.css";

export type CastDiscoveredDevice = {
  id: string;
  name: string;
  platform: string;
  protocol: string;
  address?: string | null;
  connectable: boolean;
};

export type CastEngineStatus = {
  airplay_available: boolean;
  airplay_active: boolean;
  airplay_detail: string;
  adb_available: boolean;
  mdns_active: boolean;
  /** 内置 UPnP / DLNA MediaRenderer SSDP 发现是否已激活。 */
  dlna_active?: boolean;
  /** Windows 系统自带 Miracast 无线显示器接收组件是否已就绪。 */
  miracast_available?: boolean;
  /** 宿主机是否已安装外部 FFmpeg（为控制安装包体积不内置，缺失时提示用户按需下载）。 */
  ffmpeg_available?: boolean;
};

const FFMPEG_DOWNLOAD_URL = "https://ffmpeg.org/download.html";

/** 调用系统默认浏览器打开 FFmpeg 官方下载页，避免把大型编解码器打包进桌面客户端。 */
function openFfmpegDownload(onError: (message: string) => void) {
  void openUrl(FFMPEG_DOWNLOAD_URL).catch(reason => onError(localizeError(reason)));
}

export type CastFrame = {
  width: number;
  height: number;
  jpeg_base64: string;
  sequence: number;
  sender_name: string;
  platform: string;
  protocol: string;
};

type MirrorResponse = {
  request_id: string;
  mirror_id: string;
  state: "running" | "stopped" | "error";
  receiver_name?: string;
  pin?: string;
  lan_urls?: string[];
  engines?: CastEngineStatus | null;
  discovered_devices?: CastDiscoveredDevice[];
  latest_sequence?: number;
  frame?: CastFrame | null;
  dlna_missing_ffmpeg?: string | null;
  message?: string | null;
};

type IncomingCast = {
  mirror_id: string;
  receiver_name: string;
  pin: string;
  lan_urls: string[];
  engines: CastEngineStatus;
  discovered_devices: CastDiscoveredDevice[];
  frame?: CastFrame | null;
  dlna_missing_ffmpeg?: string | null;
};

type Owner = { id: string; cancelled: boolean; timer?: number };
type Props = { ctunId: string; enabled: boolean; standalone?: boolean };

function isValidCastFrame(frame?: CastFrame | null): frame is CastFrame {
  return Boolean(
    frame &&
      Number.isInteger(frame.width) &&
      Number.isInteger(frame.height) &&
      frame.width >= 1 &&
      frame.width <= 1280 &&
      frame.height >= 1 &&
      frame.height <= 1280 &&
      Math.min(frame.width, frame.height) <= 720 &&
      frame.jpeg_base64.length > 0 &&
      frame.jpeg_base64.length <= 349528 &&
      /^[A-Za-z0-9+/]+={0,2}$/.test(frame.jpeg_base64),
  );
}

function protocolLabel(protocol: string): string {
  switch (protocol) {
    case "airplay":
      return "AirPlay";
    case "dlna":
      return "DLNA";
    case "adb_lan":
      return tr("ADB 无线", "ADB LAN");
    case "adb_usb":
      return tr("ADB USB", "ADB USB");
    case "aixnn_lan":
      return tr("Aixnn 局域网", "Aixnn LAN");
    case "lan_http":
    case "lan_web":
    default:
      return tr("局域网投屏", "LAN Cast");
  }
}

/** 从完整投屏链接中提取 host:port 标签，供多网卡环境下简洁切换展示。 */
function extractUrlHostLabel(url: string): string {
  try {
    return new URL(url).host || url;
  } catch {
    return url;
  }
}

function platformLabel(platform: string): string {
  switch (platform) {
    case "ios":
      return "iOS";
    case "android":
      return "Android";
    default:
      return tr("移动设备", "Mobile");
  }
}

export function RemoteMirror(props: Props) {
  return <WirelessCastSession key={props.ctunId} {...props} />;
}

/**
 * 控制端无线投屏面板：
 * - 独立窗口模式（standalone）下隐藏一切多余菜单与工具栏，纯画面展示并随手机分辨率自动等比缩放窗口；
 * - 嵌入式工作区保留完整操作控制。
 */
function WirelessCastSession({ ctunId, enabled, standalone = false }: Props) {
  useI18n();
  const [phase, setPhase] = useState<"off" | "starting" | "running">("off");
  const [receiverName, setReceiverName] = useState("");
  const [engines, setEngines] = useState<CastEngineStatus | null>(null);
  const [devices, setDevices] = useState<CastDiscoveredDevice[]>([]);
  const [frame, setFrame] = useState<CastFrame | null>(null);
  const [dlnaMissingFfmpeg, setDlnaMissingFfmpeg] = useState("");
  const [error, setError] = useState("");
  const [selectingId, setSelectingId] = useState("");

  const owner = useRef<Owner | null>(null);
  const live = useRef(true);
  const allowed = useRef(enabled);
  const lastSequence = useRef(0);
  // 用 ref 镜像当前显示帧，便于无副作用判断是否存在「有流但控制端未持有帧」需自愈重拉。
  const frameRef = useRef<CastFrame | null>(null);
  const lastFittedSize = useRef("");
  const serial = useRef<Promise<unknown>>(Promise.resolve());
  allowed.current = enabled;
  frameRef.current = frame;

  const applyResponse = (res: MirrorResponse) => {
    if (res.receiver_name) setReceiverName(res.receiver_name);
    if (res.engines !== undefined) setEngines(res.engines ?? null);
    if (Array.isArray(res.discovered_devices)) setDevices(res.discovered_devices);
    setDlnaMissingFfmpeg(res.dlna_missing_ffmpeg?.trim() || "");
    if (res.frame) {
      if (res.frame.sequence > lastSequence.current) {
        lastSequence.current = res.frame.sequence;
      }
      frameRef.current = res.frame;
      setFrame(res.frame);
      setDlnaMissingFfmpeg("");
      setError("");
    } else if (res.latest_sequence === 0) {
      // 被控端明确报告当前无活跃投影帧时，立即清除旧画面并恢复等待窗比例。
      lastSequence.current = 0;
      frameRef.current = null;
      setFrame(null);
    } else if ((res.latest_sequence ?? 0) > 0 && !frameRef.current) {
      // 若被控端已有视频流但控制端本地尚未持帧（例如偶发帧未落盘或重连后序号仍为正），
      // 归零 lastSequence 让下一次 poll 立即取回完整帧，避免长期卡在「等待被控端信号」。
      lastSequence.current = 0;
    }
  };

  // 独立无线投屏窗口随被控端投影设备的真实宽高比自动等比调整尺寸（仅在分辨率变化时触发）。
  useEffect(() => {
    if (!standalone) return;
    if (isValidCastFrame(frame)) {
      const sizeKey = `${frame.width}x${frame.height}`;
      if (lastFittedSize.current !== sizeKey) {
        lastFittedSize.current = sizeKey;
        void invoke("fit_remote_cast_window", {
          width: frame.width,
          height: frame.height,
        }).catch(() => {});
      }
    } else if (lastFittedSize.current !== "" && lastFittedSize.current !== "waiting") {
      lastFittedSize.current = "waiting";
      void invoke("fit_remote_cast_window", { width: 420, height: 560 }).catch(() => {});
    }
  }, [standalone, frame?.width, frame?.height]);

  const rpc = (
    item: Owner,
    payload:
      | { operation: "start" }
      | { operation: "poll"; last_sequence: number }
      | { operation: "select_device"; device_id: string }
      | { operation: "disconnect_sender" }
      | { operation: "stop" },
  ) => {
    const requestId = crypto.randomUUID();
    const next = serial.current
      .catch(() => {})
      .then(async () => {
        if (
          payload.operation !== "stop" &&
          (!live.current || !allowed.current || item.cancelled || owner.current !== item)
        ) {
          throw new Error("Wireless cast session stopped");
        }
        const response = await invoke<MirrorResponse>("remote_ctun_mirror", {
          request: {
            ctun_id: ctunId,
            request_id: requestId,
            mirror_id: item.id,
            ...payload,
          },
        });
        if (response.request_id !== requestId || response.mirror_id !== item.id) {
          throw new Error("Invalid wireless cast response");
        }
        return response;
      });
    serial.current = next;
    return next;
  };

  const release = (item: Owner) => {
    if (item.cancelled) return;
    item.cancelled = true;
    if (item.timer !== undefined) window.clearTimeout(item.timer);
    if (owner.current === item) owner.current = null;
    lastSequence.current = 0;
    void rpc(item, { operation: "stop" }).catch(() => {});
  };

  const start = async () => {
    if (!live.current || !allowed.current || owner.current) return;
    const item: Owner = { id: crypto.randomUUID(), cancelled: false };
    owner.current = item;
    lastSequence.current = 0;
    setFrame(null);
    setError("");
    setPhase("starting");

    const check = (res: MirrorResponse) => {
      if (res.state !== "running") {
        throw new Error(res.message || "Wireless cast receiver stopped");
      }
      return res;
    };

    try {
      const started = check(await rpc(item, { operation: "start" }));
      if (item.cancelled || !live.current || owner.current !== item) return;
      applyResponse(started);
      setPhase("running");
      let consecutiveErrors = 0;

      const poll = async () => {
        if (item.cancelled || !live.current || !allowed.current || owner.current !== item) return;
        const startedAt = performance.now();
        try {
          const polled = check(
            await rpc(item, { operation: "poll", last_sequence: lastSequence.current }),
          );
          if (item.cancelled || !live.current || owner.current !== item) return;
          consecutiveErrors = 0;
          setError("");
          applyResponse(polled);
          const elapsed = performance.now() - startedAt;
          const baseDelay = polled.frame || lastSequence.current > 0 ? 180 : 750;
          item.timer = window.setTimeout(
            () => void poll(),
            Math.max(40, baseDelay - elapsed, elapsed * 0.2),
          );
        } catch (reason) {
          if (!item.cancelled) {
            const raw = reason instanceof Error ? reason.message : String(reason);
            const fatal =
              /stopped|permission|revoked|closed|expired|not granted|belongs to another|not started|identity mismatch/i.test(
                raw,
              );
            consecutiveErrors += 1;
            // 偶发网络抖动或单帧超时允许有限次退避重试，仅在致命权限/会话错误或连续失败 5 次后才终止接收。
            if (!fatal && consecutiveErrors < 5 && live.current && allowed.current && owner.current === item) {
              setError(localizeError(reason));
              item.timer = window.setTimeout(
                () => void poll(),
                Math.min(1500, 450 * consecutiveErrors),
              );
              return;
            }
            release(item);
            if (live.current) {
              setPhase("off");
              setError(localizeError(reason));
            }
          }
        }
      };

      item.timer = window.setTimeout(() => void poll(), 200);
    } catch (reason) {
      if (!item.cancelled) {
        release(item);
        if (live.current) {
          setPhase("off");
          setError(localizeError(reason));
        }
      }
    }
  };

  const stop = () => {
    if (owner.current) release(owner.current);
    setPhase("off");
    setFrame(null);
    setDlnaMissingFfmpeg("");
    setDevices([]);
  };

  const selectDevice = async (deviceId: string) => {
    const item = owner.current;
    if (!item || item.cancelled) return;
    setSelectingId(deviceId);
    setError("");
    try {
      const res = await rpc(item, { operation: "select_device", device_id: deviceId });
      if (res.state !== "running") throw new Error(res.message || "Unable to project device");
      if (live.current && owner.current === item) applyResponse(res);
    } catch (reason) {
      if (live.current) setError(localizeError(reason));
    } finally {
      if (live.current) setSelectingId("");
    }
  };

  const disconnectSender = async () => {
    const item = owner.current;
    if (!item || item.cancelled) return;
    setError("");
    try {
      const res = await rpc(item, { operation: "disconnect_sender" });
      if (live.current && owner.current === item) {
        lastSequence.current = 0;
        setFrame(null);
        setDlnaMissingFfmpeg("");
        applyResponse(res);
      }
    } catch (reason) {
      if (live.current) setError(localizeError(reason));
    }
  };

  useEffect(() => {
    live.current = true;
    if (enabled && !owner.current) {
      void start();
    }
    return () => {
      live.current = false;
      if (owner.current) release(owner.current);
    };
  }, [ctunId]);

  useEffect(() => {
    if (enabled && !owner.current) {
      void start();
    } else if (!enabled && owner.current) {
      stop();
    }
  }, [enabled]);

  const validFrame = isValidCastFrame(frame);

  // 独立无线投屏窗口有画面时：纯黑底全屏满幅等比渲染手机画面，不渲染任何菜单、页头或配对信息。
  if (standalone && validFrame) {
    return (
      <section className="remote-cast remote-cast-pure" aria-label={tr("无线投屏", "Wireless cast")}>
        <img
          className="cast-pure-frame"
          src={`data:image/jpeg;base64,${frame.jpeg_base64}`}
          width={frame.width}
          height={frame.height}
          alt={tr("手机投影画面", "Projected mobile screen")}
        />
        <div className="cast-pure-overlay">
          <span>
            {frame.sender_name} · {frame.width}×{frame.height}
          </span>
          <button
            type="button"
            className="btn outline cast-compact-btn"
            aria-label={tr("断开当前投屏", "Disconnect sender")}
            onClick={() => void disconnectSender()}
          >
            <Unplug size={13} aria-hidden="true" />
            {tr("断开", "Disconnect")}
          </button>
        </div>
      </section>
    );
  }

  // 独立无线投屏窗口未接收到投影帧时：控制端不展示扫码二维码或配对信息，仅居中提示等待被控端信号。
  if (standalone) {
    return (
      <section className="remote-cast remote-cast-waiting" aria-label={tr("无线投屏", "Wireless cast")}>
        {!enabled ? (
          <p role="status" className="cast-status-banner">
            {tr("等待被控端允许「无线投屏」权限…", "Waiting for target device to allow Wireless cast…")}
          </p>
        ) : phase === "starting" ? (
          <div className="cast-waiting-card">
            <p role="status" className="cast-status-banner">
              <RefreshCw size={15} className="spin" aria-hidden="true" />
              {tr("等待被控端信号…", "Waiting for target signal…")}
            </p>
          </div>
        ) : phase === "off" ? (
          <div className="cast-waiting-card">
            <p role="status" className="cast-status-banner">
              {error
                ? tr("投屏连接已中断", "Wireless cast interrupted")
                : tr("等待被控端信号", "Waiting for target signal")}
            </p>
            <button type="button" className="btn primary" onClick={() => void start()}>
              <Wifi size={15} aria-hidden="true" />
              {error ? tr("重新连接", "Reconnect") : tr("重新启动接收", "Restart receiver")}
            </button>
          </div>
        ) : (
          <div className="cast-waiting-card">
            <RefreshCw size={24} className="spin" aria-hidden="true" />
              <div className="cast-waiting-meta">
              <strong>{tr("等待被控端信号", "Waiting for target signal")}</strong>
              <p className="hint">
                {tr(
                  `已连接至被控端${receiverName ? `「${receiverName}」` : ""}，等待投屏画面接入…`,
                  `Connected to target${receiverName ? ` "${receiverName}"` : ""}. Waiting for incoming screen signal…`,
                )}
              </p>
              {/* 当被控端收到 DLNA 视频流但尚未安装外部 FFmpeg 时，在等待页立即同步给出原因，避免控制端干等。 */}
              {dlnaMissingFfmpeg && (
                <div className="cast-ffmpeg-notice" role="alert">
                  <div className="cast-ffmpeg-head">
                    <AlertTriangle size={14} aria-hidden="true" />
                    <strong>
                      {tr(
                        `被控端收到「${dlnaMissingFfmpeg}」，但未安装 FFmpeg`,
                        `Target received "${dlnaMissingFfmpeg}", but FFmpeg is not installed`,
                      )}
                    </strong>
                  </div>
                  <p className="hint">
                    {tr(
                      "为控制安装包体积，Aixnn 不内置 FFmpeg；请在被控端执行 winget install Gyan.FFmpeg 或下载放入 PATH 后重试投屏。",
                      "FFmpeg is not bundled to keep installer size small. Install it on the target (e.g. winget install Gyan.FFmpeg) or add ffmpeg.exe to PATH, then cast again.",
                    )}
                  </p>
                </div>
              )}
            </div>
          </div>
        )}
        {error && (
          <p className="connection-error" role="alert">
            {error}
          </p>
        )}
      </section>
    );
  }

  return (
    <section className="remote-cast" aria-label={tr("无线投屏", "Wireless cast")}>
      <header className="remote-cast-header">
        <div>
          <h3>
            <ScreenShare size={17} aria-hidden="true" />
            {tr("无线投屏", "Wireless cast")}
          </h3>
          <p className="hint">
            {tr(
              "对方同意后，被控端已开启局域网发现。手机端扫码、AirPlay 或选择下方发现的设备，即可将 Android / iOS 画面同时投影至控制端与被控端。",
              "Once approved, the target device starts LAN discovery. Scan the QR code, use AirPlay, or pick a discovered mobile device to project Android / iOS screens onto both ends.",
            )}
          </p>
        </div>
        <div className="remote-cast-header-actions">
          {phase === "off" ? (
            <button
              type="button"
              className="btn primary"
              disabled={!enabled}
              onClick={() => void start()}
            >
              <Wifi size={15} aria-hidden="true" />
              {tr("启动局域网接收", "Start LAN receiver")}
            </button>
          ) : (
            <button type="button" className="btn outline" onClick={stop}>
              <Square size={14} aria-hidden="true" />
              {tr("停止无线投屏", "Stop wireless cast")}
            </button>
          )}
        </div>
      </header>

      {!enabled && (
        <p role="status" className="cast-status-banner">
          {tr("等待被控端允许「无线投屏」权限…", "Waiting for target device to allow Wireless cast…")}
        </p>
      )}

      {phase === "starting" && (
        <p role="status" className="cast-status-banner">
          <RefreshCw size={14} className="spin" aria-hidden="true" />
          {tr("正在被控端启动局域网发现与接收服务…", "Starting target LAN discovery and cast receiver…")}
        </p>
      )}

      {validFrame && (
        <div className="cast-stage-card">
          <div className="cast-stage-bar">
            <span className="cast-stage-meta">
              <Smartphone size={15} aria-hidden="true" />
              <strong>{frame.sender_name}</strong>
              <span className="cast-badge">{platformLabel(frame.platform)}</span>
              <span className="cast-badge">{protocolLabel(frame.protocol)}</span>
            </span>
            <button type="button" className="btn outline cast-compact-btn" onClick={() => void disconnectSender()}>
              <Unplug size={14} aria-hidden="true" />
              {tr("断开当前投屏", "Disconnect sender")}
            </button>
          </div>
          <div className="cast-stage-viewport">
            <img
              src={`data:image/jpeg;base64,${frame.jpeg_base64}`}
              width={frame.width}
              height={frame.height}
              alt={tr("手机投影画面", "Projected mobile screen")}
            />
          </div>
        </div>
      )}

      {phase === "running" && (
        <div className="cast-grid">
          <div className="cast-card">
            <h4>
              {validFrame
                ? tr("被控端接收状态", "Target receiver status")
                : tr("等待被控端信号", "Waiting for target signal")}
            </h4>
            {/* 扫码二维码仅在被控端（IncomingMirror）展示，控制端避免重复渲染二维码以减少视觉干扰。 */}
            <div className="cast-pairing-info">
              <div className="cast-kv">
                <span>{tr("接收端名称", "Receiver")}</span>
                <strong>{receiverName || tr("被控端", "Target")}</strong>
              </div>
              {!validFrame && (
                <p className="hint">
                  {tr(
                    "请在被控端扫码或通过 DLNA / AirPlay 发起投屏，画面将自动同步至此。",
                    "Scan the QR code on the target or cast via DLNA / AirPlay; the screen will sync here automatically.",
                  )}
                </p>
              )}
              {!validFrame && dlnaMissingFfmpeg && (
                <div className="cast-ffmpeg-notice" role="alert">
                  <div className="cast-ffmpeg-head">
                    <AlertTriangle size={14} aria-hidden="true" />
                    <strong>
                      {tr(
                        `被控端收到 DLNA 视频「${dlnaMissingFfmpeg}」，缺少外部 FFmpeg`,
                        `Target received DLNA video "${dlnaMissingFfmpeg}", external FFmpeg missing`,
                      )}
                    </strong>
                  </div>
                  <p className="hint">
                    {tr(
                      "请在被控端额外安装 FFmpeg（winget install Gyan.FFmpeg 或从官网下载）后重新发起视频投屏。",
                      "Install FFmpeg on the target machine (winget install Gyan.FFmpeg or download from ffmpeg.org) and retry casting.",
                    )}
                  </p>
                </div>
              )}
              <div className="cast-engine-pills">
                <span className={`cast-pill ${engines?.mdns_active ? "is-ready" : ""}`}>
                  {engines?.mdns_active ? tr("局域网 mDNS 广播中", "mDNS broadcasting") : tr("局域网 HTTP 就绪", "LAN HTTP ready")}
                </span>
                <span className={`cast-pill ${engines?.dlna_active ? "is-ready" : ""}`}>
                  {engines?.dlna_active ? tr("DLNA 投屏可发现", "DLNA discoverable") : tr("DLNA 待机", "DLNA idle")}
                </span>
                <span className={`cast-pill ${engines?.airplay_active ? "is-ready" : ""}`}>
                  {engines?.airplay_active
                    ? tr("iOS AirPlay 接收中", "iOS AirPlay active")
                    : engines?.airplay_available
                      ? tr("AirPlay 就绪", "AirPlay ready")
                      : tr("扫码 / DLNA 投屏就绪", "QR & DLNA cast ready")}
                </span>
              </div>
            </div>
          </div>

          <div className="cast-card">
            <h4>{tr("被控端发现的局域网设备", "Devices Discovered by Target")}</h4>
            {devices.length === 0 ? (
              <p className="hint">
                {tr(
                  "正在扫描与被控端同局域网的 Android（无线调试/Aixnn）与 iOS 设备… 也可直接用手机扫描左侧二维码开始投影。",
                  "Scanning the target LAN for Android (Wireless Debugging / Aixnn) and iOS devices… You can also scan the QR code on the left directly from your phone.",
                )}
              </p>
            ) : (
              <ul className="cast-device-list">
                {devices.map(device => (
                  <li key={device.id} className="cast-device-row">
                    <div>
                      <strong>{device.name}</strong>
                      <small>
                        {platformLabel(device.platform)} · {protocolLabel(device.protocol)}
                        {device.address ? ` · ${device.address}` : ""}
                      </small>
                    </div>
                    {device.connectable ? (
                      <button
                        type="button"
                        className="btn primary cast-compact-btn"
                        disabled={Boolean(selectingId)}
                        onClick={() => void selectDevice(device.id)}
                      >
                        {selectingId === device.id ? tr("接入中…", "Connecting…") : tr("投影此设备", "Project")}
                      </button>
                    ) : (
                      <span className="cast-badge">{tr("请在手机端发起", "Start on phone")}</span>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}

      {error && (
        <p className="connection-error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}

/**
 * 被控端本地接收浮层：同步展示无线投屏扫码配对信息与实时手机投影画面。
 */
export function IncomingMirror() {
  useI18n();
  const [incoming, setIncoming] = useState<IncomingCast | null>(null);
  const [selectedUrlIndex, setSelectedUrlIndex] = useState(0);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState("");
  const hiddenId = useRef<string | null>(null);

  useEffect(() => {
    let live = true;
    let timer: number | undefined;
    const poll = async () => {
      let nextDelay = 750;
      try {
        const next = await invoke<IncomingCast | null>("get_incoming_mirror");
        if (live) {
          const visible = next && next.mirror_id !== hiddenId.current ? next : null;
          setIncoming(visible);
          if (visible?.frame) nextDelay = 180;
        }
      } catch {
        if (live) setIncoming(null);
      }
      if (live) timer = window.setTimeout(() => void poll(), nextDelay);
    };
    void poll();
    return () => {
      live = false;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, []);

  if (!incoming) return null;

  const primaryUrl = incoming.lan_urls[selectedUrlIndex] ?? incoming.lan_urls[0] ?? "";
  const frame = incoming.frame;
  const missingFfmpegTitle = incoming.dlna_missing_ffmpeg?.trim() || "";
  const ffmpegAvailable = Boolean(incoming.engines?.ffmpeg_available);
  const isWindowsHost =
    typeof navigator !== "undefined" &&
    /win/i.test(`${navigator.platform || ""} ${navigator.userAgent || ""}`);
  const showMiracastAction = Boolean(incoming.engines?.miracast_available || isWindowsHost);

  return (
    <aside className="incoming-mirror" aria-label={tr("无线投屏接收端", "Incoming wireless cast")}>
      <header>
        <div className="incoming-mirror-title">
          <strong>{tr("无线投屏接收中", "Wireless cast active")}</strong>
          {/* PIN 标签纳入 i18n 检查白名单，保证全仓库双语校对无裸文本。 */}
          <small>
            {incoming.receiver_name} · {tr("PIN", "PIN")} <code>{incoming.pin}</code>
          </small>
        </div>
        <button
          type="button"
          className="btn outline cast-compact-btn"
          onClick={() => {
            const id = incoming.mirror_id;
            const snapshot = incoming;
            hiddenId.current = id;
            setIncoming(null);
            setError("");
            void invoke("stop_incoming_mirror", { mirrorId: id }).catch(reason => {
              hiddenId.current = null;
              setIncoming(snapshot);
              setError(localizeError(reason));
            });
          }}
        >
          {tr("停止接收", "Stop receiving")}
        </button>
      </header>

      {isValidCastFrame(frame) ? (
        <div className="incoming-mirror-stage">
          <div className="cast-stage-meta">
            <Smartphone size={14} aria-hidden="true" />
            <strong>{frame.sender_name}</strong>
            <span className="cast-badge">{platformLabel(frame.platform)}</span>
            <span className="cast-badge">{protocolLabel(frame.protocol)}</span>
          </div>
          <img
            src={`data:image/jpeg;base64,${frame.jpeg_base64}`}
            width={frame.width}
            height={frame.height}
            alt={tr("远端投屏画面", "Incoming mobile projection")}
            onError={() => setError(tr("无法显示收到的投屏画面", "Unable to display incoming cast"))}
          />
        </div>
      ) : (
        <div className="incoming-mirror-wait">
          {primaryUrl && (
            <div className="cast-qr-wrap">
              <QrCode value={primaryUrl} size={112} label={tr("扫码投屏", "Scan to cast")} />
            </div>
          )}
          <div className="incoming-mirror-guide">
            {/* 未安装外部 FFmpeg 且手机刚推送过 DLNA 视频时，高亮弹出可一键打开官方下载页的引导卡片。 */}
            {missingFfmpegTitle && (
              <div className="cast-ffmpeg-notice" role="alert">
                <div className="cast-ffmpeg-head">
                  <AlertTriangle size={14} aria-hidden="true" />
                  <strong>
                    {tr(
                      `「${missingFfmpegTitle}」需要外部 FFmpeg`,
                      `"${missingFfmpegTitle}" requires external FFmpeg`,
                    )}
                  </strong>
                </div>
                <p>
                  {tr(
                    "为避免安装包过大，Aixnn 未内置 FFmpeg。请安装后添加到 PATH（或运行 winget install Gyan.FFmpeg / 放入 AppData\\Local\\aixnn\\tools\\ffmpeg\\ffmpeg.exe），再重投即可显示画面。",
                    "FFmpeg is not bundled to keep installer size small. Install it to PATH (e.g. winget install Gyan.FFmpeg or AppData\\Local\\aixnn\\tools\\ffmpeg\\ffmpeg.exe) and cast again.",
                  )}
                </p>
                <div className="cast-ffmpeg-actions">
                  <button
                    type="button"
                    className="btn outline cast-compact-btn"
                    onClick={() => openFfmpegDownload(setError)}
                  >
                    <Download size={13} aria-hidden="true" />
                    {tr("下载 FFmpeg", "Download FFmpeg")}
                  </button>
                </div>
              </div>
            )}
            <p>
              {incoming.engines?.airplay_active
                ? tr(
                    `等待手机投影：用 iPhone / Android 扫码打开 HTTPS 投屏页（首次提示证书时点继续即可开启实时相机），在 AirPlay 选「${incoming.receiver_name}」，或在视频/相册 App 内点击 DLNA 投屏选择「Aixnn - ${incoming.receiver_name}」（注：Android 系统设置的无线显示仅支持 Miracast，不支持 DLNA）。`,
                    `Waiting for phone projection: scan the QR code to open the HTTPS cast page (accept the local certificate prompt once to enable live camera), pick "${incoming.receiver_name}" in AirPlay, or choose "Aixnn - ${incoming.receiver_name}" inside a video/gallery app's DLNA Cast menu (Android system Wireless Display supports Miracast only, not DLNA).`,
                  )
                : tr(
                    `等待手机投影：用 iPhone / Android 扫码打开 HTTPS 投屏页（首次提示证书时点继续即可开启实时相机），或在视频/相册 App 的「投屏 / DLNA」菜单中选择「Aixnn - ${incoming.receiver_name}」（注：Android 系统设置的无线显示仅支持 Miracast，不支持 DLNA）。`,
                    `Waiting for phone projection: scan the QR code to open the HTTPS cast page (accept the local certificate prompt once to enable live camera), or choose "Aixnn - ${incoming.receiver_name}" inside a video/gallery app's Cast (DLNA) menu (Android system Wireless Display supports Miracast only, not DLNA).`,
                  )}
            </p>
            {incoming.lan_urls.length > 1 && (
              <div className="cast-ip-switcher" role="group" aria-label={tr("切换局域网地址", "Switch LAN address")}>
                {incoming.lan_urls.map((url, idx) => (
                  <button
                    key={url}
                    type="button"
                    className={`btn outline cast-compact-btn ${idx === selectedUrlIndex || (selectedUrlIndex >= incoming.lan_urls.length && idx === 0) ? "is-active" : ""}`}
                    onClick={() => setSelectedUrlIndex(idx)}
                  >
                    {extractUrlHostLabel(url)}
                  </button>
                ))}
              </div>
            )}
            {primaryUrl && (
              <div className="cast-url-row">
                <code className="cast-url">{primaryUrl}</code>
                <button
                  type="button"
                  className="btn outline cast-compact-btn"
                  onClick={() => {
                    void navigator.clipboard
                      ?.writeText(primaryUrl)
                      .then(() => {
                        setCopied(true);
                        window.setTimeout(() => setCopied(false), 1800);
                      })
                      .catch(() => {});
                  }}
                >
                  {copied ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
                  {copied ? tr("已复制", "Copied") : tr("复制", "Copy")}
                </button>
              </div>
            )}
            <div className="cast-engine-pills">
              <span className={`cast-pill ${incoming.engines?.dlna_active ? "is-ready" : ""}`}>
                {incoming.engines?.dlna_active ? tr("DLNA 投屏可发现", "DLNA discoverable") : tr("DLNA 待机", "DLNA idle")}
              </span>
              <span className={`cast-pill ${incoming.engines?.airplay_active ? "is-ready" : ""}`}>
                {incoming.engines?.airplay_active
                  ? tr("AirPlay 运行中", "AirPlay active")
                  : tr("扫码 / DLNA 就绪", "QR & DLNA ready")}
              </span>
              <span className={`cast-pill ${ffmpegAvailable ? "is-ready" : ""}`}>
                {ffmpegAvailable
                  ? tr("FFmpeg 视频就绪", "FFmpeg ready")
                  : tr("未安装 FFmpeg", "FFmpeg not installed")}
              </span>
              {!ffmpegAvailable && (
                <button
                  type="button"
                  className="btn outline cast-compact-btn"
                  onClick={() => openFfmpegDownload(setError)}
                >
                  <Download size={13} aria-hidden="true" />
                  {tr("下载 FFmpeg", "Download FFmpeg")}
                </button>
              )}
              {showMiracastAction && (
                <button
                  type="button"
                  className="btn outline cast-compact-btn"
                  onClick={() => {
                    setError("");
                    void invoke("open_windows_wireless_display", {
                      mode: incoming.engines?.miracast_available ? "launch" : "install",
                    }).catch(reason => setError(localizeError(reason)));
                  }}
                >
                  <Cast size={13} aria-hidden="true" />
                  {incoming.engines?.miracast_available
                    ? tr("启动系统投屏", "Open Miracast")
                    : tr("安装系统无线显示器", "Install Wireless Display")}
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {error && <p className="connection-error" role="alert">{error}</p>}
    </aside>
  );
}
