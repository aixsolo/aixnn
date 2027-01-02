import { useEffect, useId, useRef, useState } from "react";

type Node = {
  id: string; name: string; address: string; installed: boolean;
  ip?: string | null; port?: number | null;
  enabled: boolean; online: boolean; devices: number;
  latency_ms?: number | null;
  environment?: { os: string; release: string; arch: string } | null;
  orca_endpoint?: string | null;
  cloudflare_tls?: boolean;
  hostname?: string | null;
  public_port?: number | null;
};

export type OrcaLinkItem = {
  id: string;
  relay_node_id?: string | null;
  relay_name: string;
  endpoint: string;
  personal: boolean;
  label?: string | null;
  created_at: string;
  expires_at?: string | null;
  revoked_at?: string | null;
  active: boolean;
  bridge_running?: boolean;
};

export type RelayAction = "status" | "create" | "update" | "disable" | "enable" | "remove" | "reissue" | "change_port";
export type RelayRequest = (
  action: RelayAction,
  id?: string,
  input?: { name?: string; ip?: string; port?: number } | { change_port: number },
) => Promise<unknown>;

function parseNodeIpPort(node: Node | null | undefined): { ip: string; port: string } {
  if (!node) return { ip: "", port: "8443" };
  if (typeof node.port === "number" && node.port > 0) {
    return { ip: node.ip ?? "", port: String(node.port) };
  }
  const idx = node.address.lastIndexOf(":");
  if (idx === -1) return { ip: "", port: "8443" };
  const host = node.address.slice(0, idx);
  const port = node.address.slice(idx + 1) || "8443";
  return { ip: host === "pending" ? "" : host, port };
}

export function PersonalRelay({ request, tr, web = false, createOrca, listOrcaLinks, revokeOrcaLink }: {
  request: RelayRequest;
  tr: (zh: string, en: string) => string;
  web?: boolean;
  createOrca?: (port: number, certificate: string, nodeId: string) => Promise<string>;
  listOrcaLinks?: () => Promise<OrcaLinkItem[]>;
  revokeOrcaLink?: (id: string) => Promise<void>;
}) {
  const [node, setNode] = useState<Node | null>();
  const [view, setView] = useState<"install" | "details" | "edit" | "remove" | "orca" | null>(null);
  const [name, setName] = useState("");
  const [port, setPort] = useState("8443");
  const [ip, setIp] = useState("");
  const [command, setCommand] = useState("");
  const [orcaLink, setOrcaLink] = useState("");
  const [orcaLinks, setOrcaLinks] = useState<OrcaLinkItem[]>([]);
  const [linksLoading, setLinksLoading] = useState(false);
  const [certificate, setCertificate] = useState("");
  const [busy, setBusy] = useState(false);
  const [refreshFailed, setRefreshFailed] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [copied, setCopied] = useState(false);
  const dialog = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const requestRef = useRef(request);
  requestRef.current = request;
  const mutation = useRef(false);
  const revision = useRef(0);
  const button = web ? "dash-btn sm" : "outline";
  const primary = web ? "dash-btn primary sm" : "primary";

  const trimmedIp = ip.trim();
  const validPort = /^[1-9]\d{0,4}$/.test(port) && Number(port) <= 65535;
  const ipOctets = trimmedIp.split(".");
  // IPv4 is optional during editing so newly created nodes can stay auto-detected on enroll.
  const validIp = !trimmedIp || (ipOctets.length === 4 &&
    ipOctets.every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) < 256));
  const validEdit = validPort && validIp && name.trim().length > 0;

  const installed = node?.installed === true;
  const { ip: currentIp, port: relayPort } = parseNodeIpPort(node);
  const displayIp = currentIp || tr("安装时自动识别", "Auto-detected on install");
  const displayAddress = currentIp ? `${currentIp}:${relayPort}` : `${tr("待自动识别", "Auto-detect")}:${relayPort}`;
  const orcaEndpoint = node && (node.orca_endpoint || `wss://urelay-${node.id}.tun.aixnn.com:${relayPort}/ws/orca`);
  const trustedTls = node?.cloudflare_tls === true;

  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    async function poll() {
      const epoch = revision.current;
      if (!mutation.current) {
        try {
          const current = await requestRef.current("status") as Node | null;
          if (alive && epoch === revision.current) {
            setNode(current);
            setRefreshFailed(false);
            if (!current || current.installed) setCommand("");
          }
        } catch {
          if (alive && epoch === revision.current) setRefreshFailed(true);
        }
      }
      if (alive) timer = setTimeout(poll, node && !node.installed ? 3000 : 15000);
    }
    void poll();
    return () => { alive = false; clearTimeout(timer); };
  }, [node?.installed]);

  const open = view !== null;
  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    if (open && !element.open) element.showModal();
    if (!open && element.open) element.close();
  }, [open]);

  useEffect(() => {
    if (!command) return;
    const timer = setTimeout(() => setCommand(""), 600000);
    return () => clearTimeout(timer);
  }, [command]);

  async function refreshLinks() {
    if (!listOrcaLinks) return;
    setLinksLoading(true);
    try {
      setOrcaLinks(await listOrcaLinks());
    } catch {
      setError(tr("无法读取已签发的 Orca 链接。", "Could not load issued Orca links."));
    } finally {
      setLinksLoading(false);
    }
  }

  function show(next: typeof view) {
    setError("");
    setNotice("");
    setCopied(false);
    setView(next);
    if (next === "edit" && node) {
      const parsed = parseNodeIpPort(node);
      setName(node.name);
      setIp(parsed.ip);
      setPort(parsed.port);
    }
    if (next === "orca") void refreshLinks();
  }

  async function run(action: RelayAction) {
    if (mutation.current) return;
    mutation.current = true;
    revision.current++;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      if (action !== "status") {
        let input: { name?: string; ip?: string; port?: number } | { change_port: number } | undefined;
        if (action === "create") {
          // Zero-form creation: let the backend assign default name, port 8443, and pending IP.
          input = {};
        } else if (action === "update") {
          input = {
            name: name.trim(),
            port: Number(port),
            ...(trimmedIp ? { ip: trimmedIp } : {}),
          };
        } else if (action === "change_port") {
          input = { change_port: Number(port) };
        }
        const result = await request(action, action === "create" ? undefined : node?.id, input) as { id: string; code?: string };
        if (action === "remove") {
          setNode(null);
          setCommand("");
          show(null);
        } else if (result.code && /^[\w-]{43}$/.test(result.code) && /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(result.id)) {
          setCommand(`curl -fsSL https://aixnn.com/install.sh | bash -s -- --personal-relay ${result.id}.${result.code}`);
          show("install");
        } else if (action === "update") {
          show(installed ? "details" : "install");
          setNotice(tr("节点配置已更新。", "Relay settings updated."));
        }
      }
      const current = await request("status") as Node | null;
      setNode(current);
      setRefreshFailed(false);
      if (current?.installed || !current) setCommand("");
    } catch {
      setError(tr("操作失败，请检查登录、邮箱验证及节点配置后重试。", "Check your sign-in, email verification and node configuration, then try again."));
    } finally {
      mutation.current = false;
      setBusy(false);
    }
  }

  async function copy(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setNotice(tr("已复制到剪贴板。", "Copied to clipboard."));
    } catch {
      setError(tr("复制失败，请手动复制。", "Could not copy. Select and copy the text manually."));
    }
  }

  async function prepareOrca() {
    if (!createOrca || !node) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const certArg = trustedTls ? "" : certificate.trim();
      setOrcaLink(await createOrca(Number(port), certArg, node.id));
      setNotice(tr("已签发永久 Orca 链接，可随时手动吊销。", "Issued a permanent Orca link. You can revoke it anytime."));
      await refreshLinks();
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function revokeLink(id: string) {
    if (!revokeOrcaLink) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await revokeOrcaLink(id);
      setNotice(tr("已吊销该 Orca 链接。", "Orca link revoked."));
      await refreshLinks();
    } catch {
      setError(tr("吊销失败，请重试。", "Failed to revoke link. Please try again."));
    } finally {
      setBusy(false);
    }
  }

  const status = node && (!node.enabled ? tr("已停用", "Disabled") : node.online ? tr("在线", "Online") : tr("离线", "Offline"));
  const title = view === "install" ? tr("安装转发节点", "Install relay")
    : view === "edit" ? tr("编辑节点", "Edit relay")
    : view === "remove" ? tr("移除节点", "Remove relay")
    : view === "orca" ? tr("Orca 配对与链接", "Orca pairing & links")
    : node?.name ?? tr("节点详情", "Relay details");
  const portField = (label: string, placeholder: string) => (
    <label>
      {label}
      <input
        inputMode="numeric"
        maxLength={5}
        value={port}
        placeholder={placeholder}
        onChange={e => setPort(e.target.value)}
        required
      />
    </label>
  );
  const submit = (label: string, disabled: boolean) => <button className={primary} disabled={disabled || busy}>{label}</button>;
  const action = (label: string, onClick: () => void, disabled = busy) => <button type="button" className={button} disabled={disabled} onClick={onClick}>{label}</button>;

  return <section className={`relay-card ${web ? "dash-subcard" : "general-settings"}`}>
    <div className="relay-card-header">
      <strong>{tr("个人流量转发节点", "Personal traffic relay")}</strong>
      {!installed && node !== undefined && action(
        node ? tr("查看安装命令", "View install command") : tr("创建节点", "Create node"),
        () => {
          if (node) show("install");
          else void run("create");
        },
      )}
    </div>
    {installed && node && <button type="button" className="relay-node-row" onClick={() => show("details")}>
      <span><strong>{node.name}</strong><small>{displayAddress}</small></span>
      <span>{status}<span aria-hidden="true"> ›</span></span>
    </button>}
    {!installed && <small>{node === undefined
      ? refreshFailed ? tr("无法读取节点，正在重试。", "Could not load relays. Retrying.") : tr("正在读取节点…", "Loading relays…")
      : node ? tr("等待服务器安装。安装后节点将自动出现并自动识别公网 IP。", "Waiting for server installation. Public IP and hostname are detected automatically on install.")
      : tr("点击「创建节点」直接生成一键安装命令，安装后可随时编辑名称、IP 与端口。", "Click Create node to generate a one-line install command immediately. Edit name, IP, and port anytime later.")}</small>}
    {!open && error && <p role="alert">{error}</p>}

    <dialog ref={dialog} className="relay-dialog" aria-labelledby={titleId} onCancel={event => {
      event.preventDefault();
      if (!busy) show(null);
    }}>
      <div className="relay-card-header"><h2 id={titleId}>{title}</h2>{action(tr("关闭", "Close"), () => show(null))}</div>
      {view === "install" && (installed
        ? <div className="relay-actions">{tr("节点已安装。", "Relay installed.")}{action(tr("查看节点详情", "View relay details"), () => show("details"))}</div>
        : <>
          <small>{tr("在 Linux 服务器上直接运行下方命令即可完成安装（默认端口 8443，安装时自动识别公网 IPv4 与主机名）。安装码 10 分钟内可使用一次。", "Run this command on your Linux server to install (default port 8443; public IPv4 and hostname are auto-detected on install). The code can be used once within 10 minutes.")}</small>
          {command && <code>{command}</code>}
          <div className="relay-actions">
            {command ? action(copied ? tr("已复制", "Copied") : tr("复制安装命令", "Copy install command"), () => void copy(command)) : action(tr("重新生成命令", "Regenerate command"), () => void run("reissue"), busy || !node)}
            {node && action(tr("编辑配置", "Edit settings"), () => show("edit"))}
            {node && action(tr("取消安装", "Cancel installation"), () => show("remove"))}
          </div>
        </>)}
      {view === "details" && node && <>
        <dl>
          <dt>{tr("状态", "Status")}</dt><dd>{status}</dd>
          <dt>{tr("公网 IP", "Public IP")}</dt><dd>{displayIp}</dd>
          <dt>{tr("转发端口", "Relay port")}</dt><dd>{relayPort}</dd>
          <dt>{tr("TLS 证书", "TLS certificate")}</dt>
          <dd>{trustedTls
            ? tr("Cloudflare 受信任证书（无需自签）", "Cloudflare trusted TLS (no self-signed cert)")
            : tr("自签名证书（需手动信任或启用 Cloudflare DNS）", "Self-signed certificate (manual trust or enable Cloudflare DNS)")}</dd>
          <dt>{tr("延迟（平台至节点）", "Latency (platform to relay)")}</dt><dd>{node.online && node.latency_ms != null ? `${node.latency_ms} ms` : "—"}</dd>
          <dt>{tr("环境", "Environment")}</dt><dd>{node.environment ? [node.environment.os, node.environment.release, node.environment.arch].join(" ") : "Linux · systemd"}</dd>
          <dt>{tr("使用中的设备", "Devices using relay")}</dt><dd>{node.devices}</dd>
          <dt>{tr("Orca 中继节点", "Orca relay endpoint")}</dt><dd><code>{orcaEndpoint}</code></dd>
        </dl>
        <div className="relay-actions">
          {(createOrca || listOrcaLinks) && action(tr("Orca 配对与链接", "Orca pairing & links"), () => { setPort("6768"); setCertificate(""); setOrcaLink(""); show("orca"); }, busy || (!!createOrca && (!node.enabled || !node.online)))}
          {action(tr("编辑节点", "Edit node"), () => show("edit"))}
          {action(node.enabled ? tr("停用", "Disable") : tr("启用", "Enable"), () => void run(node.enabled ? "disable" : "enable"))}
          {action(tr("移除", "Remove"), () => show("remove"))}
        </div>
      </>}
      {view === "edit" && node && <form onSubmit={e => { e.preventDefault(); if (validEdit) void run("update"); }}>
        <label>{tr("节点名称", "Node name")}<input maxLength={24} value={name} placeholder={tr("例如：东京节点", "e.g. Tokyo Relay")} onChange={e => setName(e.target.value)} required /></label>
        <label>{tr("服务器公网 IPv4（选填）", "Server public IPv4 (optional)")}<input maxLength={15} value={ip} placeholder={tr("留空则安装时自动识别，如 203.0.113.10", "Leave blank to auto-detect, e.g. 203.0.113.10")} onChange={e => setIp(e.target.value)} /></label>
        {portField(tr("转发端口（UDP 与 TCP）", "Relay port (UDP and TCP)"), tr("默认 8443", "Default 8443"))}
        <small>{tr("仅修改名称立即生效；修改 IP 会自动更新 Cloudflare DNS；修改端口会生成新安装命令并需重新执行。", "Name updates apply immediately. Changing IP refreshes Cloudflare DNS. Changing port regenerates the install command.")}</small>
        <div className="relay-actions">{submit(tr("保存配置", "Save settings"), !validEdit)}{action(tr("返回", "Back"), () => show(installed ? "details" : "install"))}</div>
      </form>}
      {view === "remove" && <>
        <p>{tr("移除后，节点凭据和转发分配将失效，已签发的 Orca 链接将被吊销。", "Removing the relay revokes its credentials, assignments, and issued Orca links.")}</p>
        {installed && <code>{"sudo systemctl disable --now aixnn-personal-relay.timer aixnn-personal-relay.service"}</code>}
        <div className="relay-actions">{action(tr("确认移除", "Confirm removal"), () => void run("remove"))}{action(tr("返回", "Back"), () => show(installed ? "details" : "install"))}</div>
      </>}
      {view === "orca" && <>
        {createOrca && <form onSubmit={e => { e.preventDefault(); if (validPort) void prepareOrca(); }}>
          {portField(tr("本机 Orca 端口", "Local Orca port"), tr("默认 6768", "Default 6768"))}
          {!trustedTls && <label>{tr("中继公钥证书路径", "Relay public certificate path")}<input value={certificate} onChange={e => setCertificate(e.target.value)} placeholder={tr("例如：/path/to/relay.crt", "e.g. /path/to/relay.crt")} /></label>}
          <small>{trustedTls
            ? tr("使用 Cloudflare 受信任证书，无需自签证书。签发链接默认永久有效，可随时手动吊销。在官方 Orca 的直接配对中填写生成的 WSS 地址，再将 Orca 链接或二维码分享给手机。", "Uses Cloudflare trusted TLS with no self-signed cert needed. Issued links never expire by default and can be revoked manually anytime. Paste the generated WSS address into official Orca direct pairing, then share the Orca link or QR code.")
            : tr("在官方 Orca 的直接配对中添加生成的 WSS 地址，再将 Orca 配对链接或二维码分享给手机。主机须保持 AIxNN 和 Orca 运行。", "Add the generated WSS address in official Orca direct pairing, then share the Orca link or QR code. Keep AIxNN and Orca running on the host.")}</small>
          {orcaLink && <code>{orcaLink}</code>}
          <div className="relay-actions">{submit(tr("生成永久 WSS 地址", "Generate permanent WSS link"), !validPort)}
            {orcaLink && action(copied ? tr("已复制", "Copied") : tr("复制 WSS 地址", "Copy WSS address"), () => void copy(orcaLink))}
            {action(tr("返回", "Back"), () => show("details"))}
          </div>
        </form>}
        {!createOrca && <div className="relay-actions">{action(tr("返回", "Back"), () => show("details"))}</div>}
        {listOrcaLinks && <div className="relay-links-section">
          <div className="relay-card-header">
            <strong>{tr("已签发的 Orca 链接", "Issued Orca links")}</strong>
            {action(tr("刷新", "Refresh"), () => void refreshLinks(), busy || linksLoading)}
          </div>
          {linksLoading && <small role="status">{tr("正在读取链接…", "Loading links…")}</small>}
          {!linksLoading && orcaLinks.length === 0 && <small>{tr("暂无已签发的 Orca 链接。", "No issued Orca links yet.")}</small>}
          {orcaLinks.length > 0 && <div className="relay-links-list">
            {orcaLinks.map(item => <div key={item.id} className="relay-link-item">
              <div className="relay-link-meta">
                <div className="relay-link-head">
                  <code>{item.id.slice(0, 8)}</code>
                  <span className={`relay-badge ${item.active ? "ok" : "muted"}`}>
                    {item.active ? tr("生效中", "Active") : tr("已吊销", "Revoked")}
                  </span>
                  {item.bridge_running && <span className="relay-badge ok">{tr("本机桥接中", "Bridge active")}</span>}
                </div>
                <small>{item.endpoint}</small>
                <small>{item.expires_at ? `${tr("到期", "Expires")}: ${item.expires_at}` : tr("永久有效", "Never expires")}</small>
              </div>
              {item.active && revokeOrcaLink && action(tr("吊销", "Revoke"), () => void revokeLink(item.id))}
            </div>)}
          </div>}
        </div>}
      </>}
      {busy && <small role="status">{tr("处理中…", "Working…")}</small>}
      {notice && <small role="status">{notice}</small>}
      {error && <p role="alert">{error}</p>}
    </dialog>
  </section>;
}
