import type { DashboardLocale } from "./dashboard-api";

export type DashboardCopy = {
  brand: string;
  badge: string;
  homeLink: string;
  downloadLink: string;
  themeToLight: string;
  themeToDark: string;
  langSwitch: string;
  navMachines: string;
  navAccess: string;
  navVirtualLans: string;
  navAudit: string;
  addDeviceBtn: string;
  settingsBtn: string;
  signOutBtn: string;
  refreshBtn: string;
  refreshingBtn: string;
  // Login screen
  loginTitle: string;
  loginDesc: string;
  loginSloganEyebrow: string;
  loginSloganTitleStart: string;
  loginSloganTitleEmphasis: string;
  loginSloganDesc: string;
  loginSloganPoints: ReadonlyArray<{ title: string; desc: string }>;
  tabEmailCode: string;
  tabPassword: string;
  emailLabel: string;
  emailPlaceholder: string;
  passwordLabel: string;
  passwordPlaceholder: string;
  sendCodeBtn: string;
  sendingCode: string;
  resendIn: string;
  codeSentHint: string;
  emailCodeLabel: string;
  emailCodePlaceholder: string;
  signInBtn: string;
  signingIn: string;
  mfaTitle: string;
  mfaDesc: string;
  mfaLabel: string;
  mfaPlaceholder: string;
  mfaVerifyBtn: string;
  // KPIs
  kpiTotal: string;
  kpiOnline: string;
  kpiReady: string;
  kpiLans: string;
  // Machines view
  machinesHeading: string;
  machinesSub: string;
  searchPlaceholder: string;
  filterAll: string;
  filterOnline: string;
  filterOffline: string;
  filterIsolated: string;
  filterRetired: string;
  colMachine: string;
  colAddresses: string;
  colStatus: string;
  colReadiness: string;
  colLastSeen: string;
  colActions: string;
  manageBtn: string;
  sshTokenQuickBtn: string;
  copyIdBtn: string;
  copyDnsBtn: string;
  emptyMachines: string;
  emptyFiltered: string;
  statusOnline: string;
  statusOffline: string;
  statusActive: string;
  statusIsolated: string;
  statusRetired: string;
  statusUnclaimed: string;
  readinessReady: string;
  readinessPending: string;
  formHeadlessCli: string;
  formDesktop: string;
  // Device Detail Drawer
  drawerOverviewTab: string;
  drawerSshTab: string;
  drawerTempTab: string;
  drawerGrantsTab: string;
  closeLabel: string;
  detailDeviceId: string;
  detailMagicDns: string;
  detailFormFactor: string;
  detailStatus: string;
  detailReadiness: string;
  detailClaimedAt: string;
  detailLastSeen: string;
  detailScopes: string;
  quickConnectTitle: string;
  cliSshLabel: string;
  cliFilesLabel: string;
  openSshProxyLabel: string;
  lifecycleTitle: string;
  lifecycleDesc: string;
  isolateBtn: string;
  confirmIsolateBtn: string;
  unbindBtn: string;
  confirmUnbindBtn: string;
  retireBtn: string;
  confirmRetireBtn: string;
  deleteDevice: string;
  confirmDeleteDevice: string;
  // SSH Tokens tab
  createSshTokenTitle: string;
  sshLabelField: string;
  ssh30d: string;
  sshNever: string;
  sshEdit: string;
  sshSave: string;
  sshCancel: string;
  sshDelete: string;
  sshConfirmDelete: string;
  sshExpiryField: string;
  expiry1h: string;
  expiry6h: string;
  expiry24h: string;
  expiry30d: string;
  expiryPermanent: string;
  expiry7d: string;
  allowNativeSsh: string;
  allowWebSsh: string;
  createSshTokenBtn: string;
  sshCreatedTitle: string;
  sshCreatedDesc: string;
  sshGatewayRouteLabel: string;
  sshCommandLabel: string;
  clientSshCommandLabel: string;
  webSshUrlLabel: string;
  openWebSshBtn: string;
  primarySshHint: string;
  tempDeviceOnly: string;
  tokenListTitle: string;
  noSshTokens: string;
  revokeBtn: string;
  confirmRevokeBtn: string;
  revokedBadge: string;
  expiredBadge: string;
  activeBadge: string;
  // Temporary Access tab
  createTempTitle: string;
  tempKindField: string;
  kindOneTimeCode: string;
  kindPassword: string;
  kindSecurityCode: string;
  tempPurposeField: string;
  tempPurposePlaceholder: string;
  tempMaxUsesField: string;
  tempExpiryHoursField: string;
  capabilitiesField: string;
  createTempBtn: string;
  tempCreatedTitle: string;
  tempCreatedDesc: string;
  noTempAccess: string;
  usesLabel: string;
  // Grants tab & page
  createGrantTitle: string;
  subjectAccountField: string;
  subjectAccountPlaceholder: string;
  requireLocalConfirm: string;
  createGrantBtn: string;
  deviceGrantsTitle: string;
  noGrants: string;
  accessHeading: string;
  accessSub: string;
  sharedByMeTab: string;
  sharedWithMeTab: string;
  colDevice: string;
  colAccount: string;
  colCapabilities: string;
  colExpiresUses: string;
  // Virtual LANs page
  lansHeading: string;
  lansSub: string;
  createLanTitle: string;
  lanNameField: string;
  lanNamePlaceholder: string;
  lanExpiryField: string;
  createLanBtn: string;
  lanPeersLabel: string;
  tunnelConnected: string;
  tunnelDisconnected: string;
  noPeers: string;
  joinDevicePlaceholder: string;
  joinDeviceBtn: string;
  removePeerBtn: string;
  deleteLanBtn: string;
  confirmDeleteLanBtn: string;
  noLans: string;
  // Audit page
  auditHeading: string;
  auditSub: string;
  auditSearchPlaceholder: string;
  colEvent: string;
  colTargetDevice: string;
  colDetail: string;
  colOccurredAt: string;
  noAuditEvents: string;
  // Add Device Modal
  addModalTitle: string;
  addTabCli: string;
  addTabApprove: string;
  addTabSystemd: string;
  addTabDesktop: string;
  oauthApproveDesc: string;
  oauthCodeLabel: string;
  oauthCodePlaceholder: string;
  oauthLookupBtn: string;
  oauthLookingUp: string;
  oauthApproveBtn: string;
  oauthDenyBtn: string;
  oauthApprovedMsg: string;
  oauthDeniedMsg: string;
  oauthLookupErr: string;
  oauthDecisionErr: string;
  oauthClientLabel: string;
  oauthScopeLabel: string;
  addCliDesc: string;
  addCliCmd1Label: string;
  addCliCmd1: string;
  addCliCmd2Label: string;
  addCliCmd2: string;
  addCliCmd3Label: string;
  addCliCmd3: string;
  addSystemdDesc: string;
  addSystemdCmd: string;
  addDesktopDesc: string;
  openCliAuthBtn: string;
  openDownloadBtn: string;
  // Settings Modal (vertical tabs)
  settingsTitle: string;
  settingsTabAccount: string;
  settingsTabMfa: string;
  settingsTabClients: string;
  settingsTabCli: string;
  accountEmailLabel: string;
  accountIdLabel: string;
  sessionExpiresLabel: string;
  passwordConfiguredLabel: string;
  configuredYes: string;
  configuredNo: string;
  setInitialPasswordTitle: string;
  newPasswordPlaceholder: string;
  setPasswordBtn: string;
  mfaStatusLabel: string;
  mfaEnabled: string;
  mfaDisabled: string;
  enrollTotpBtn: string;
  totpSecretLabel: string;
  totpVerifyPlaceholder: string;
  verifyTotpBtn: string;
  recoveryCodesTitle: string;
  disableTotpTitle: string;
  disableTotpBtn: string;
  trustedClientsDesc: string;
  noTrustedClients: string;
  // Capabilities
  capabilityLabels: Record<string, string>;
  // Errors & Toasts
  errEmailRequired: string;
  errCodeRequired: string;
  errPasswordRequired: string;
  errMfaRequired: string;
  errAuthFailed: string;
  errNetwork: string;
  errSessionExpired: string;
  errActionFailed: string;
  toastCodeSent: string;
  toastSignedIn: string;
  toastSignedOut: string;
  toastCopied: string;
  toastCopyFailed: string;
  toastSshCreated: string;
  toastTempCreated: string;
  toastGrantCreated: string;
  toastRevoked: string;
  toastDeviceUpdated: string;
  toastLanCreated: string;
  toastLanJoined: string;
  toastLanDeleted: string;
  toastPasswordSet: string;
  toastMfaUpdated: string;
};

const zhCN: DashboardCopy = {
  brand: "AixNN",
  badge: "设备控制台",
  homeLink: "官网首页",
  downloadLink: "下载中心",
  themeToLight: "切换浅色主题",
  themeToDark: "切换深色主题",
  langSwitch: "EN",
  navMachines: "设备列表 (Machines)",
  navAccess: "访问授权 (Grants)",
  navVirtualLans: "虚拟局域网 (VPC)",
  navAudit: "审计日志 (Audit)",
  addDeviceBtn: "+ 添加设备",
  settingsBtn: "账号设置",
  signOutBtn: "退出登录",
  refreshBtn: "刷新",
  refreshingBtn: "刷新中…",
  loginTitle: "登录 AixNN 设备控制台",
  loginDesc: "管理所有桌面端、CLI 无头服务器、MagicDNS SSH 令牌与虚拟局域网。此浏览器会保存登录会话，并与 CLI 授权页共享。使用公共设备后请退出。",
  loginSloganEyebrow: "QUIC P2P 虫洞 · 零信任控制面",
  loginSloganTitleStart: "穿越任意内网，",
  loginSloganTitleEmphasis: "掌控每一台设备与 AI 节点。",
  loginSloganDesc: "在一个控制面统一管理桌面端、无头 CLI 服务器、MagicDNS WebSSH、作用域临时令牌与私有虚拟局域网。",
  loginSloganPoints: [
    { title: "STUN + QUIC 直连打洞", desc: "穿透多层 NAT 与企业防火墙，严苛网络自动切换加密不透明中继兜底。" },
    { title: "MagicDNS 与免客户端 WebSSH", desc: "通过 device_id.aixnn.com 即刻直连原生 SSH 或浏览器 PTY 终端。" },
    { title: "12 项细粒度零信任边界", desc: "所有能力开关独立授权、随时熔断，完整留存可审计操作记录。" },
  ],
  tabEmailCode: "邮箱验证码",
  tabPassword: "密码登录",
  emailLabel: "邮箱地址",
  emailPlaceholder: "name@example.com",
  passwordLabel: "登录密码",
  passwordPlaceholder: "输入账号密码",
  sendCodeBtn: "发送验证码",
  sendingCode: "发送中…",
  resendIn: "秒后重发",
  codeSentHint: "验证码已发送至邮箱，请在 10 分钟内输入：",
  emailCodeLabel: "6 位邮箱验证码",
  emailCodePlaceholder: "输入 6 位验证码",
  signInBtn: "登录控制台",
  signingIn: "登录中…",
  mfaTitle: "需要二次验证 (TOTP)",
  mfaDesc: "请输入身份验证器动态码或备用恢复码。",
  mfaLabel: "动态码 / 恢复码",
  mfaPlaceholder: "输入 6 位 TOTP 或恢复码",
  mfaVerifyBtn: "验证并登录",
  kpiTotal: "纳管设备总数",
  kpiOnline: "当前在线节点",
  kpiReady: "隧道就绪设备",
  kpiLans: "活跃虚拟局域网",
  machinesHeading: "Machines 设备总览",
  machinesSub: "类似 Tailscale Admin Console，集中管理所有节点状态、MagicDNS SSH、临时准入与跨账号授权。",
  searchPlaceholder: "按设备名称、ID 或形态检索 (例如 ubuntu、cli、active)...",
  filterAll: "全部",
  filterOnline: "在线",
  filterOffline: "离线",
  filterIsolated: "已隔离",
  filterRetired: "已退役/解绑",
  colMachine: "设备节点",
  colAddresses: "Device ID / MagicDNS",
  colStatus: "连接与生命周期",
  colReadiness: "受控能力与就绪态",
  colLastSeen: "最近心跳",
  colActions: "操作",
  manageBtn: "管理详情",
  sshTokenQuickBtn: "SSH 令牌",
  copyIdBtn: "复制 ID",
  copyDnsBtn: "复制域名",
  emptyMachines: "当前账号下暂无已绑定设备，点击右上角「+ 添加设备」一键安装并 OAuth 授权 CLI 或桌面端。",
  emptyFiltered: "没有符合当前搜索或状态筛选条件的设备。",
  statusOnline: "在线",
  statusOffline: "离线",
  statusActive: "正常",
  statusIsolated: "已隔离",
  statusRetired: "已退役",
  statusUnclaimed: "未认领",
  readinessReady: "隧道就绪",
  readinessPending: "等待上线",
  formHeadlessCli: "CLI 无头节点",
  formDesktop: "桌面客户端",
  drawerOverviewTab: "概览与操作",
  drawerSshTab: "SSH & WebSSH",
  drawerTempTab: "临时准入码",
  drawerGrantsTab: "跨账号授权",
  closeLabel: "关闭",
  detailDeviceId: "设备唯一 ID",
  detailMagicDns: "MagicDNS 主机名",
  detailFormFactor: "节点形态",
  detailStatus: "生命周期状态",
  detailReadiness: "接收就绪状态",
  detailClaimedAt: "认领时间",
  detailLastSeen: "最近心跳",
  detailScopes: "所有者开放域",
  quickConnectTitle: "CLI / OpenSSH 快捷直连命令",
  cliSshLabel: "通过 aixnn-cli 发起 SSH",
  cliFilesLabel: "远程文件目录浏览",
  openSshProxyLabel: "通过原生 OpenSSH 直连（需配置 ProxyCommand）",
  lifecycleTitle: "节点安全生命周期操作",
  lifecycleDesc: "隔离或退役将立即吊销该设备上的活动隧道与授予的权限（点击两次以确认）。",
  isolateBtn: "隔离设备",
  confirmIsolateBtn: "确认隔离？",
  unbindBtn: "解除绑定",
  confirmUnbindBtn: "确认解绑？",
  retireBtn: "永久退役",
  confirmRetireBtn: "确认退役？",
  deleteDevice: "删除设备",
  confirmDeleteDevice: "确认断开连接并永久删除设备和授权？",
  createSshTokenTitle: "MagicDNS SSH Token",
  sshLabelField: "令牌备注",
  ssh30d: "30 天",
  sshNever: "无限期",
  sshEdit: "编辑备注",
  sshSave: "保存",
  sshCancel: "取消",
  sshDelete: "删除",
  sshConfirmDelete: "确认删除并断开",
  sshExpiryField: "有效期",
  expiry1h: "1 小时",
  expiry6h: "6 小时",
  expiry24h: "1 天",
  expiry30d: "30 天",
  expiryPermanent: "永久",
  expiry7d: "7 天",
  allowNativeSsh: "允许直连与客户端 SSH",
  allowWebSsh: "允许浏览器 WebSSH",
  createSshTokenBtn: "生成直连 SSH",
  sshCreatedTitle: "直连 SSH 命令已生成",
  sshCreatedDesc: "请私下保存命令，关闭后无法再次查看。",
  sshGatewayRouteLabel: "直连网关",
  sshCommandLabel: "SSH 直连命令（AI / 免安装首选）",
  clientSshCommandLabel: "已安装客户端 MagicDNS 命令",
  webSshUrlLabel: "浏览器 WebSSH 地址（同令牌生效）",
  openWebSshBtn: "打开 WebSSH 终端",
  primarySshHint: "已设置主设备，可用 OpenSSH 直连。浏览器 WebSSH 不可用。",
  tempDeviceOnly: "请在目标设备的 AixNN 客户端创建临时密码、一次性码或安全码。这里可查看和撤销已有凭据。",
  tokenListTitle: "已签发令牌列表",
  noSshTokens: "暂无 MagicDNS SSH 令牌。",
  revokeBtn: "吊销",
  confirmRevokeBtn: "确认吊销？",
  revokedBadge: "已吊销",
  expiredBadge: "已过期",
  activeBadge: "有效",
  createTempTitle: "签发一次性准入码 / 安全密码",
  tempKindField: "凭证类型",
  kindOneTimeCode: "一次性代码 (one_time_code)",
  kindPassword: "自定义密码 (password)",
  kindSecurityCode: "设备安全码 (security_code)",
  tempPurposeField: "使用说明",
  tempPurposePlaceholder: "例如：允许助手部署服务",
  tempMaxUsesField: "最大使用次数",
  tempExpiryHoursField: "有效期（小时）",
  capabilitiesField: "最小权限域选择",
  createTempBtn: "创建准入凭证",
  tempCreatedTitle: "临时准入凭证已生成（仅展示一次）",
  tempCreatedDesc: "使用完毕或超过次数后自动失效，也可随时在下方吊销。",
  noTempAccess: "暂无临时准入凭证。",
  usesLabel: "次使用",
  createGrantTitle: "向联系人授予持久化访问权限",
  subjectAccountField: "受权账号 UUID",
  subjectAccountPlaceholder: "输入接收授权的 Account UUID",
  requireLocalConfirm: "连接时要求目标设备本地确认",
  createGrantBtn: "签发授权",
  deviceGrantsTitle: "当前设备持久授权记录",
  noGrants: "暂无持久授权记录。",
  accessHeading: "Access & Grants 跨账号权限矩阵",
  accessSub: "集中审计与管理你对外签发或获准接入他人设备的持久化 ACL 授权。",
  sharedByMeTab: "我签发的授权",
  sharedWithMeTab: "共享给我的设备",
  colDevice: "目标设备",
  colAccount: "对方账号 ID",
  colCapabilities: "允许能力",
  colExpiresUses: "有效期 / 次数",
  lansHeading: "Virtual LANs 虚拟专网 (/24)",
  lansSub: "为名下设备创建由控制面统一分配 `100.96.x.0/24` 地址段的加密点对点虚拟局域网。",
  createLanTitle: "新建虚拟局域网",
  lanNameField: "网络名称",
  lanNamePlaceholder: "例如：prod-gpu-mesh",
  lanExpiryField: "存续时长",
  createLanBtn: "创建 /24 专网",
  lanPeersLabel: "已加入成员节点与虚拟 IP",
  tunnelConnected: "隧道已连接",
  tunnelDisconnected: "隧道未连接",
  noPeers: "暂未加入任何设备节点，可在下方选择名下活跃设备一键接入。",
  joinDevicePlaceholder: "选择名下活跃设备加入...",
  joinDeviceBtn: "加入专网",
  removePeerBtn: "移出",
  deleteLanBtn: "解散专网",
  confirmDeleteLanBtn: "确认解散？",
  noLans: "尚未创建或加入任何虚拟局域网。",
  auditHeading: "Audit Logs 安全审计时间线",
  auditSub: "记录账号登录、OAuth CLI 授权、设备生命周期变更、令牌签发及专网操作审计事件。",
  auditSearchPlaceholder: "按事件类型或设备 ID 过滤日志...",
  colEvent: "事件类型",
  colTargetDevice: "关联设备",
  colDetail: "事件详情",
  colOccurredAt: "发生时间",
  noAuditEvents: "暂无审计日志记录。",
  addModalTitle: "添加新设备 / 无头服务器到你的网络",
  addTabCli: "CLI 安装并 OAuth 授权",
  addTabApprove: "审批终端设备码",
  addTabSystemd: "Linux 无人值守服务",
  addTabDesktop: "桌面端客户端",
  oauthApproveDesc: "在任意终端或无头沙箱直接运行 `aixnn-cli login`（无需任何参数）后，输入显示的 8 位用户码即可在当前已登录会话下完成 OAuth 授权。",
  oauthCodeLabel: "终端用户码 (XXXX-XXXX)",
  oauthCodePlaceholder: "例如 ABCD-EFGH",
  oauthLookupBtn: "查询请求",
  oauthLookingUp: "查询中…",
  oauthApproveBtn: "允许并授权",
  oauthDenyBtn: "拒绝",
  oauthApprovedMsg: "已完成授权，目标终端将自动登录。",
  oauthDeniedMsg: "已拒绝该终端授权请求。",
  oauthLookupErr: "未找到有效的待审批设备码或已过期。",
  oauthDecisionErr: "审批请求失败，该设备码可能已被处理或过期。",
  oauthClientLabel: "客户端",
  oauthScopeLabel: "权限范围",
  addCliDesc: "在 macOS、Linux 或沙箱容器（自动识别持久化 /workspace）直接运行下方一键命令，无需附加参数即可自动识别运行环境、安装常驻守护进程并同步监听浏览器与设备码 OAuth 授权：",
  addCliCmd1Label: "1. 零参数一键安装、授权并启用常驻守护",
  addCliCmd1: "curl -fsSL https://aixnn.com/install.sh | bash",
  addCliCmd2Label: "2. 若已安装二进制，执行零参数双模登录",
  addCliCmd2: "aixnn-cli login",
  addCliCmd3Label: "3. 查看常驻守护与在线设备状态",
  addCliCmd3: "aixnn-cli status",
  addSystemdDesc: "默认安装已自动识别 systemd / 容器守护；如需在生产主机强制指定专用系统服务账户与文件根目录，可执行：",
  addSystemdCmd: "curl -fsSL https://aixnn.com/install.sh | bash -s -- --setup-systemd --name prod-node --root-dir /srv/share",
  addDesktopDesc: "如果目标设备带有图形桌面，推荐直接安装桌面客户端登录即可启用完整音视频/键鼠/USB/MCP 功能。",
  openCliAuthBtn: "前往浏览器 OAuth 授权页 (/cli-auth/)",
  openDownloadBtn: "前往全平台下载中心 (/download/)",
  settingsTitle: "账号与 CLI 安全设置",
  settingsTabAccount: "账号信息",
  settingsTabMfa: "二次验证 (MFA)",
  settingsTabClients: "受信任客户端",
  settingsTabCli: "CLI & OAuth 指南",
  accountEmailLabel: "当前邮箱",
  accountIdLabel: "Account ID",
  sessionExpiresLabel: "会话过期时间",
  passwordConfiguredLabel: "账号密码状态",
  configuredYes: "已设置密码",
  configuredNo: "未设置密码",
  setInitialPasswordTitle: "设置账号密码（用于密码登录及敏感操作校验）",
  newPasswordPlaceholder: "输入不少于 10 位的新密码",
  setPasswordBtn: "保存初始密码",
  mfaStatusLabel: "TOTP 保护状态",
  mfaEnabled: "已启用",
  mfaDisabled: "未启用",
  enrollTotpBtn: "生成 TOTP 密钥并绑定",
  totpSecretLabel: "手动密钥（或使用验证器导入）",
  totpVerifyPlaceholder: "输入验证器中的 6 位数字确认绑定",
  verifyTotpBtn: "完成 MFA 绑定",
  recoveryCodesTitle: "请妥善保管一次性恢复码：",
  disableTotpTitle: "停用 TOTP 二次验证",
  disableTotpBtn: "停用 TOTP",
  trustedClientsDesc: "以下列出了通过本地受信任密钥登录此账号的桌面端与工具客户端：",
  noTrustedClients: "暂无受信任客户端记录。",
  capabilityLabels: {
    "ssh.terminal": "SSH 终端",
    "sftp.read": "文件读取",
    "sftp.write": "文件写入",
    "device.connect": "隧道建连",
    "port.forward": "端口转发",
    "network.proxy": "SOCKS5 代理",
    "screen.share": "屏幕共享",
    "desktop.control": "远程键鼠",
    "clipboard.read": "剪贴板读取",
    "clipboard.write": "剪贴板写入",
    "usb.view": "USB 查看",
    "usb.control": "USB 映射控制",
  },
  errEmailRequired: "请输入有效的邮箱地址",
  errCodeRequired: "请输入 6 位邮箱验证码",
  errPasswordRequired: "请输入登录密码",
  errMfaRequired: "请输入 TOTP 验证码或恢复码",
  errAuthFailed: "认证信息无效或验证码已过期，请检查后重试",
  errNetwork: "网络请求失败，请确认 aixnn.com 控制平面可达",
  errSessionExpired: "登录会话已过期，请重新登录",
  errActionFailed: "操作未能完成",
  toastCodeSent: "验证码已发送至邮箱",
  toastSignedIn: "已登录设备控制台",
  toastSignedOut: "已安全退出登录",
  toastCopied: "已复制到剪贴板",
  toastCopyFailed: "复制失败，请手动复制",
  toastSshCreated: "MagicDNS SSH 令牌已生成",
  toastTempCreated: "临时准入凭证已生成",
  toastGrantCreated: "持久授权已生效",
  toastRevoked: "已吊销并生效",
  toastDeviceUpdated: "设备状态已更新",
  toastLanCreated: "虚拟局域网已创建",
  toastLanJoined: "设备已接入虚拟局域网",
  toastLanDeleted: "虚拟局域网已解散",
  toastPasswordSet: "密码已保存",
  toastMfaUpdated: "MFA 安全设置已更新",
};

const en: DashboardCopy = {
  brand: "AixNN",
  badge: "Dashboard",
  homeLink: "Home",
  downloadLink: "Downloads",
  themeToLight: "Switch to light mode",
  themeToDark: "Switch to dark mode",
  langSwitch: "中文",
  navMachines: "Machines",
  navAccess: "Access & Grants",
  navVirtualLans: "Virtual LANs",
  navAudit: "Audit Logs",
  addDeviceBtn: "+ Add device",
  settingsBtn: "Settings",
  signOutBtn: "Sign out",
  refreshBtn: "Refresh",
  refreshingBtn: "Refreshing…",
  loginTitle: "Sign in to AixNN Dashboard",
  loginDesc: "Manage your desktops, headless CLI servers, MagicDNS SSH tokens, and virtual LANs. This browser saves your session and shares it with CLI authorization. Sign out on shared devices.",
  loginSloganEyebrow: "QUIC P2P Wormhole · Zero-Trust Console",
  loginSloganTitleStart: "Fold every network,",
  loginSloganTitleEmphasis: "command every machine & AI node.",
  loginSloganDesc: "Manage desktops, headless CLI servers, MagicDNS WebSSH, scoped tokens, and private virtual LANs from one control plane.",
  loginSloganPoints: [
    { title: "STUN + QUIC Hole-Punching", desc: "Pierce nested NATs and firewalls directly, with encrypted opaque relay fallback." },
    { title: "MagicDNS & Clientless WebSSH", desc: "Reach native SSH or browser PTY terminals straight via device_id.aixnn.com." },
    { title: "12 Granular Zero-Trust Scopes", desc: "Independent capability toggles, instant revocation, and readable audit logs." },
  ],
  tabEmailCode: "Email Code",
  tabPassword: "Password",
  emailLabel: "Email address",
  emailPlaceholder: "name@example.com",
  passwordLabel: "Password",
  passwordPlaceholder: "Enter account password",
  sendCodeBtn: "Send verification code",
  sendingCode: "Sending…",
  resendIn: "s to resend",
  codeSentHint: "Code sent to your inbox. Enter it within 10 minutes:",
  emailCodeLabel: "6-digit email code",
  emailCodePlaceholder: "Enter 6-digit code",
  signInBtn: "Sign in",
  signingIn: "Signing in…",
  mfaTitle: "Two-factor verification (TOTP)",
  mfaDesc: "Enter the 6-digit authenticator code or a recovery code.",
  mfaLabel: "Verification code",
  mfaPlaceholder: "Enter 6-digit TOTP or recovery code",
  mfaVerifyBtn: "Verify & sign in",
  kpiTotal: "Total machines",
  kpiOnline: "Online now",
  kpiReady: "Tunnel ready",
  kpiLans: "Active Virtual LANs",
  machinesHeading: "Machines",
  machinesSub: "Tailscale-style control console for desktop & CLI servers, MagicDNS SSH access, ephemeral credentials, and ACL grants.",
  searchPlaceholder: "Search by machine name, device ID, or form factor...",
  filterAll: "All",
  filterOnline: "Online",
  filterOffline: "Offline",
  filterIsolated: "Isolated",
  filterRetired: "Retired / Unclaimed",
  colMachine: "Machine",
  colAddresses: "Device ID / MagicDNS",
  colStatus: "Status",
  colReadiness: "Scopes & Readiness",
  colLastSeen: "Last seen",
  colActions: "Actions",
  manageBtn: "Manage",
  sshTokenQuickBtn: "SSH Token",
  copyIdBtn: "Copy ID",
  copyDnsBtn: "Copy DNS",
  emptyMachines: "No machines registered yet. Click '+ Add device' above to install and OAuth-authorize a CLI server or desktop client.",
  emptyFiltered: "No machines match your current search or filter.",
  statusOnline: "Online",
  statusOffline: "Offline",
  statusActive: "Active",
  statusIsolated: "Isolated",
  statusRetired: "Retired",
  statusUnclaimed: "Unclaimed",
  readinessReady: "Ready",
  readinessPending: "Standby",
  formHeadlessCli: "Headless CLI",
  formDesktop: "Desktop",
  drawerOverviewTab: "Overview",
  drawerSshTab: "SSH & WebSSH",
  drawerTempTab: "Temp Access",
  drawerGrantsTab: "Grants",
  closeLabel: "Close",
  detailDeviceId: "Device ID",
  detailMagicDns: "MagicDNS hostname",
  detailFormFactor: "Form factor",
  detailStatus: "Lifecycle status",
  detailReadiness: "Receiver readiness",
  detailClaimedAt: "Claimed at",
  detailLastSeen: "Last seen",
  detailScopes: "Owner scopes",
  quickConnectTitle: "CLI / OpenSSH Quick Connect",
  cliSshLabel: "Connect via aixnn-cli ssh",
  cliFilesLabel: "Browse remote directory",
  openSshProxyLabel: "Direct OpenSSH (requires ~/.ssh/config ProxyCommand)",
  lifecycleTitle: "Machine Lifecycle Controls",
  lifecycleDesc: "Isolating or retiring a node immediately revokes active tunnels and tokens. Click twice to confirm.",
  isolateBtn: "Isolate",
  confirmIsolateBtn: "Confirm isolate?",
  unbindBtn: "Unbind",
  confirmUnbindBtn: "Confirm unbind?",
  retireBtn: "Retire",
  confirmRetireBtn: "Confirm retire?",
  deleteDevice: "Delete device",
  confirmDeleteDevice: "Disconnect and permanently delete device and grants?",
  createSshTokenTitle: "MagicDNS SSH Token",
  sshLabelField: "Token label",
  ssh30d: "30 days",
  sshNever: "Never",
  sshEdit: "Edit note",
  sshSave: "Save",
  sshCancel: "Cancel",
  sshDelete: "Delete",
  sshConfirmDelete: "Delete and disconnect",
  sshExpiryField: "Expiry",
  expiry1h: "1 hour",
  expiry6h: "6 hours",
  expiry24h: "1 day",
  expiry30d: "30 days",
  expiryPermanent: "Permanent",
  expiry7d: "7 days",
  allowNativeSsh: "Allow Direct & Client SSH",
  allowWebSsh: "Allow browser WebSSH",
  createSshTokenBtn: "Generate direct SSH",
  sshCreatedTitle: "Direct SSH command created",
  sshCreatedDesc: "Save the command privately before closing.",
  sshGatewayRouteLabel: "Direct SSH gateway",
  sshCommandLabel: "Direct SSH command (AI / zero-install)",
  clientSshCommandLabel: "Client MagicDNS SSH command",
  webSshUrlLabel: "Browser WebSSH URL (unified token)",
  openWebSshBtn: "Open WebSSH Terminal",
  primarySshHint: "This account has a primary device. Direct OpenSSH is available. Browser WebSSH is disabled.",
  tempDeviceOnly: "Create passwords, one-time codes and security codes in AixNN on the target device. You can review and revoke them here.",
  tokenListTitle: "Issued SSH Tokens",
  noSshTokens: "No MagicDNS SSH tokens yet.",
  revokeBtn: "Revoke",
  confirmRevokeBtn: "Confirm revoke?",
  revokedBadge: "Revoked",
  expiredBadge: "Expired",
  activeBadge: "Active",
  createTempTitle: "Create Temporary Access Credential",
  tempKindField: "Credential kind",
  kindOneTimeCode: "One-time code (one_time_code)",
  kindPassword: "Password (password)",
  kindSecurityCode: "Security code (security_code)",
  tempPurposeField: "Purpose note",
  tempPurposePlaceholder: "e.g. Deploy staging service",
  tempMaxUsesField: "Max uses",
  tempExpiryHoursField: "Expiry (hours)",
  capabilitiesField: "Granted capabilities",
  createTempBtn: "Create credential",
  tempCreatedTitle: "Credential Generated (shown once)",
  tempCreatedDesc: "Expires automatically after TTL or max uses, or revoke immediately below.",
  noTempAccess: "No temporary access credentials yet.",
  usesLabel: "uses",
  createGrantTitle: "Issue Durable Account Grant",
  subjectAccountField: "Grantee Account UUID",
  subjectAccountPlaceholder: "Enter grantee Account UUID",
  requireLocalConfirm: "Require local consent prompt on device",
  createGrantBtn: "Create grant",
  deviceGrantsTitle: "Grants on this machine",
  noGrants: "No durable grants on this machine.",
  accessHeading: "Access & Grants",
  accessSub: "Inspect and manage cross-account durable grants shared by you or shared with your account.",
  sharedByMeTab: "Shared by me",
  sharedWithMeTab: "Shared with me",
  colDevice: "Device",
  colAccount: "Counterparty Account ID",
  colCapabilities: "Capabilities",
  colExpiresUses: "Expires / Uses",
  lansHeading: "Virtual LANs (/24)",
  lansSub: "Create control-plane-managed 100.96.x.0/24 encrypted peer-to-peer overlay networks across your machines.",
  createLanTitle: "Create Virtual LAN",
  lanNameField: "Network name",
  lanNamePlaceholder: "e.g. prod-gpu-mesh",
  lanExpiryField: "Lifetime",
  createLanBtn: "Create /24 network",
  lanPeersLabel: "Assigned peers & virtual IPs",
  tunnelConnected: "Tunnel connected",
  tunnelDisconnected: "Tunnel disconnected",
  noPeers: "No member machines yet. Select an active machine below to join.",
  joinDevicePlaceholder: "Select active machine to join...",
  joinDeviceBtn: "Join network",
  removePeerBtn: "Remove",
  deleteLanBtn: "Delete network",
  confirmDeleteLanBtn: "Confirm delete?",
  noLans: "No virtual LANs yet.",
  auditHeading: "Audit Logs",
  auditSub: "Chronological security log of sign-ins, CLI OAuth approvals, lifecycle changes, tokens, and overlays.",
  auditSearchPlaceholder: "Filter audit events by kind or device ID...",
  colEvent: "Event",
  colTargetDevice: "Device",
  colDetail: "Detail",
  colOccurredAt: "Time",
  noAuditEvents: "No audit events recorded.",
  addModalTitle: "Add a machine or headless server",
  addTabCli: "CLI Install + OAuth",
  addTabApprove: "Approve CLI Code",
  addTabSystemd: "Linux Systemd",
  addTabDesktop: "Desktop Client",
  oauthApproveDesc: "After running `aixnn-cli login` (zero flags needed) in any terminal or sandbox, enter the 8-character code shown in the terminal to authorize it directly from this signed-in session.",
  oauthCodeLabel: "Terminal User Code (XXXX-XXXX)",
  oauthCodePlaceholder: "e.g. ABCD-EFGH",
  oauthLookupBtn: "Lookup Code",
  oauthLookingUp: "Checking…",
  oauthApproveBtn: "Approve & Authorize",
  oauthDenyBtn: "Deny",
  oauthApprovedMsg: "Authorized. Your headless CLI session is now completing sign-in.",
  oauthDeniedMsg: "Authorization request denied.",
  oauthLookupErr: "No pending OAuth device code matches that code.",
  oauthDecisionErr: "Could not submit decision; the code may have expired.",
  oauthClientLabel: "Client",
  oauthScopeLabel: "Scope",
  addCliDesc: "Run one zero-flag command on macOS, Linux, or sandbox containers (automatically persisting into /workspace or /workspaces when present) to start a resident daemon, configure ~/.ssh/config, and listen on both browser OAuth and Device Flow:",
  addCliCmd1Label: "1. Zero-flag install, OAuth, and resident daemon setup",
  addCliCmd1: "curl -fsSL https://aixnn.com/install.sh | bash",
  addCliCmd2Label: "2. Or run zero-flag dual-mode OAuth on an installed binary",
  addCliCmd2: "aixnn-cli login",
  addCliCmd3Label: "3. Inspect resident daemon and online device status",
  addCliCmd3: "aixnn-cli status",
  addSystemdDesc: "Standard installs auto-detect systemd or container guardians; to force a dedicated system service user and custom root directory on production Linux hosts, run:",
  addSystemdCmd: "curl -fsSL https://aixnn.com/install.sh | bash -s -- --setup-systemd --name prod-node --root-dir /srv/share",
  addDesktopDesc: "For workstation or GUI hosts, install the desktop app and sign in to unlock screen mirror, audio, USB, and AI Network / MCP.",
  openCliAuthBtn: "Open CLI OAuth Approval Page (/cli-auth/)",
  openDownloadBtn: "Open Desktop Downloads (/download/)",
  settingsTitle: "Account & Security Settings",
  settingsTabAccount: "Account",
  settingsTabMfa: "MFA Security",
  settingsTabClients: "Trusted Clients",
  settingsTabCli: "CLI & OAuth",
  accountEmailLabel: "Email",
  accountIdLabel: "Account ID",
  sessionExpiresLabel: "Session expires",
  passwordConfiguredLabel: "Password",
  configuredYes: "Configured",
  configuredNo: "Not set",
  setInitialPasswordTitle: "Set initial account password",
  newPasswordPlaceholder: "Enter at least 10 characters",
  setPasswordBtn: "Save password",
  mfaStatusLabel: "TOTP status",
  mfaEnabled: "Enabled",
  mfaDisabled: "Disabled",
  enrollTotpBtn: "Enroll TOTP secret",
  totpSecretLabel: "Manual TOTP secret",
  totpVerifyPlaceholder: "Enter 6-digit authenticator code",
  verifyTotpBtn: "Verify & enable TOTP",
  recoveryCodesTitle: "Save these one-time recovery codes now:",
  disableTotpTitle: "Disable TOTP MFA",
  disableTotpBtn: "Disable TOTP",
  trustedClientsDesc: "Clients enrolled with trusted signing keys on this account:",
  noTrustedClients: "No trusted clients enrolled.",
  capabilityLabels: {
    "ssh.terminal": "SSH Terminal",
    "sftp.read": "Read Files",
    "sftp.write": "Write Files",
    "device.connect": "Connect Tunnel",
    "port.forward": "Port Forward",
    "network.proxy": "SOCKS5 Proxy",
    "screen.share": "Screen Share",
    "desktop.control": "Desktop Control",
    "clipboard.read": "Clipboard Read",
    "clipboard.write": "Clipboard Write",
    "usb.view": "USB View",
    "usb.control": "USB Control",
  },
  errEmailRequired: "Please enter a valid email address",
  errCodeRequired: "Please enter the 6-digit verification code",
  errPasswordRequired: "Please enter your password",
  errMfaRequired: "Please enter a TOTP or recovery code",
  errAuthFailed: "Authentication failed or code expired",
  errNetwork: "Network request failed; verify aixnn.com control plane is reachable",
  errSessionExpired: "Session expired. Please sign in again.",
  errActionFailed: "Action failed",
  toastCodeSent: "Verification code sent to email",
  toastSignedIn: "Signed in to dashboard",
  toastSignedOut: "Signed out cleanly",
  toastCopied: "Copied to clipboard",
  toastCopyFailed: "Copy failed; please copy manually",
  toastSshCreated: "MagicDNS SSH token created",
  toastTempCreated: "Temporary access credential created",
  toastGrantCreated: "Grant created",
  toastRevoked: "Revoked successfully",
  toastDeviceUpdated: "Machine status updated",
  toastLanCreated: "Virtual LAN created",
  toastLanJoined: "Machine joined Virtual LAN",
  toastLanDeleted: "Virtual LAN deleted",
  toastPasswordSet: "Password saved",
  toastMfaUpdated: "MFA settings updated",
};

export const DASHBOARD_COPY: Record<DashboardLocale, DashboardCopy> = {
  "zh-CN": zhCN,
  en,
};
