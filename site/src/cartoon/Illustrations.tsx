import {
  BLACKHOLE_CORE_DATA_URI,
  BLACKHOLE_SWIRL_DATA_URI,
  BLACKHOLE_VORTEX_DATA_URI,
  SPIDER_LOGO_DATA_URI,
} from "./mascotData";

/**
 * 营销站统一 Aix 黑洞漩涡与引力虫洞 P2P 网络矢量场景库。
 *
 * 设计约束：
 * 1. 本模块仅由 `site/src/main.tsx` 导入（保留原导出符号名），确保 Rollup 将其内联打包进 `main-[hash].js`，
 *    不产生额外共享 chunk，严格满足 `scripts/publish-site-static.py` 静态文件白名单。
 * 2. 禁止任何 React 内联 `style={{...}}` 属性，所有动画与配色通过外置 CSS 类与 SVG 属性驱动，
 *    严格满足生产 Nginx `style-src 'self'` CSP 策略。
 */

export type ComicPanelKind = "wall" | "mesh" | "shield";
export type FeatureTabKind = "ai" | "remote" | "security" | "cli";
export {
  BLACKHOLE_CORE_DATA_URI,
  BLACKHOLE_SWIRL_DATA_URI,
  BLACKHOLE_VORTEX_DATA_URI,
  SPIDER_LOGO_DATA_URI,
};

type HeroSceneProps = {
  centerLabel: string;
  aiNodeTitle: string;
  aiNodeSub: string;
  cloudNodeTitle: string;
  cloudNodeSub: string;
  desktopNodeTitle: string;
  desktopNodeSub: string;
  natBadge: string;
  caption: string;
  ariaLabel: string;
};

/**
 * 首页主视觉黑洞引力奇点舞台：
 * 外层蓝青漩涡臂围绕严格居中的坐标 (320, 224) 匀速公转，内层深空 `Aix` 核心保持静止锐利，
 * 三条 QUIC/TLS 1.3 加密虫洞光束穿透 NAT 屏障，联结 AI 智能体、无头云节点与桌面/USB 外设。
 */
export function HeroHolePunchScene({
  aiNodeTitle,
  aiNodeSub,
  cloudNodeTitle,
  cloudNodeSub,
  desktopNodeTitle,
  desktopNodeSub,
  natBadge,
  caption,
  ariaLabel,
}: HeroSceneProps) {
  return (
    <div className="hero-cartoon-stage" role="img" aria-label={ariaLabel}>
      <svg className="hero-cartoon-svg" viewBox="0 0 640 460" fill="none" aria-hidden="true">
        <defs>
          <linearGradient id="bh-stage-bg" x1="0" y1="0" x2="640" y2="460" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#040a17" />
            <stop offset="52%" stopColor="#081832" />
            <stop offset="100%" stopColor="#040b18" />
          </linearGradient>
          <radialGradient id="bh-lens-aura" cx="320" cy="224" r="165" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#00e5ff" stopOpacity="0.42" />
            <stop offset="48%" stopColor="#0284c7" stopOpacity="0.18" />
            <stop offset="100%" stopColor="#040a17" stopOpacity="0" />
          </radialGradient>
          <linearGradient id="bh-ring-grad" x1="160" y1="80" x2="480" y2="360" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#00e5ff" />
            <stop offset="50%" stopColor="#38bdf8" />
            <stop offset="100%" stopColor="#34d399" />
          </linearGradient>
          <linearGradient id="bh-beam-cyan" x1="130" y1="100" x2="320" y2="224" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#00e5ff" stopOpacity="0.95" />
            <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.65" />
          </linearGradient>
          <linearGradient id="bh-beam-mint" x1="510" y1="100" x2="320" y2="224" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#34d399" stopOpacity="0.95" />
            <stop offset="100%" stopColor="#00e5ff" stopOpacity="0.65" />
          </linearGradient>
          <linearGradient id="bh-beam-sky" x1="320" y1="364" x2="320" y2="224" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.95" />
            <stop offset="100%" stopColor="#00e5ff" stopOpacity="0.6" />
          </linearGradient>
        </defs>

        {/* 深空引力场舞台底板 */}
        <rect x="8" y="8" width="624" height="444" rx="26" fill="url(#bh-stage-bg)" stroke="#1d3b66" strokeWidth="1.5" />

        {/* 微弱星点点缀，增强深空层次但不干扰可读性 */}
        <g fill="#bae6fd">
          <circle cx="72" cy="214" r="1.4" opacity="0.45" />
          <circle cx="116" cy="312" r="1.2" opacity="0.35" />
          <circle cx="56" cy="396" r="1.5" opacity="0.4" />
          <circle cx="548" cy="236" r="1.3" opacity="0.42" />
          <circle cx="586" cy="310" r="1.6" opacity="0.38" />
          <circle cx="496" cy="392" r="1.2" opacity="0.35" />
          <circle cx="246" cy="34" r="1.2" opacity="0.4" />
          <circle cx="412" cy="38" r="1.4" opacity="0.45" />
        </g>

        {/* 引力轨道坐标环与轴线 */}
        <g stroke="#38bdf8" strokeOpacity="0.16" strokeWidth="1">
          <circle cx="320" cy="224" r="204" strokeDasharray="6 8" />
          <circle cx="320" cy="224" r="154" />
          <circle cx="320" cy="224" r="118" strokeDasharray="3 6" />
          <path d="M38 224 H602 M320 22 V428 M92 94 L548 354 M548 94 L92 354" strokeOpacity="0.09" />
        </g>

        {/* 引力透镜青色呼吸辉光 */}
        <circle cx="320" cy="224" r="165" fill="url(#bh-lens-aura)" />
        <circle className="portal-pulse" cx="320" cy="224" r="118" stroke="url(#bh-ring-grad)" strokeWidth="1.5" strokeOpacity="0.52" />

        {/* 三条 QUIC/TLS 1.3 虫洞光束 */}
        <g strokeLinecap="round">
          <path d="M138 112 Q226 146 320 224" stroke="#00e5ff" strokeOpacity="0.2" strokeWidth="14" />
          <path className="tunnel-flow" d="M138 112 Q226 146 320 224" stroke="url(#bh-beam-cyan)" strokeWidth="2.8" strokeDasharray="10 10" />
          <path d="M502 112 Q414 146 320 224" stroke="#34d399" strokeOpacity="0.2" strokeWidth="14" />
          <path className="tunnel-flow-reverse" d="M502 112 Q414 146 320 224" stroke="url(#bh-beam-mint)" strokeWidth="2.8" strokeDasharray="10 10" />
          <path d="M320 356 V224" stroke="#38bdf8" strokeOpacity="0.22" strokeWidth="14" />
          <path className="tunnel-flow" d="M320 356 V224" stroke="url(#bh-beam-sky)" strokeWidth="2.8" strokeDasharray="10 10" />
        </g>

        {/* 被光束无损穿透的半透明 NAT / 防火墙弧门 */}
        <g fill="none" strokeLinecap="round">
          <path d="M196 168 A145 145 0 0 1 228 122" stroke="#00e5ff" strokeOpacity="0.5" strokeWidth="2.5" strokeDasharray="5 5" />
          <path d="M412 122 A145 145 0 0 1 444 168" stroke="#34d399" strokeOpacity="0.5" strokeWidth="2.5" strokeDasharray="5 5" />
          <path d="M286 322 A106 106 0 0 0 354 322" stroke="#38bdf8" strokeOpacity="0.5" strokeWidth="2.5" strokeDasharray="5 5" />
          <circle cx="212" cy="146" r="4" fill="#00e5ff" />
          <circle cx="428" cy="146" r="4" fill="#34d399" />
          <circle cx="320" cy="322" r="4" fill="#38bdf8" />
        </g>

        {/* 顶部悬浮 QUIC 穿透状态徽章 */}
        <g transform="translate(248 28)">
          <rect width="144" height="28" rx="14" fill="#081a36" stroke="#00e5ff" strokeOpacity="0.6" strokeWidth="1.2" />
          <circle cx="16" cy="14" r="3.5" fill="#00e5ff" />
          <text x="80" y="18" textAnchor="middle" fill="#e0f7ff" fontSize="10.5" fontWeight="700" fontFamily="ui-monospace, SFMono-Regular, monospace">
            {natBadge}
          </text>
        </g>

        {/* 左上节点：AI 智能体 */}
        <g transform="translate(26 54)">
          <rect width="174" height="78" rx="16" fill="#0b1a30" stroke="#00e5ff" strokeOpacity="0.48" strokeWidth="1.4" />
          <circle cx="34" cy="39" r="17" fill="#082f49" stroke="#00e5ff" strokeWidth="1.6" />
          <path d="M34 28 L37.5 35.5 L45 39 L37.5 42.5 L34 50 L30.5 42.5 L23 39 L30.5 35.5 Z" fill="#00e5ff" />
          <text x="62" y="34" fill="#f0f9ff" fontSize="13" fontWeight="700">{aiNodeTitle}</text>
          <text x="62" y="53" fill="#7dd3fc" fontSize="10" fontFamily="ui-monospace, SFMono-Regular, monospace">{aiNodeSub}</text>
        </g>

        {/* 右上节点：无头云节点 */}
        <g transform="translate(440 54)">
          <rect width="174" height="78" rx="16" fill="#091d2b" stroke="#34d399" strokeOpacity="0.48" strokeWidth="1.4" />
          <rect x="17" y="21" width="32" height="36" rx="8" fill="#064e3b" stroke="#34d399" strokeWidth="1.6" />
          <line x1="25" y1="33" x2="41" y2="33" stroke="#6ee7b7" strokeWidth="2.4" strokeLinecap="round" />
          <line x1="25" y1="43" x2="36" y2="43" stroke="#00e5ff" strokeWidth="2.4" strokeLinecap="round" />
          <text x="60" y="34" fill="#ecfdf5" fontSize="13" fontWeight="700">{cloudNodeTitle}</text>
          <text x="60" y="53" fill="#6ee7b7" fontSize="10" fontFamily="ui-monospace, SFMono-Regular, monospace">{cloudNodeSub}</text>
        </g>

        {/* 下方节点：桌面与物理外设 */}
        <g transform="translate(212 358)">
          <rect width="216" height="68" rx="16" fill="#0b1a30" stroke="#38bdf8" strokeOpacity="0.5" strokeWidth="1.4" />
          <rect x="17" y="16" width="38" height="28" rx="6" fill="#0c2648" stroke="#38bdf8" strokeWidth="1.6" />
          <line x1="28" y1="50" x2="44" y2="50" stroke="#00e5ff" strokeWidth="2.6" strokeLinecap="round" />
          <text x="68" y="31" fill="#f0f9ff" fontSize="13" fontWeight="700">{desktopNodeTitle}</text>
          <text x="68" y="49" fill="#93c5fd" fontSize="10" fontFamily="ui-monospace, SFMono-Regular, monospace">{desktopNodeSub}</text>
        </g>

        {/* 核心黑洞漩涡徽标：外层旋转漩涡臂 + 静止锐利 Aix 核心（严格同心于 320, 224，预留轨道呼吸空间避免与节点相切） */}
        <g className="vortex-spin">
          <image href={BLACKHOLE_SWIRL_DATA_URI} x="222" y="126" width="196" height="196" preserveAspectRatio="xMidYMid meet" />
        </g>
        <image href={BLACKHOLE_CORE_DATA_URI} x="222" y="126" width="196" height="196" preserveAspectRatio="xMidYMid meet" />

        <text x="608" y="436" textAnchor="end" fill="#7dd3fc" fillOpacity="0.82" fontSize="10.5" fontFamily="ui-monospace, SFMono-Regular, monospace">
          {caption}
        </text>
      </svg>
    </div>
  );
}

/**
 * 引力折叠三部曲卡片插画：深空蓝青视觉体系直观呈现穿透 NAT、奇点 AI 互联与零信任视界边界。
 */
export function ComicPanelArt({ kind }: { kind: ComicPanelKind }) {
  if (kind === "wall") {
    return (
      <svg className="comic-art-svg" viewBox="0 0 320 180" fill="none" aria-hidden="true">
        <defs>
          <linearGradient id="cp-wall-bg" x1="0" y1="0" x2="320" y2="180" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#050c1b" />
            <stop offset="100%" stopColor="#0b1d38" />
          </linearGradient>
        </defs>
        <rect x="2" y="2" width="316" height="176" rx="14" fill="url(#cp-wall-bg)" stroke="#1e3a66" strokeWidth="1.2" />
        {/* 分层 NAT / 防火墙弧墙 */}
        <g stroke="#38bdf8" strokeOpacity="0.32" strokeWidth="2">
          <path d="M126 24 C112 68 112 112 126 156" strokeDasharray="6 5" />
          <path d="M148 18 C134 66 134 114 148 162" stroke="#00e5ff" strokeOpacity="0.45" />
        </g>
        {/* 穿透虫洞直连光束 */}
        <path d="M36 90 H272" stroke="#00e5ff" strokeOpacity="0.24" strokeWidth="10" strokeLinecap="round" />
        <path className="tunnel-flow" d="M36 90 H272" stroke="#00e5ff" strokeWidth="2.4" strokeLinecap="round" strokeDasharray="8 8" />
        {/* 左侧发起端 */}
        <g transform="translate(22 66)">
          <rect width="54" height="48" rx="11" fill="#0c203d" stroke="#38bdf8" strokeWidth="1.4" />
          <text x="27" y="29" textAnchor="middle" fill="#e0f2fe" fontSize="10.5" fontWeight="700" fontFamily="ui-monospace, monospace">NAT</text>
        </g>
        {/* 中央黑洞奇点 */}
        <image href={BLACKHOLE_VORTEX_DATA_URI} x="116" y="42" width="96" height="96" preserveAspectRatio="xMidYMid meet" />
        {/* 右侧直连目标 */}
        <g transform="translate(242 64)">
          <rect width="56" height="52" rx="12" fill="#062925" stroke="#34d399" strokeWidth="1.5" />
          <path d="M17 26 L24 33 L39 18" stroke="#34d399" strokeWidth="3.2" strokeLinecap="round" strokeLinejoin="round" />
        </g>
      </svg>
    );
  }

  if (kind === "mesh") {
    return (
      <svg className="comic-art-svg" viewBox="0 0 320 180" fill="none" aria-hidden="true">
        <defs>
          <linearGradient id="cp-mesh-bg" x1="0" y1="0" x2="320" y2="180" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#050c1b" />
            <stop offset="100%" stopColor="#091f3b" />
          </linearGradient>
        </defs>
        <rect x="2" y="2" width="316" height="176" rx="14" fill="url(#cp-mesh-bg)" stroke="#1e3a66" strokeWidth="1.2" />
        <g stroke="#00e5ff" strokeOpacity="0.45" strokeWidth="1.8" strokeDasharray="6 6">
          <path d="M160 36 L68 134" />
          <path d="M160 36 L252 134" />
          <path d="M68 134 H252" stroke="#34d399" strokeOpacity="0.42" />
        </g>
        <g transform="translate(128 16)">
          <rect width="64" height="32" rx="9" fill="#0b2546" stroke="#38bdf8" strokeWidth="1.4" />
          <text x="32" y="20" textAnchor="middle" fill="#e0f2fe" fontSize="10.5" fontWeight="700" fontFamily="ui-monospace, monospace">CLI</text>
        </g>
        <g transform="translate(36 118)">
          <rect width="64" height="36" rx="10" fill="#0b2546" stroke="#00e5ff" strokeWidth="1.4" />
          <text x="32" y="22" textAnchor="middle" fill="#7dd3fc" fontSize="10.5" fontWeight="700" fontFamily="ui-monospace, monospace">MCP</text>
        </g>
        <g transform="translate(220 118)">
          <rect width="64" height="36" rx="10" fill="#062925" stroke="#34d399" strokeWidth="1.4" />
          <text x="32" y="22" textAnchor="middle" fill="#6ee7b7" fontSize="10.5" fontWeight="700" fontFamily="ui-monospace, monospace">LLM</text>
        </g>
        <image href={BLACKHOLE_VORTEX_DATA_URI} x="114" y="48" width="92" height="92" preserveAspectRatio="xMidYMid meet" />
      </svg>
    );
  }

  return (
    <svg className="comic-art-svg" viewBox="0 0 320 180" fill="none" aria-hidden="true">
      <defs>
        <linearGradient id="cp-shield-bg" x1="0" y1="0" x2="320" y2="180" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#050c1b" />
          <stop offset="100%" stopColor="#082032" />
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="316" height="176" rx="14" fill="url(#cp-shield-bg)" stroke="#1e3a66" strokeWidth="1.2" />
      <g transform="translate(26 30)">
        <rect width="144" height="120" rx="14" fill="#0b182e" stroke="#224472" strokeWidth="1.4" />
        <rect x="16" y="22" width="64" height="10" rx="5" fill="#1d3b66" />
        <rect x="94" y="18" width="34" height="18" rx="9" fill="#0d9488" />
        <circle cx="119" cy="27" r="6" fill="#ecfdf5" />
        <rect x="16" y="56" width="64" height="10" rx="5" fill="#1d3b66" />
        <rect x="94" y="52" width="34" height="18" rx="9" fill="#233754" />
        <circle cx="103" cy="61" r="6" fill="#94a3b8" />
        <rect x="16" y="90" width="64" height="10" rx="5" fill="#1d3b66" />
        <rect x="94" y="86" width="34" height="18" rx="9" fill="#0284c7" />
        <circle cx="119" cy="95" r="6" fill="#f0f9ff" />
      </g>
      <circle cx="238" cy="90" r="54" stroke="#00e5ff" strokeOpacity="0.28" strokeWidth="1.4" strokeDasharray="5 5" />
      <image href={BLACKHOLE_VORTEX_DATA_URI} x="190" y="42" width="96" height="96" preserveAspectRatio="xMidYMid meet" />
    </svg>
  );
}

/**
 * 功能标签页深空配图：随 Tabs 切换展现 AI 网关、远程工作台、零信任视界与无头 CLI 架构。
 */
export function FeatureTabArt({ tab }: { tab: FeatureTabKind }) {
  if (tab === "ai") {
    return (
      <svg className="feature-tab-svg" viewBox="0 0 420 250" fill="none" aria-hidden="true">
        <rect x="4" y="4" width="412" height="242" rx="18" fill="#071224" stroke="#1e3a66" strokeWidth="1.4" />
        <circle cx="210" cy="125" r="88" stroke="#38bdf8" strokeOpacity="0.14" strokeWidth="1" strokeDasharray="4 6" />
        <path d="M98 125 H322" stroke="#00e5ff" strokeWidth="10" strokeOpacity="0.2" strokeLinecap="round" />
        <path className="tunnel-flow" d="M98 125 H322" stroke="#00e5ff" strokeWidth="2.6" strokeDasharray="9 9" strokeLinecap="round" />
        <g transform="translate(26 76)">
          <rect width="104" height="98" rx="16" fill="#0c1d36" stroke="#00e5ff" strokeOpacity="0.55" strokeWidth="1.4" />
          <circle cx="52" cy="40" r="16" fill="#082f49" stroke="#00e5ff" strokeWidth="1.4" />
          <path d="M52 30 L55.5 36.5 L62 40 L55.5 43.5 L52 50 L48.5 43.5 L42 40 L48.5 36.5 Z" fill="#00e5ff" />
          <text x="52" y="78" textAnchor="middle" fill="#e0f2fe" fontSize="11.5" fontWeight="700" fontFamily="ui-monospace, monospace">AI / MCP</text>
        </g>
        <g transform="translate(290 76)">
          <rect width="104" height="98" rx="16" fill="#091f2e" stroke="#34d399" strokeOpacity="0.55" strokeWidth="1.4" />
          <circle cx="52" cy="40" r="16" fill="#064e3b" stroke="#34d399" strokeWidth="1.4" />
          <circle cx="52" cy="40" r="5" fill="#34d399" />
          <text x="52" y="78" textAnchor="middle" fill="#ecfdf5" fontSize="11.5" fontWeight="700" fontFamily="ui-monospace, monospace">MagicDNS</text>
        </g>
        <image href={BLACKHOLE_VORTEX_DATA_URI} x="148" y="63" width="124" height="124" preserveAspectRatio="xMidYMid meet" />
      </svg>
    );
  }

  if (tab === "remote") {
    return (
      <svg className="feature-tab-svg" viewBox="0 0 420 250" fill="none" aria-hidden="true">
        <rect x="4" y="4" width="412" height="242" rx="18" fill="#071224" stroke="#1e3a66" strokeWidth="1.4" />
        <g transform="translate(32 38)">
          <rect width="194" height="136" rx="14" fill="#0c1c34" stroke="#38bdf8" strokeOpacity="0.55" strokeWidth="1.4" />
          <circle cx="20" cy="18" r="4.5" fill="#fb7185" />
          <circle cx="35" cy="18" r="4.5" fill="#fbbf24" />
          <circle cx="50" cy="18" r="4.5" fill="#34d399" />
          <rect x="16" y="34" width="162" height="86" rx="8" fill="#040b18" stroke="#1e3a66" strokeWidth="1" />
          <path d="M32 58 H118 M32 76 H150 M32 94 H94" stroke="#00e5ff" strokeWidth="4" strokeLinecap="round" strokeOpacity="0.8" />
        </g>
        <g transform="translate(260 40)">
          <rect width="126" height="46" rx="12" fill="#0c1e38" stroke="#00e5ff" strokeOpacity="0.5" strokeWidth="1.3" />
          <text x="63" y="28" textAnchor="middle" fill="#7dd3fc" fontSize="11.5" fontWeight="700" fontFamily="ui-monospace, monospace">Files · 2 GiB</text>
        </g>
        <g transform="translate(260 102)">
          <rect width="126" height="46" rx="12" fill="#091f2e" stroke="#34d399" strokeOpacity="0.5" strokeWidth="1.3" />
          <text x="63" y="28" textAnchor="middle" fill="#6ee7b7" fontSize="11.5" fontWeight="700" fontFamily="ui-monospace, monospace">USB / SOCKS5</text>
        </g>
        <g transform="translate(260 164)">
          <rect width="126" height="46" rx="12" fill="#0c1d38" stroke="#38bdf8" strokeOpacity="0.5" strokeWidth="1.3" />
          <text x="63" y="28" textAnchor="middle" fill="#bae6fd" fontSize="11.5" fontWeight="700" fontFamily="ui-monospace, monospace">WebSSH PTY</text>
        </g>
        <image href={BLACKHOLE_VORTEX_DATA_URI} x="114" y="132" width="102" height="102" preserveAspectRatio="xMidYMid meet" />
      </svg>
    );
  }

  if (tab === "security") {
    return (
      <svg className="feature-tab-svg" viewBox="0 0 420 250" fill="none" aria-hidden="true">
        <rect x="4" y="4" width="412" height="242" rx="18" fill="#071224" stroke="#1e3a66" strokeWidth="1.4" />
        <line x1="212" y1="28" x2="212" y2="222" stroke="#00e5ff" strokeOpacity="0.3" strokeWidth="1.5" strokeDasharray="6 6" />
        <g transform="translate(36 48)">
          <rect width="148" height="154" rx="16" fill="#0c1c34" stroke="#224472" strokeWidth="1.4" />
          <rect x="18" y="28" width="66" height="10" rx="5" fill="#1e3a66" />
          <rect x="96" y="23" width="34" height="18" rx="9" fill="#0d9488" />
          <circle cx="121" cy="32" r="6" fill="#ecfdf5" />
          <rect x="18" y="68" width="66" height="10" rx="5" fill="#1e3a66" />
          <rect x="96" y="63" width="34" height="18" rx="9" fill="#233754" />
          <circle cx="105" cy="72" r="6" fill="#94a3b8" />
          <rect x="18" y="108" width="66" height="10" rx="5" fill="#1e3a66" />
          <rect x="96" y="103" width="34" height="18" rx="9" fill="#0284c7" />
          <circle cx="121" cy="112" r="6" fill="#f0f9ff" />
        </g>
        <circle cx="312" cy="125" r="76" stroke="#00e5ff" strokeOpacity="0.22" strokeWidth="1.5" strokeDasharray="5 6" />
        <image href={BLACKHOLE_VORTEX_DATA_URI} x="242" y="55" width="140" height="140" preserveAspectRatio="xMidYMid meet" />
      </svg>
    );
  }

  return (
    <svg className="feature-tab-svg" viewBox="0 0 420 250" fill="none" aria-hidden="true">
      <rect x="4" y="4" width="412" height="242" rx="18" fill="#071224" stroke="#1e3a66" strokeWidth="1.4" />
      <g transform="translate(28 40)">
        <rect width="364" height="170" rx="14" fill="#040a16" stroke="#1e3a66" strokeWidth="1.4" />
        <text x="22" y="44" fill="#34d399" fontSize="12.5" fontFamily="ui-monospace, SFMono-Regular, monospace">$ aixnn-cli login</text>
        <text x="22" y="74" fill="#e2ecf8" fontSize="11.5" fontFamily="ui-monospace, SFMono-Regular, monospace">OAuth PKCE / RFC 8628 Ready ✓</text>
        <text x="22" y="108" fill="#00e5ff" fontSize="12.5" fontFamily="ui-monospace, SFMono-Regular, monospace">$ aixnn-cli serve --name edge-01</text>
        <text x="22" y="138" fill="#7dd3fc" fontSize="11.5" fontFamily="ui-monospace, SFMono-Regular, monospace">QUIC + MagicDNS WebSSH Active</text>
      </g>
      <image href={BLACKHOLE_VORTEX_DATA_URI} x="294" y="14" width="96" height="96" preserveAspectRatio="xMidYMid meet" />
    </svg>
  );
}

/**
 * 统一品牌小号黑洞徽章：用于侧边抽屉标题、法务页与底部行动号召卡片（保留兼容导出名）。
 */
export function MiniSpiderMascot({ mood: _mood = "happy" }: { mood?: "happy" | "guard" }) {
  return <img src={SPIDER_LOGO_DATA_URI} className="mini-spider-mascot" alt="" aria-hidden="true" />;
}
