import spiderLogoWebp from "../assets/spider-logo.webp";

/**
 * 桌面端标题栏、登录框与连接遮罩共用的统一 Aix 黑洞漩涡品牌标识（保留 SpiderLogo 导出符号以兼容既有调用与测试契约）：
 * 从 1024px 新版蓝青黑洞漩涡母版经居中与白底反解生成的 256px WebP 资产，
 * 在明暗主题与小尺寸下均保持清晰的漩涡臂与 `Aix` 核心辨识度，并支持窗口拖拽。
 */
export function SpiderLogo({ size = 20, className = "brand-spider" }: { size?: number; className?: string }) {
  return (
    <img
      className={className}
      src={spiderLogoWebp}
      width={size}
      height={size}
      alt=""
      aria-hidden="true"
      draggable={false}
      data-tauri-drag-region
    />
  );
}
