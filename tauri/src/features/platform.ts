/**
 * 运行平台检测辅助模块。
 * 在 Android / iOS WebView 中识别为移动端，而在桌面端与 Node 单测环境中返回 false，
 * 用于安全隐藏桌面窗口按钮、开机自启与桌面端多窗口弹出逻辑。
 */
export function isMobilePlatform(): boolean {
  if (typeof navigator === "undefined") {
    return false;
  }
  const ua = navigator.userAgent || "";
  if (/Android|iPhone|iPad|iPod/i.test(ua)) {
    return true;
  }
  // iPadOS Safari / WKWebView 可能伪装为 Macintosh，但存在多点触控
  return /Macintosh/i.test(ua) && typeof navigator.maxTouchPoints === "number" && navigator.maxTouchPoints > 1;
}
