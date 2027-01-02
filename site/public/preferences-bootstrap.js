// 首屏渲染前读取主题与语言偏好，避免闪烁并保持与新浅/深色画布色值一致。
(function () {
  var theme = "system";
  var locale = "en";

  try {
    var storedTheme = localStorage.getItem("aixnn-theme");
    theme = storedTheme === "light" || storedTheme === "dark" || storedTheme === "system" ? storedTheme : "system";

    var storedLocale = localStorage.getItem("aixnn-locale");
    locale = storedLocale === "zh-CN" || storedLocale === "en" ? storedLocale : (navigator.language || "").toLowerCase().indexOf("zh") === 0 ? "zh-CN" : "en";
  } catch (_) {
    locale = (navigator.language || "").toLowerCase().indexOf("zh") === 0 ? "zh-CN" : "en";
  }

  var systemTheme = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  var resolvedTheme = theme === "system" ? systemTheme : theme;
  var root = document.documentElement;
  root.dataset.theme = resolvedTheme;
  root.lang = locale;

  var themeColor = document.querySelector('meta[name="theme-color"]');
  // 与全局蓝青黑洞宇宙主题默认画布色保持同步
  if (themeColor) themeColor.content = resolvedTheme === "dark" ? "#060b14" : "#f6f9fd";
}());

// Public pages have a self-contained entry, so one fresh request can recover
// from a transient asset error without reloading the page or losing the links.
(function () {
  var boot = document.querySelector(".site-boot");
  if (!boot) return;
  var zh = document.documentElement.lang === "zh-CN";
  var retry = boot.querySelector(".boot-retry");
  retry.textContent = zh ? "重新加载" : "Reload";
  retry.removeAttribute("aria-label");

  var entry = document.querySelector('script[type="module"][src^="/assets/main-"]');
  if (!entry) return;
  var retried = false;
  function recover() {
    if (retried || !boot.isConnected) return;
    retried = true;
    var script = document.createElement("script");
    script.type = "module";
    script.src = entry.src + "?retry=1";
    document.head.appendChild(script);
  }
  entry.addEventListener("error", recover, { once: true });
  setTimeout(recover, 12000);
  document.querySelectorAll('link[rel="stylesheet"][href^="/assets/"]').forEach(function (link) {
    // Chromium can expose an unreadable sheet after a failed request.
    try {
      if (link.sheet && link.sheet.cssRules.length) return;
    } catch (_) {}
    link.href += "?retry=1";
  });
}());
