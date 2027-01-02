import "./support.css";

// The provider runs only in its own cross-origin frame. Never pass account
// credentials, the page URL, query string or fragment to the chat service.
const endpoint = new URL("https://aixbm.com/api/widget/d87a075f5fc6b6894e44edaacb77ca9efc60a46a4c8cd78a5bd1777ff6b76c5e/frame");
endpoint.searchParams.set("parent_origin", location.origin);
const launcher = document.createElement("button");
launcher.className = "site-support-launcher";
launcher.type = "button";
launcher.setAttribute("aria-controls", "site-support-frame");
const frame = document.createElement("iframe");
frame.id = "site-support-frame";
frame.hidden = true;
frame.referrerPolicy = "strict-origin";
frame.sandbox.add("allow-scripts", "allow-same-origin", "allow-forms");

function present() {
  const root = document.documentElement;
  const zh = /^zh/i.test(root.lang || navigator.language);
  launcher.textContent = frame.hidden ? (zh ? "在线客服" : "Chat") : (zh ? "收起客服" : "Close chat");
  launcher.setAttribute("aria-expanded", String(!frame.hidden));
  frame.title = zh ? "在线客服" : "Website chat";
  frame.contentWindow?.postMessage({
    type: "aixchat:appearance",
    locale: zh ? "zh-CN" : "en",
    theme: root.dataset.theme || "system",
    accent: "#0072ce",
    ink: "#ffffff",
  }, endpoint.origin);
}

function toggle() {
  if (!frame.isConnected) {
    frame.src = endpoint.href;
    document.body.append(frame);
  }
  frame.hidden = !frame.hidden;
  present();
  (frame.hidden ? launcher : frame).focus();
}

launcher.addEventListener("click", toggle);
frame.addEventListener("load", present);
window.addEventListener("message", (event) => {
  if (!frame.hidden && event.origin === endpoint.origin && event.source === frame.contentWindow
      && event.data?.type === "aixchat:close") toggle();
});
new MutationObserver(present).observe(document.documentElement, { attributeFilter: ["lang", "data-theme"] });
document.body.append(launcher);
present();
