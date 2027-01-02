import "./support.css";
import { mountMarketingChat } from "./marketing-chat.mjs";

const launch = document.createElement("button");
launch.type = "button";
launch.className = "site-support-launcher";
launch.textContent = /^zh/i.test(document.documentElement.lang || navigator.language) ? "在线客服" : "Chat";
launch.addEventListener("click", () => {
  launch.remove();
  mountMarketingChat({ siteId: "492bfa89-dde6-52dd-ba36-a6c941b538f9", openOnLoad: true });
}, { once: true });
document.body.append(launch);
