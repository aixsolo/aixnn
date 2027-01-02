// Run from the repository root with PLAYWRIGHT_PATH pointing to Playwright.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { build } from "esbuild";

const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT_PATH || "playwright");
const { outputFiles } = await build({
  entryPoints: ["tauri/src/main.tsx"], bundle: true, write: false, minify: false,
  format: "esm", jsx: "automatic", outfile: "app.js",
  loader: { ".webp": "dataurl", ".svg": "dataurl", ".woff2": "dataurl", ".png": "dataurl" },
});
const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || "chrome" });
try {
  for (const locale of ["zh-CN", "en-US"]) for (const scenario of ["locked", "offline", "revoked", "ready"]) {
    const page = await browser.newPage({ locale, viewport: {width: 980, height: 670},
      userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15" });
    const errors = [];
    page.on("pageerror", error => { errors.push(error.message); console.error(error.stack || error.message); });
    page.setDefaultTimeout(12000);
    await page.route("**/*", route => route.request().isNavigationRequest()
      ? route.fulfill({contentType: "text/html", body: '<div id="root"></div>'})
      : route.abort());
    await page.goto("http://localhost/");
    await page.evaluate(scenario => {
      const restored = scenario !== "locked";
      window.isTauri = true;
      window.calls = [];
      window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener() {} };
      window.__TAURI_INTERNALS__ = {
        metadata: { currentWindow: { label: "main" }, currentWebview: {label:"main"} },
        transformCallback() { return 1; }, unregisterCallback() {},
        async invoke(cmd, args) {
          window.calls.push([cmd, args?.interactive]);
          switch (cmd) {
            case "start_local_device": return new Promise(resolve => { window.respond = resolve; });
            case "control_plane_config": return {authenticated: restored, base_url: "https://aixnn.com",
              email: "restore@example.invalid", account_id: "saved", expires_at: "2099-01-01T00:00:00Z"};
            case "control_plane_logout": return {remote_cleanup_pending: false};
            case "control_plane_account_profile":
              if (scenario === "revoked") throw "Control plane request failed (401)";
              if (scenario === "offline" && window.calls.filter(([cmd]) => cmd === "control_plane_account_profile").length === 1)
                throw new Error("Unable to reach control plane");
              return {email:"restore@example.invalid", account_id:"saved", password_configured:true,
                expires_at:"2099-01-01T00:00:00Z"};
            case "local_device_owner": return null;
            case "local_snapshot": return {device_id: "123456789123", device_status: "Unclaimed", receive_enabled:false};
            case "plugin:app|version": return "0.1.9";
            case "plugin:window|is_maximized": return false;
            case "plugin:event|listen": return 1;
            case "plugin:event|unlisten": return;
            case "plugin:deep-link|get_current": return [];
            case "discover_lan_devices": case "recently_connected_devices": case "local_accounts":
            case "local_access_grants": case "recent_audit": case "active_remote_devices":
            case "active_remote_sessions": return [];
            default: throw new Error("not available in this fixture: " + cmd);
          }
        }
      };
    }, scenario);
    await page.addStyleTag({ content: outputFiles.find(f => f.path.endsWith(".css")).text });
    await page.addScriptTag({ type: "module", content: outputFiles.find(f => f.path.endsWith(".js")).text });
    const enable = page.getByRole("button", { name: /启用此设备|Enable this device/ });
    const requests = () => page.evaluate(() => window.calls.filter(([cmd]) => cmd === "start_local_device").map(([, interactive]) => interactive));
    await enable.waitFor();
    assert(await enable.isDisabled());
    assert.deepEqual(await requests(), [false]);
    if (scenario === "ready" || scenario === "revoked") {
      await page.evaluate(() => window.respond("ready"));
      await page.waitForFunction(() => window.calls.some(([cmd]) => cmd === "local_snapshot"));
      if (scenario === "ready") {
        await page.locator(".titlebar-account.is-signed-in").waitFor();
        assert.equal(await page.evaluate(() => window.calls.some(([cmd]) => cmd === "control_plane_logout")), false);
      } else {
        await page.waitForFunction(() => window.calls.some(([cmd]) => cmd === "control_plane_logout"));
        assert.equal(await page.locator(".titlebar-account.is-signed-in").count(), 0);
      }
      assert.deepEqual(await requests(), [false]);
      assert.deepEqual(errors, []);
      await page.close();
      continue;
    }
    if (scenario === "offline") {
      await page.evaluate(() => window.respond("account_ready"));
      await page.locator(".titlebar-account.is-signed-in").waitFor();
      await page.getByText(/正在自动重连|Reconnecting automatically/).waitFor();
      await page.getByText(/已恢复登录|Signed in\. Enable/).waitFor();
      assert.equal(await page.evaluate(() => window.calls.some(([cmd]) =>
        ["local_snapshot", "control_plane_logout", "recently_connected_devices"].includes(cmd))), false);
      assert.deepEqual(await requests(), [false]);
      await enable.click();
      await page.evaluate(() => window.respond("account_ready"));
      await page.getByText(/已恢复登录|Signed in\. Enable/).waitFor();
      assert.deepEqual(await requests(), [false, true]);
      assert.deepEqual(errors, []);
      await page.close();
      continue;
    }
    await page.evaluate(() => window.respond("locked"));
    await enable.click();
    assert.deepEqual(await requests(), [false, true]);
    await page.evaluate(() => window.respond("locked"));
    await page.waitForFunction(() => !document.querySelector(".home-keychain button").disabled);
    await page.evaluate(() => {
      window.dispatchEvent(new Event("focus"));
      window.dispatchEvent(new Event("online"));
    });
    assert.deepEqual(await requests(), [false, true]);
    assert.equal(await page.evaluate(() => window.calls.some(([cmd]) =>
      ["control_plane_config", "recently_connected_devices", "local_snapshot"].includes(cmd))), false);
    await enable.click();
    await page.evaluate(() => window.respond("ready"));
    await page.waitForFunction(() => window.calls.some(([cmd]) => cmd === "local_snapshot"));
    await page.locator(".device-id").filter({hasText:"123456789123"}).first().waitFor().catch(async error => {
      console.error(await page.evaluate(() => document.body.innerText.slice(0, 350)));
      throw error;
    });
    assert.deepEqual(await requests(), [false,true,true]);
    assert.deepEqual(errors, []);
    await page.close();
  }
  console.log("Mac startup, silent sign-in, revoked sessions, independent account restore, network retry, denied access, focus/online and explicit retry passed in both locales.");
} finally {
  await browser.close();
}
