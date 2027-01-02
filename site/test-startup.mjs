import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { chromium } from "playwright";

const base = process.env.SITE_URL || "http://127.0.0.1:18655";
const apk = JSON.parse(readFileSync(new URL("./src/android-release.json", import.meta.url)));
const browser = await chromium.launch({ channel: "chrome" });
try {
  for (const mode of ["offline-assets", "offline-main", "retry", "no-js", "normal"]) {
    const page = await browser.newPage({
      viewport: { width: 390, height: 844 }, isMobile: true,
      locale: "zh-CN", javaScriptEnabled: mode !== "no-js",
    });
    const attempts = [];
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.route("**/*", route => {
      const url = new URL(route.request().url());
      if (url.origin !== base) return route.abort();
      if (mode === "offline-assets" && ["script", "stylesheet"].includes(route.request().resourceType())) return route.abort();
      if (url.pathname.startsWith("/assets/main-")) {
        attempts.push(url.pathname + url.search);
        if (mode === "offline-main" || (mode === "retry" && !url.search)) return route.abort();
      }
      return route.continue();
    });
    await page.goto(base + "/download/", { waitUntil: "domcontentloaded", timeout: 60000 });
    const fallback = mode.startsWith("offline") || mode === "no-js";
    const link = page.locator((fallback ? ".site-boot" : "#mobile-packages") + " a[download]");
    await link.waitFor({ timeout: 30000 });
    assert.equal(await link.getAttribute("href"), apk.url);
    assert.ok(!(await page.locator("body").innerText()).includes("重新加载Reload"));
    if (mode === "offline-main") {
      assert.equal(await page.locator(".boot-retry").innerText(), "重新加载");
      assert.ok((await page.locator(".site-boot").boundingBox()).height > 600);
    }
    if (mode === "retry") {
      for (const ext of ["js", "css"]) assert.equal(attempts.filter(s => s.endsWith("." + ext + "?retry=1")).length, 1);
      assert.equal(await page.locator(".site-boot").count(), 0);
    }
    assert.deepEqual(errors, []);
    console.log(mode, "passed", attempts);
    await page.close();
  }
} finally {
  await browser.close();
}
