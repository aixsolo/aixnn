import { chromium } from "playwright";
import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createHash } from "node:crypto";

const base = process.env.SITE_URL || "http://127.0.0.1:4186";
const apk = JSON.parse(readFileSync(new URL("./src/android-release.json", import.meta.url)));
const digest = bytes => createHash("sha256").update(bytes).digest("hex");
const bytes = process.env.APK_FILE ? readFileSync(process.env.APK_FILE) : Buffer.from("fixture");
if (process.env.APK_FILE) assert.equal(digest(bytes), apk.sha256);
const browser = await chromium.launch({ channel: "chrome" });
const info = { ...apk, version: "99.0.0", url: "/downloads/AixNN_99.0.0_arm64.apk", sizeBytes: bytes.length, sha256: digest(bytes) };
// Native Chrome downloads can bypass Playwright interception.
const server = createServer((req, res) => {
  if (req.url !== info.url) return res.writeHead(404).end();
  res.writeHead(200, { "Content-Type": "application/vnd.android.package-archive" }).end(bytes);
});
try {
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const origin = "http://127.0.0.1:" + server.address().port;
  const page = await browser.newPage({ locale: "en", viewport: { width: 390, height: 844 }, isMobile: true });
  page.setDefaultTimeout(12000);
  let downloads = 0;
  page.on("download", () => downloads++);
  await page.route("**/*", async route => {
    const url = new URL(route.request().url());
    if (url.origin !== origin) return route.abort();
    if (url.pathname === info.url) return route.continue();
    if (url.pathname === "/releases/github.json") return route.fulfill({ json: { android: info } });
    const response = await route.fetch({ url: base + url.pathname + url.search });
    await route.fulfill({ response });
  });
  await page.goto(origin + "/download/", { waitUntil: "domcontentloaded", timeout: 60000 });
  const link = page.locator('#mobile-packages a[href="' + info.url + '"]');
  const [download] = await Promise.all([page.waitForEvent("download"), link.click()]);
  assert.equal(download.url(), origin + info.url);
  assert.equal(download.suggestedFilename(), info.url.split("/").pop());
  assert.equal(digest(readFileSync(await download.path())), info.sha256);
  assert.equal(downloads, 1);
  console.log("Verified direct browser download from the APK URL, filename and saved bytes.");
} finally {
  server.close();
  await browser.close();
}
