import { chromium } from "playwright";
import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
const apk = JSON.parse(readFileSync(new URL("./src/android-release.json", import.meta.url)));
const base = process.env.SITE_URL || "http://127.0.0.1:4186";
const browser = await chromium.launch({ channel: "chrome" });
try {
  for (const [locale, width] of [["zh-CN", 390], ["en", 1280]]) {
    const page = await browser.newPage({ locale, viewport: { width, height: 844 } });
    await page.route("**/*", route => new URL(route.request().url()).origin === base ? route.continue() : route.abort());
    await page.goto(base + "/download/", { waitUntil: "domcontentloaded", timeout: 60000 });
    const section = page.locator("#mobile-packages");
    await section.waitFor();
    assert.equal(await section.getByRole("heading", { name: "Android" }).isVisible(), true);
    assert.equal(await section.getByRole("heading", { name: "iOS" }).isVisible(), true);
    assert.equal(await section.locator("a[download]").getAttribute("href"), apk.url);
    assert.match(await section.innerText(), /TestFlight/);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
    await page.locator("#desktop-packages a[download], #desktop-packages a[href*='/downloads/']").first().waitFor();
    const desktop = page.locator("#desktop-packages");
    assert.doesNotMatch(await section.innerText() + await desktop.innerText(), /SHA-256/);
    const cards = desktop.locator(".download-option");
    assert.ok(await cards.count() > 0);
    for (const card of await cards.all()) {
      const url = await card.locator("a[download]").getAttribute("href");
      await card.locator('button[aria-haspopup="dialog"]').click();
      const drawer = page.getByRole("dialog");
      assert.ok((await drawer.locator("h2").last().innerText()).includes(await card.locator("h3").innerText()));
      const command = await drawer.locator("pre").first().innerText();
      assert.ok(command.includes(url));
      const checksum = drawer.locator("details code");
      assert.equal(await checksum.isVisible(), false);
      await drawer.locator("summary").click();
      assert.match(await checksum.innerText(), /^[a-f0-9]{64}$/);
      assert.ok(command.includes(await checksum.innerText()));
      assert.equal(await drawer.evaluate(el => el.scrollWidth > el.clientWidth), false);
      await page.keyboard.press("Escape");
      await drawer.waitFor({ state: "hidden" });
    }
    console.log(width, await cards.count(), "desktop drawers and mobile links passed");
    await page.close();
  }
} finally {
  await browser.close();
}
