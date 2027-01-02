import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const browser = await chromium.launch({ channel: process.env.ADMIN_BROWSER_CHANNEL ?? "chrome" });
const origin = "https://fixture.invalid";
const expiresAt = new Date(Date.now() + 600_000).toISOString();
try {
  const ctx = await browser.newContext({ locale: "en-US", serviceWorkers: "block" });
  ctx.setDefaultTimeout(6000);
  const dashboard = await ctx.newPage();
  const other = await ctx.newPage();
  const errors = [];
  dashboard.on("pageerror", err => errors.push(err.message));
  const pending = new Map();
  let sshToken;
  const external = [];
  await ctx.route("**/*", async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== origin) {
      external.push([url.origin, request.resourceType()]);
      return route.fulfill({contentType: "text/html", body: "<p>Chat fixture</p>"});
    }
    const path = url.pathname;
    if (!path.startsWith("/v1/")) {
      const file = fileURLToPath(new URL("./dist" + path + (path.endsWith("/") ? "index.html" : ""), import.meta.url));
      return existsSync(file) ? route.fulfill({ path: file }) : route.fulfill({ status: 404, body: "" });
    }
    const id = request.headers().authorization?.slice(-1);
    if (path === "/v1/auth/me") {
      if (id === "A" || id === "C" || id === "D") await new Promise(resolve => pending.set(id, resolve));
      if (id === "D") return route.fulfill({ status: 401, json: { error: "expired" } });
      return route.fulfill({ json: {
        account_id: id, email: id + "@example.invalid", expires_at: expiresAt,
        password_configured: true, has_primary_device: id === "B",
      } });
    }
    if (path === "/v1/devices/100000000001/ssh-tokens") {
      if (request.method() === "GET") return route.fulfill({ json: sshToken ? [sshToken] : [] });
      assert.deepEqual(request.postDataJSON(), {
        expires_in_seconds: 0, never_expires: true, allow_native_ssh: true, allow_web_ssh: false,
      });
      sshToken = { id: "fixture", label: "SSH", token_prefix: "sample", allow_native_ssh: true,
        allow_web_ssh: false, expires_at: "9999-12-31T23:59:59Z", created_at: expiresAt };
      return route.fulfill({ json: { token_info: sshToken, web_url: "", direct_ssh_command: "ssh fixture.invalid" } });
    }
    if (path === "/v1/devices/100000000001/ssh-tokens/fixture") {
      assert.equal(request.method(), "PATCH");
      sshToken.label = request.postDataJSON().label;
      return route.fulfill({ status: 204 });
    }
    if (path === "/v1/devices/100000000001/ssh-tokens/fixture/revoke") {
      assert.equal(request.method(), "POST");
      sshToken.revoked_at = new Date().toISOString();
      return route.fulfill({ status: 204 });
    }
    if (path === "/v1/audit") return route.fulfill({ status: 503, json: { error: "unavailable" } });
    if (path === "/v1/devices/mine") return route.fulfill({ json: [{
      id: "100000000001", form_factor: "desktop", platform: "linux",
      display_name: "Machine-" + id, online: true, status: "active", allowed_owner_scopes: [],
    }] });
    return route.fulfill({ json: [] });
  });
  await other.goto(origin + "/terms/");
  const change = id => other.evaluate(value => localStorage.setItem("aixnn-web-session", JSON.stringify(value)),
    { accessToken: "fixture-" + id, expiresAt });
  const token = () => other.evaluate(() => JSON.parse(localStorage.getItem("aixnn-web-session"))?.accessToken);
  const release = async id => {
    assert(pending.has(id));
    const response = dashboard.waitForResponse(r => r.url().endsWith("/auth/me") &&
      r.request().headers().authorization.endsWith(id));
    pending.get(id)();
    await (await response).finished();
    await dashboard.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))));
  };
  await change("A");
  await dashboard.goto(origin + "/dashboard/");
  await dashboard.getByText("Machine-A", {exact: true}).first().waitFor();
  await change("B");
  await dashboard.getByText("B@example.invalid", {exact: true}).first().waitFor();
  await release("A");
  assert.equal(await token(), "fixture-B");
  assert.doesNotMatch(await dashboard.locator("body").innerText(), /Machine-A|A@example/);
  await dashboard.getByText("Machine-B", {exact: true}).first().waitFor();
  await dashboard.getByRole("button", { name: "SSH Token", exact: true }).first().click();
  await dashboard.getByText(/This account has a primary device/).waitFor();
  assert.equal(await dashboard.locator("#ssh-token-label, #ssh-token-user").count(), 0);
  await dashboard.selectOption("#ssh-token-ttl", "0");
  await dashboard.getByRole("button", { name: "Generate direct SSH" }).click();
  const command = dashboard.getByText("ssh fixture.invalid", {exact: true});
  await command.waitFor();
  await dashboard.getByRole("button", { name: "Edit note" }).click();
  await dashboard.getByLabel("Token label").fill("Muse");
  await dashboard.getByRole("button", { name: "Save", exact: true }).click();
  await dashboard.getByText("Muse", { exact: true }).waitFor();
  assert.equal(sshToken.label, "Muse");
  await dashboard.getByRole("button", { name: "Delete", exact: true }).click();
  await dashboard.getByRole("button", { name: "Delete and disconnect" }).click();
  await command.waitFor({ state: "detached" });
  assert.ok(sshToken.revoked_at);
  assert.equal(await dashboard.getByText("Muse", {exact:true}).count(), 0);
  await dashboard.getByText("Temp Access", {exact: true}).click();
  await dashboard.getByText(/on the target device/).first().waitFor();
  await change("C");
  await dashboard.getByText("Machine-C", {exact: true}).first().waitFor();
  const signOut = dashboard.getByRole("button", { name: "Sign out", exact: true });
  await signOut.click();
  await release("C");
  assert.equal(await token(), undefined);
  await signOut.waitFor({ state: "detached" });
  assert.doesNotMatch(await dashboard.locator("body").innerText(), /Machine-[ABC]/);
  assert.deepEqual(external, []);
  await dashboard.getByRole("button", { name: "Chat", exact: true }).click();
  await dashboard.frameLocator("#site-support-frame").getByText("Chat fixture").waitFor();
  assert.deepEqual(external, [["https://aixbm.com", "document"]]);
  // An old CLI verification response must not clear a newer login in another tab.
  await dashboard.goto(origin + "/cli-auth/");
  const request = dashboard.waitForRequest(r => r.url().endsWith("/auth/me"));
  await change("D");
  await request;
  await change("E");
  const email = dashboard.getByText("E@example.invalid", {exact: true});
  await email.waitFor();
  await release("D");
  assert.equal(await token(), "fixture-E");
  assert(await email.isVisible());
  await other.evaluate(() => localStorage.clear());
  await email.waitFor({ state: "detached" });
  assert.deepEqual(errors, []);
  console.log("Dashboard and CLI session isolation, partial outage, credentials and chat checks passed");
} finally {
  await browser.close();
}
