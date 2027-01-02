// Run against a local production build. All network responses are fixtures.
import assert from "node:assert/strict";
import { chromium } from "playwright";
import { fileURLToPath } from "node:url";

const browser = await chromium.launch({ channel: process.env.ADMIN_BROWSER_CHANNEL ?? "chrome" });
try {
  const page = await browser.newPage({ locale: "zh-CN", viewport: {width: 390, height: 844} });
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", error => errors.push(error));
  await page.addInitScript(() => {
    localStorage.setItem("aixnn-locale", "zh-CN");
    localStorage.setItem("aixnn-web-session", JSON.stringify({accessToken: "fixture-token"}));
    Object.defineProperty(navigator, "clipboard", {value: {writeText: async text => {window.fixtureCopy = text;}}});
  });
  let node = null;
  const id = "00000000-0000-4000-8000-000000000001";
  const linkId = "00000000-0000-4000-8000-000000000099";
  const code = "a".repeat(43);
  let links = [
    {
      id: linkId,
      relay_node_id: id,
      relay_name: "Tokyo",
      endpoint: `wss://urelay-${id}.aixnn.com:8443/ws/orca`,
      personal: true,
      created_at: "2026-12-24T00:00:00Z",
      expires_at: null,
      revoked_at: null,
      active: true,
    },
  ];
  await page.route("**/*", async route => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    const json = data => route.fulfill({contentType:"application/json", body:JSON.stringify(data)});
    if (path === "/v1/auth/me") return json({account_id:"fixture",email:"test@example.org"});
    if (path === "/v1/orca/links") {
      assert.equal(req.headers().authorization, "Bearer fixture-token");
      return json({ items: links, platform_limit: 1, platform_active_count: 0 });
    }
    if (path === `/v1/orca/links/${linkId}/revoke`) {
      assert.equal(req.method(), "POST");
      links = links.map(item => item.id === linkId ? { ...item, active: false, revoked_at: "2026-12-24T00:01:00Z" } : item);
      return json({ id: linkId, revoked: true });
    }
    if (path.startsWith("/v1/personal-relay")) {
      assert.equal(req.headers().authorization, "Bearer fixture-token");
      if (req.method() === "GET") return json(node);
      const body = req.postDataJSON();
      if (path === "/v1/personal-relay") {
        // Zero-form creation sends an empty object without requiring name/ip/port upfront.
        assert.deepEqual(body, {});
        node = {
          id, name: "个人中继", address: "pending:8443", ip: null, port: 8443,
          enabled: true, installed: false, online: false, devices: 0,
          cloudflare_tls: true,
          hostname: `urelay-${id}.aixnn.com`,
          public_port: 8443,
          orca_endpoint: `wss://urelay-${id}.aixnn.com:8443/ws/orca`,
        };
        return json({ code, id, name: "个人中继", port: 8443 });
      }
      assert.equal(path, "/v1/personal-relay/" + node.id);
      if (body.update) {
        const nextName = body.update.name ?? node.name;
        const nextIp = body.update.ip ?? node.ip;
        const nextPort = body.update.port ?? node.port;
        const portChanged = nextPort !== node.port;
        node = {
          ...node,
          name: nextName,
          ip: nextIp,
          port: nextPort,
          address: `${nextIp || "pending"}:${nextPort}`,
          public_port: nextPort === 443 ? 443 : 8443,
          orca_endpoint: nextPort === 443 ? `wss://urelay-${id}.aixnn.com/ws/orca` : `wss://urelay-${id}.aixnn.com:${nextPort}/ws/orca`,
          ...(portChanged ? { installed: false, online: false } : {}),
        };
        return json(portChanged ? { id: node.id, code } : { id: node.id, name: nextName });
      }
      if (body === "remove") node = null;
      else node.enabled = body === "enable";
      return json({});
    }
    if (path.startsWith("/v1/")) return json([]);
    const file = path === "/dashboard/" ? "dashboard/index.html" : path.slice(1);
    return route.fulfill({path:fileURLToPath(new URL("./dist/"+file,import.meta.url))});
  });
  await page.goto("https://fixture.invalid/dashboard/");
  const click = name => page.getByText(name, {exact: true}).click();
  await click("账号设置");
  await click("常规");
  // One-click create jumps directly to install command without any upfront form.
  await click("创建节点");
  await page.getByRole("dialog", { name: "安装转发节点" }).waitFor();
  await click("复制安装命令");
  assert.equal(await page.evaluate(() => window.fixtureCopy), "curl -fsSL https://aixnn.com/install.sh | bash -s -- --personal-relay " + id + "." + code);
  // Simulate VPS auto-enrollment resolving IPv4 and hostname.
  node.installed = node.online = true;
  node.ip = "1.2.3.4";
  node.address = "1.2.3.4:8443";
  node.name = "Tokyo";
  node.latency_ms = 27;
  node.environment = { os: "Debian 12", release: "6.1", arch: "x86_64" };
  await click("查看节点详情");
  await page.getByRole("dialog", { name: "Tokyo" }).waitFor();
  const details = page.getByRole("dialog", { name: "Tokyo" });
  await details.getByText("在线", {exact: true}).waitFor();
  await details.getByText("Cloudflare 受信任证书（无需自签）", {exact: true}).waitFor();
  await details.getByText("27 ms", {exact: true}).waitFor();
  await details.getByText("Debian 12 6.1 x86_64", {exact: true}).waitFor();
  await details.getByText(`wss://urelay-${id}.aixnn.com:8443/ws/orca`, {exact: true}).waitFor();
  assert.equal(await page.locator("code").filter({hasText: code}).count(), 0);
  // Edit name without reinstalling.
  await click("编辑节点");
  await page.getByLabel("节点名称").fill("Tokyo Pro");
  await click("保存配置");
  await page.getByRole("dialog", { name: "Tokyo Pro" }).waitFor();
  // Inspect issued permanent Orca link and manually revoke it.
  await click("Orca 配对与链接");
  const orcaDialog = page.getByRole("dialog", { name: "Orca 配对与链接" });
  await orcaDialog.getByText("永久有效", {exact: true}).waitFor();
  await orcaDialog.getByText("生效中", {exact: true}).waitFor();
  await orcaDialog.getByText("吊销", {exact: true}).click();
  await orcaDialog.getByText("已吊销", {exact: true}).waitFor();
  await orcaDialog.getByText("返回", {exact: true}).click();
  await click("停用");
  await click("启用");
  // Change port regenerates install command.
  await click("编辑节点");
  await page.getByLabel("转发端口（UDP 与 TCP）").fill("443");
  await click("保存配置");
  await page.getByText(/等待服务器安装/).waitFor();
  await click("取消安装");
  await click("确认移除");
  await page.getByText("创建节点", {exact: true}).waitFor();
  assert.equal(node, null);
  assert.deepEqual(errors, []);
  console.log("Personal relay settings passed");
} finally { await browser.close(); }
