// Run from the repository root with PLAYWRIGHT_PATH set to a Playwright install.
import { build } from 'esbuild';
import { createRequire } from 'node:module';
import assert from 'node:assert/strict';

const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT_PATH || 'playwright');
const { outputFiles } = await build({
  stdin: {
    resolveDir: process.cwd() + '/tauri',
    loader: 'tsx',
    contents: `
      import "./src/styles.css";
      import "./src/themes.css";
      import "./src/features/Settings.css";
      import { useState } from "react";
      import { createRoot } from "react-dom/client";
      import { I18nProvider } from "./src/i18n";
      import "./src/features/ConnectionControls.css";
      import { ConnectionInvitation } from "./src/features/ConnectionConsent";
      import { PrimaryDeviceSettings } from "./src/features/PrimaryDeviceSettings";
      import { ToolAuthorization, connectionCredential } from "./src/features/ToolAuthorization";
      function Fixture() {
        const [open, setOpen] = useState(false);
        if (location.search.startsWith("?target")) {
          const eligible = location.search === "?target";
          return <main className="control-overlay"><ConnectionInvitation
            status={{
              pending_requester: "owner",
              pending_direct_session: "test-only",
              pending_capability: "device.connect",
              pending_requested_tool: "desktop",
              pending_one_time_invitation: true,
              pending_remember_device_id: eligible ? "111111111111" : null,
              pending_remember_device_name: eligible ? "MacAir" : null,
              pending_expires_at: new Date(Date.now()+60000).toISOString(),
            }}
            busy={false} error="" onDecline={() => window.choices.push("decline")}
            onAccept={(permissions, ai, usb, remember) => window.choices.push([permissions.desktop, permissions.audio, !!remember])} /></main>;
        }
        if (location.search === "?tools") return <main style={{width:"100%", maxWidth:460}}>
          {[true, false].map(owned => <section key={String(owned)} data-owned={String(owned)}>
            <ToolAuthorization sameAccount={owned} saved={false} busy={false}
              credential="unused" onCredential={() => {}}
              connect={mode => window.modes.push([mode, connectionCredential(mode, "unused")])}/>
          </section>)}
        </main>;
        return <main className="content" style={{height:"100dvh"}}>
          <PrimaryDeviceSettings prompt deviceId="222222222222" accountHasPassword={true} />
          <div className={open ? "settings-page has-primary-page" : "settings-page"}>
            <div className="settings-tabs-bar">Security</div>
            <div id="settings-panel-security" className="settings-panel-stack">
              <section style={{height:650}}>Settings</section>
              <PrimaryDeviceSettings onPageChange={setOpen} deviceId="222222222222" accountHasPassword={true} />
              <section style={{height:300}}>Audit</section>
            </div>
          </div>
        </main>;
      }
      createRoot(document.getElementById("root")).render(<I18nProvider><Fixture /></I18nProvider>);
    `,
  },
  bundle: true, write: false, minify: true, jsx: 'automatic', outfile: 'viewer.js',
  loader: { '.webp': 'dataurl', '.svg': 'dataurl', '.woff2': 'dataurl', '.png': 'dataurl' },
});

const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const page = await browser.newPage({ viewport: { width: 360, height: 740 }, locale: process.env.TEST_LOCALE || 'zh-CN', isMobile: true, hasTouch: true });
  page.setDefaultTimeout(6000);
  page.on('pageerror', console.error);
  await page.route('http://localhost/**', route => route.fulfill({ contentType: 'text/html', body: '<meta name="viewport" content="width=device-width"><div id="root"></div>' }));
  await page.goto('http://localhost/');
  await page.evaluate(() => {
    let primary = '111111111111';
    window.requests = [];
    window.decisions = [];
    window.__TAURI_INTERNALS__ = { invoke: async (cmd, args) => {
      if (cmd === 'primary_device_status') return {
        primary_device_id: primary, primary_device_name: 'Pixel 9 Pro', eligible: true, is_primary: primary === '222222222222',
        devices: [{device_id: '111111111111', display_name: 'Office laptop'}], requests: window.requests, password_configured: true, totp_enabled: true,
      };
      if (cmd === 'decide_primary_device_request') {
        window.decisions.push([args.requestId, args.decision]);
        window.requests = window.requests.filter(request => request.id !== args.requestId);
      }
      if (cmd === 'request_primary_recovery_code') return;
      if (cmd === 'set_primary_device') {
        if (args.recoveryCode !== '012345') throw 'primary_recovery_invalid';
        primary = args.targetDeviceId;
      }
    } };
  });
  await page.addStyleTag({ content: outputFiles.find(f => f.path.endsWith('.css')).text });
  await page.addScriptTag({ content: outputFiles.find(f => f.path.endsWith('.js')).text });
  const button = name => page.getByRole('button', { name });
  // A non-primary target can answer its own incoming requests. A source cannot
  // approve its outgoing requests or the separate one-time primary prompt.
  await page.evaluate(() => {
    const request = {
      source_device_id: '333333333333', source_display_name: 'MacAir',
      target_device_id: '222222222222', target_display_name: 'Winx99',
      state: 'pending', scope: { capability: 'device.connect', requested_tool: 'desktop' },
    };
    window.requests = [
      { ...request, id: 'outgoing', source_device_id: '222222222222', target_device_id: '333333333333' },
      { ...request, id: 'primary-only', one_time: true },
      { ...request, id: 'incoming', one_time: false },
    ];
    window.dispatchEvent(new Event('primary-request-changed'));
  });
  await page.locator('.primary-device-prompt').getByRole('button', { name: /始终允许|Always allow/ }).click();
  await page.locator('.primary-device-prompt').waitFor({ state: 'hidden' });
  assert.deepEqual(await page.evaluate(() => window.decisions), [['incoming', 'approve_always']]);
  await page.evaluate(() => { window.requests = []; window.decisions = []; });
  const change = button(/更换主设备|Change primary device/);
  await change.scrollIntoViewIfNeeded();
  const scroll = () => page.locator('.content').evaluate(el => el.scrollTop);
  const original = await scroll();
  assert(original > 0);
  await change.click();
  const back = button(/返回|Back/);
  await back.waitFor();
  await page.waitForFunction(() => document.activeElement === document.querySelector(".primary-device-nav button"));
  assert(await page.locator('.settings-tabs-bar').isHidden());
  await page.locator('.help-trigger').first().tap();
  const tip = await page.getByRole('tooltip').boundingBox();
  assert(tip && tip.x >= 0 && tip.x + tip.width <= 360);
  await page.locator('.help-trigger').first().tap();
  await page.getByRole('tooltip').waitFor({ state: 'hidden' });
  await back.click();
  await change.waitFor();
  await page.waitForFunction(y => document.querySelector('.content').scrollTop === y, original);
  await change.click();
  await button(/发送邮箱验证码|Send email code/).click();
  const code = page.locator('input[autocomplete="one-time-code"]');
  const confirm = button(/确认将本机设为主设备|Confirm this device as primary/);
  if (process.env.SCREENSHOT) await page.screenshot({path: process.env.SCREENSHOT});
  await code.fill('12345');
  assert(await confirm.isDisabled());
  await code.fill('123456');
  await confirm.click();
  await page.getByText(/验证码错误|Incorrect or expired/).waitFor();
  await code.fill('012345');
  await confirm.click();
  await page.locator('.primary-device-badge').first().waitFor();
  await page.getByText(/已更换主设备|Primary device changed/).waitFor();
  await page.setViewportSize({ width: 980, height: 680 });
  await change.click();
  await page.locator('.help-trigger').last().hover();
  await page.getByRole('tooltip').waitFor();
  await page.getByRole('searchbox').fill('Office');
  await page.getByRole('combobox').selectOption('111111111111');
  await button(/检查更换|Review switch/).click();
  await page.locator('input[name="password"]').waitFor();
  await page.keyboard.press('Escape');
  await change.waitFor();
  await page.setViewportSize({ width: 320, height: 740 });
  await page.evaluate(() => {
    const request = {
      source_device_id: '111111111111', source_display_name: 'Office laptop',
      target_device_id: '222222222222', target_display_name: 'Studio',
      state: 'pending', scope: { capability: 'device.connect', requested_tool: 'terminal' },
    };
    window.requests = [
      { ...request, id: 'regular', one_time: false },
      { ...request, id: 'single', one_time: true },
      { ...request, id: 'cancel', one_time: false },
    ];
    window.dispatchEvent(new Event('primary-request-changed'));
  });
  const actions = page.locator('.primary-device-prompt .primary-device-decisions button');
  await actions.first().waitFor();
  assert.match(await actions.first().innerText(), /^(始终允许|Always allow)$/);
  assert.equal(await actions.first().getAttribute('class'), 'primary');
  assert.match(await actions.last().innerText(), /取消|Cancel/);
  assert.equal(await actions.last().getAttribute('class'), 'text-button');
  assert((await actions.first().boundingBox()).width > (await actions.last().boundingBox()).width);
  await actions.first().click();
  await button(/^(允许一次|Allow once)$/).waitFor();
  await actions.first().click();
  await button(/^(始终允许|Always allow)$/).waitFor();
  await actions.last().click();
  await page.locator('.primary-device-prompt').waitFor({ state: 'hidden' });
  assert.deepEqual(await page.evaluate(() => window.decisions), [
    ['regular', 'approve_always'], ['single', 'approve_once'], ['cancel', 'deny'],
  ]);
  await page.goto('http://localhost/?tools');
  await page.evaluate(() => { window.modes = []; });
  await page.addStyleTag({ content: outputFiles.find(f => f.path.endsWith('.css')).text });
  await page.addScriptTag({ content: outputFiles.find(f => f.path.endsWith('.js')).text });
  const owned = page.locator('[data-owned="true"]');
  const other = page.locator('[data-owned="false"]');
  const once = owned.getByRole('button', { name: /申请允许一次|Request once/ });
  const ongoing = owned.getByRole('button', { name: /申请始终允许|Request ongoing access/ });
  await once.waitFor();
  await ongoing.waitFor();
  assert.equal(await other.locator('.tool-authorization-requests button').count(), 1);
  for (const width of [320, 900]) {
    await page.setViewportSize({ width, height: 720 });
    for (const button of [once, ongoing]) {
      const box = await button.boundingBox();
      assert(box && box.x >= 0 && box.x + box.width <= width);
    }
  }
  assert.deepEqual(await page.evaluate(() => window.modes), []);
  await once.click();
  await ongoing.click();
  await other.locator('.tool-authorization-requests button').click();
  assert.deepEqual(await page.evaluate(() => window.modes), [
    ['invitation', null], ['same_account', null], ['invitation', null],
  ]);
  for (const eligible of [true, false]) {
    await page.goto('http://localhost/?target' + (eligible ? '' : '-external'));
    await page.evaluate(() => { window.choices = []; });
    await page.addStyleTag({ content: outputFiles.find(f => f.path.endsWith('.css')).text });
    await page.addScriptTag({ content: outputFiles.find(f => f.path.endsWith('.js')).text });
    const footer = page.locator('.connection-invitation-footer');
    await footer.waitFor();
    const always = footer.getByRole('button', { name: /始终允许|Always allow/ });
    assert.equal(await always.count(), eligible ? 1 : 0);
    if (!eligible) continue;
    await page.getByText(/MacAir/).first().waitFor();
    for (const [width, height] of [[320, 388], [345, 420], [420, 640]]) {
      await page.setViewportSize({ width, height });
      const boxes = await footer.locator('button').evaluateAll(items => items.map(item => {
        const { x, y, right, bottom } = item.getBoundingClientRect();
        return { x, y, right, bottom, clipped: item.scrollWidth > item.clientWidth + 1 };
      }));
      assert.equal(boxes.length, 3);
      assert(boxes.every(b => b.x >= 0 && b.bottom <= height && b.right <= width && !b.clipped
        && Math.abs(b.y - boxes[0].y) < 1), JSON.stringify(boxes));
      if (process.env.TARGET_SCREENSHOT && width === 345) await page.screenshot({ path: process.env.TARGET_SCREENSHOT });
    }
    await always.click();
    await footer.getByRole('button', { name: /允许一次|Allow once/ }).click();
    const files = page.getByText(/^(文件传输|File transfer)$/).first();
    await files.click();
    assert(await always.isDisabled());
    await files.click();
    assert(await always.isEnabled());
    await footer.getByRole('button', { name: /拒绝|Decline/ }).click();
    assert.deepEqual(await page.evaluate(() => window.choices), [[true, true, true], [true, true, false], 'decline']);
  }
  console.log('Primary recovery, target consent, transfer navigation and approval prompts passed');
} finally {
  await browser.close();
}
