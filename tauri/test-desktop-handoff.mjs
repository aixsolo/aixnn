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
      import { createRoot } from "react-dom/client";
      import { I18nProvider } from "./src/i18n";
      import { RemoteSessionWindow } from "./src/features/RemoteSessionWindow";
      createRoot(document.getElementById("root")).render(<I18nProvider><RemoteSessionWindow /></I18nProvider>);
    `,
  },
  bundle: true, write: false, minify: true, jsx: 'automatic', outfile: 'viewer.js',
  loader: { '.webp': 'dataurl', '.svg': 'dataurl', '.woff2': 'dataurl', '.png': 'dataurl' },
});

// Use the real React tree, Tauri client, decoder and canvas. Stub only the IPC boundary.
function nativeBridge() {
  const handlers = new Map();
  const events = {};
  let nextId = 0;
  const session = { id: 'stream-1', state: 'direct_pinned', path_attempts: [] };
  const tab = { device_id: '111111111111', device_name: 'Display', session, tool: 'desktop', pending: true, tab_id: session.id };
  window.signals = [];
  window.connects = [];
  window.presenceChecks = 0;
  window.released = [];
  window.audioOps = [];
  window.snapshots = [];
  window.subscriptions = 0;
  const view = { ...tab, tool: 'view', device_name: 'Second', device_id: '333333333333',
    session: { ...session, id: 'stream-2' }, tab_id: 'stream-2' };
  window.addTab = () => {
    window.sendPicture = undefined;
    events['aixnn-remote-tabs-updated']({ payload: { ...tab, tabbed: true, active_tab_id: session.id,
      tabs: [{ ...tab, pending: false }, view] } });
  };
  window.replaceSession = id => {
    window.sendPicture = undefined;
    const fresh = { ...tab, tab_id: id, session: { ...session, id }, pending: false };
    events['aixnn-remote-tabs-updated']({ payload: { ...fresh, tabbed: true, active_tab_id: id, tabs: [fresh] } });
  };
  window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener() {} };
  window.__TAURI_INTERNALS__ = {
    metadata: { currentWindow: { label: 'remote-session-control-hub' } },
    transformCallback(fn) { handlers.set(++nextId, fn); return nextId; },
    unregisterCallback(id) { handlers.delete(id); },
    async invoke(name, args) {
      switch (name) {
        case 'remote_session_window_context': return { ...tab, tabbed: true, active_tab_id: session.id, tabs: [tab] };
        case 'list_device_remarks': return {};
        case 'control_plane_owned_devices':
          window.presenceChecks++;
          if (window.holdPresence) await new Promise(resolve => { window.releasePresence = resolve; });
          return [{ id: tab.device_id, status: 'active', online: window.online, connection_ready: window.ready }];
        case 'local_snapshot': return { device_id: '222222222222' };
        case 'close_remote_ctun_session': window.released.push(args.ctunId); return;
        case 'get_remote_device_info':
          if (window.failStream) { window.failStream = false; throw 'QUIC write: closed stream'; }
          if (window.failPoll) { window.failPoll = false; throw 'Connection is closed'; }
          return { name: 'Display', os: 'windows', permissions: { desktop: true, audio: true, microphone: true } };
        case 'list_native_audio_outputs': case 'get_remote_session_metrics': return [];
        case 'list_remote_ctun_displays': return [{ index: 0, width: 80, height: 60, primary: true }];
        case 'open_native_audio_output':
          window.audioOps.push({ op: 'open', device: args.deviceId });
          return { id: 'out-' + window.audioOps.length };
        case 'close_native_audio_output': window.audioOps.push({ op: 'close' }); return;
        case 'remote_ctun_audio': {
          const r = args.request;
          window.audioOps.push({ op: r.operation, source: r.source, session: r.ctun_id });
          return { ...r, state: 'running', samples: [], sample_rate: 48000, channels: 2, sequence: 0 };
        }
        case 'stream_system_audio':
          window.audioOps.push({ op: 'stream', session: args.ctunId });
          return new Promise((_, reject) => { window.dropAudio = reject; });
        case 'connect_device':
          window.connects.push({ time: performance.now(), mode: args.mode });
          if (window.recoverOnFirstAttempt) return { session: { ...session, id: 'recovered' } };
          if (window.connects.length === 1) throw 'Control plane request failed (429) retry_after=2';
          if (window.connects.length === 3) throw 'Control plane request failed (429) retry_after=1';
          return { session: { ...session, id: window.connects.length === 2 ? 'recovered' : 'unattached' } };
        case 'attach_remote_control_tab': {
          if (args.ctunId === 'unattached') throw 'Device connection authorization expired';
          window.sendPicture = undefined;
          const fresh = { ...tab, tab_id: args.ctunId, session: { ...session, id: args.ctunId }, pending: false };
          return { ...fresh, tabbed: true, active_tab_id: fresh.tab_id, tabs: [fresh] };
        }
        case 'run_remote_ctun_desktop_frame':
          window.snapshots.push(args.request);
          return new Promise(resolve => {
            window.finishSnapshot = () => resolve({
              width: 1, height: 1, sequence: 0, captured_at_micros: 0, stride: 4,
              pixel_format: 0, pixels: [0, 0, 255, 255],
            });
          });
        case 'stream_desktop':
          window.subscriptions++;
          window.activeStream = args.ctunId;
          window.sendPicture = async () => {
            const sample = document.createElement('canvas');
            sample.width = 80;
            sample.height = 60;
            const ctx = sample.getContext('2d');
            ctx.fillStyle = '#33cc55';
            ctx.fillRect(0, 0, 80, 60);
            const jpeg = await new Promise(resolve => sample.toBlob(resolve, 'image/jpeg'));
            const bytes = new Uint8Array(jpeg.size + 5);
            bytes.set([1, 0, 80, 0, 60]);
            bytes.set(new Uint8Array(await jpeg.arrayBuffer()), 5);
            args.channel.onmessage(bytes.buffer);
          };
          return new Promise(() => {});
        case 'ack_remote_session_window_ready': {
          const second = args.ctunId === 'stream-2';
          const canvas = document.querySelectorAll('canvas.connected-desktop')[second ? 1 : 0];
          const green = canvas?.getContext('2d').getImageData(0, 0, 1, 1).data[1];
          window.signals.push({ id: args.ctunId, green, waiting: !!document.querySelector('.remote-desktop-stage-status') });
          if (second) events['aixnn-remote-tabs-updated']({ payload: { ...view, tabbed: true,
            active_tab_id: view.tab_id, tabs: [tab, view].map(t => ({ ...t, pending: false })) } });
          return;
        }
        case 'plugin:event|listen': events[args.event] = handlers.get(args.handler); return args.handler;
        case 'plugin:window|is_fullscreen':
        case 'plugin:window|is_maximized':
        case 'plugin:window|is_minimized': return false;
        case 'plugin:window|scale_factor': return 2;
        case 'plugin:window|inner_size': return { width: 2640, height: 1560 };
        case 'plugin:window|current_monitor': return null;
        case 'plugin:window|set_size': window.restored = { width: args.value.size.width, height: args.value.size.height }; return;
        case 'plugin:window|destroy': window.closedSize = localStorage.getItem('aixnn.remoteControl.windowSize'); return;
      }
    },
  };
  window.nativeClose = () => events['tauri://close-requested']?.({});
}
const browser = await chromium.launch(process.env.CHROME_EXECUTABLE
  ? { executablePath: process.env.CHROME_EXECUTABLE }
  : { channel: process.env.CHROME_CHANNEL || "chrome" });
try {
  const page = await browser.newPage({ viewport: { width: 1600, height: 1000 } });
  // Use Playwright's default action timeout for renderer startup during
  // concurrent builds. The retry and cooldown assertions use their own clocks.
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.route('http://localhost/**', route => route.fulfill({ contentType: 'text/html', body: '<div id="root"></div>' }));
  await page.addInitScript(nativeBridge);
  for (let attempt = 0; attempt < 2; attempt++) {
    await page.goto('http://localhost/?open=' + attempt + '#remote-session');
    await page.addStyleTag({ content: outputFiles.find(f => f.path.endsWith('.css')).text });
    await page.addScriptTag({ content: outputFiles.find(f => f.path.endsWith('.js')).text });
    await page.waitForFunction(() => typeof window.sendPicture === 'function');
    assert.deepEqual(await page.evaluate(() => window.signals), [], 'never reveal a window on connection alone');
    assert.deepEqual(await page.evaluate(() => window.audioOps), [], 'wait for picture before system audio');
    assert.equal(await page.locator('.remote-desktop-stage-status, .collaboration-stage [role=status]').count(), 0);
    await page.evaluate(() => {
      const decode = window.createImageBitmap.bind(window);
      window.createImageBitmap = async (...args) => {
        await new Promise(resolve => { window.releasePicture = resolve; });
        window.createImageBitmap = decode;
        return decode(...args);
      };
      return window.sendPicture();
    });
    await page.waitForFunction(() => typeof window.releasePicture === 'function');
    assert.equal(await page.evaluate(() => window.signals.length), 0, 'encoded bytes alone must never expose the desktop');
    assert.equal(await page.locator('.remote-stage-fit-wrap[aria-busy=true]').count(), 1);
    await page.evaluate(() => window.releasePicture());
    await page.waitForFunction(() => window.signals.length);
    await page.waitForFunction(() => window.audioOps.some(a => a.op === 'stream'));
    assert.deepEqual(await page.evaluate(() => window.audioOps), [
      { op: 'open', device: '' }, { op: 'start', source: 'system', session: 'stream-1' },
      { op: 'stream', session: 'stream-1' },
    ], 'system audio starts once on the default device, never the microphone');
    if (!attempt) {
      await page.evaluate(() => window.dropAudio('System audio interrupted'));
      await page.waitForFunction(() => window.audioOps.filter(a => a.op === 'stream').length === 2);
      assert.deepEqual(await page.evaluate(() => window.audioOps.map(a => a.op)),
        ['open', 'start', 'stream', 'close', 'stop', 'open', 'start', 'stream'], 'close stale routes before recovery');
      await page.locator('.remote-tab-audio.is-on').click();
      await page.waitForFunction(() => window.audioOps.some(a => a.op === 'stop'));
      await page.evaluate(() => window.sendPicture());
      await page.waitForTimeout(850);
      assert.deepEqual(await page.evaluate(() => window.audioOps.map(a => a.op).slice(5)), ['open', 'start', 'stream', 'close', 'stop']);
    }
    const signals = await page.evaluate(() => window.signals);
    assert.equal(signals.length, 1);
    assert.equal(signals[0].id, 'stream-1');
    assert.equal(signals[0].waiting, false);
    assert.ok(signals[0].green > 180, 'a decoded frame is present at handoff');
    if (attempt) assert.deepEqual(await page.evaluate(() => window.restored), { width: 1320, height: 780 });
    if (attempt) {
      await page.evaluate(() => window.dropAudio('Permission denied'));
      await page.waitForFunction(() => window.audioOps.some(a => a.op === 'stop'));
      await page.waitForTimeout(900);
      assert.equal(await page.evaluate(() => window.audioOps.filter(a => a.op === 'stream').length), 1,
        'never retry a revoked permission');
      await page.evaluate(() => { window.oldCanvas = document.querySelector('canvas.connected-desktop'); window.addTab(); });
      await page.waitForFunction(() => typeof window.sendPicture === 'function');
      const selected = page.locator('[role="tab"][aria-selected="true"]');
      assert.match(await selected.innerText(), /Display/);
      assert.equal(await page.evaluate(() => window.signals.length), 1);
      await page.evaluate(() => window.sendPicture());
      await page.waitForFunction(() => window.signals.length === 2);
      const second = await page.evaluate(() => window.signals[1]);
      assert.equal(second.id, 'stream-2');
      assert.ok(second.green > 180);
      assert.equal(second.waiting, false);
      await page.waitForFunction(() => document.querySelector('[role="tab"][aria-selected="true"]')?.innerText.includes('Second'));
      assert.ok(await page.evaluate(() => window.oldCanvas.isConnected), 'paused tab keeps its canvas');
      await page.evaluate(() => { window.sendPicture = undefined; });
      await page.getByRole('tab', { name: /Display/ }).click();
      await page.waitForFunction(() => typeof window.sendPicture === 'function');
      assert.ok(await page.evaluate(() => {
        const canvas = document.querySelector('.remote-tab-pane:not([hidden]) canvas.connected-desktop');
        return canvas === window.oldCanvas && canvas.getContext('2d').getImageData(0, 0, 1, 1).data[1] > 180;
      }), 'returning to a paused tab retains the last authorized picture before new packets');
    } else {
      await page.evaluate(() => window.replaceSession('replacement'));
      await page.waitForFunction(() => typeof window.sendPicture === 'function');
      await page.locator('.remote-tab-disconnected').waitFor({ state: 'visible' });
      assert.equal(await page.locator('canvas.connected-desktop:visible').count(), 0, 'hide the new canvas until paint');
      await page.evaluate(() => window.sendPicture());
      await page.waitForFunction(() => window.signals.some(s => s.id === 'replacement' && s.green > 180));
      assert.equal(await page.locator('.remote-tab-disconnected').count(), 0);
      assert.equal(await page.locator('canvas.connected-desktop:visible').count(), 1);
      await page.evaluate(() => window.replaceSession('cancelled'));
      await page.locator('.remote-tab-reconnect-cancel').click();
      await page.locator('.remote-tab-reconnect-btn').waitFor({ state: 'visible' });
      assert.equal(await page.locator('canvas.connected-desktop').count(), 0);
      const reconnect = page.locator('.remote-tab-reconnect-btn');
      const cancel = page.locator('.remote-tab-reconnect-cancel');
      // Canceling during a slow probe must also cancel its eventual connect.
      await page.evaluate(() => { window.holdPresence = true; });
      await reconnect.click();
      await page.waitForFunction(() => !!window.releasePresence);
      await cancel.click();
      await page.evaluate(() => { window.holdPresence = false; window.releasePresence(); });
      await page.evaluate(() => { window.online = false; });
      await reconnect.click();
      const waiting = page.locator('.remote-tab-disconnected-hint').filter({ hasText: /等待对方设备就绪|Waiting for the device/ });
      await waiting.waitFor({ state: 'visible' });
      // A whole invitation window of retries must use zero invitations, even
      // when the user clicks retry repeatedly before the endpoint is live.
      for (let attempt = 0; attempt < 16; attempt++) {
        const checks = await page.evaluate(() => window.presenceChecks);
        await reconnect.click();
        await page.waitForFunction(n => window.presenceChecks > n, checks);
        await waiting.waitFor({ state: 'visible' });
      }
      await page.evaluate(() => { window.online = true; window.ready = false; });
      const previousChecks = await page.evaluate(() => window.presenceChecks);
      await page.waitForFunction(n => window.presenceChecks > n, previousChecks);
      await waiting.waitFor({ state: 'visible' });
      assert.equal(await page.evaluate(() => window.connects.length), 0);
      await page.evaluate(() => { window.ready = true; });
      await page.waitForFunction(() => window.connects.length === 1);
      assert.equal(await reconnect.count(), 0, 'no immediate retry during a 429');
      assert.match(await page.locator('.remote-tab-disconnected-hint').innerText(), /自动重连|Retrying/);
      assert.equal(await page.locator('.remote-tab-reconnect-error').count(), 0);
      await cancel.click();
      await reconnect.click();
      await cancel.waitFor({ state: 'visible' });
      assert.equal(await page.evaluate(() => window.connects.length), 1, 'cancel/retry must respect cooldown');
      await page.waitForFunction(() => window.activeStream === 'recovered');
      const connects = await page.evaluate(() => window.connects);
      assert.deepEqual(connects.map(c => c.mode), ['reconnect', 'reconnect']);
      assert.ok(connects[1].time - connects[0].time >= 1990);
      assert.equal(await page.locator('canvas.connected-desktop:visible').count(), 0);
      await page.evaluate(() => window.sendPicture());
      await page.waitForFunction(() => window.signals.some(s => s.id === 'recovered' && s.green > 180));
      assert.equal(await page.locator('canvas.connected-desktop:visible').count(), 1);

      await page.evaluate(() => { window.failStream = true; });
      await page.waitForFunction(() => !window.failStream);
      assert.ok(!await page.evaluate(() => window.released.includes('recovered')),
        'an individual closed stream cannot tear down a working session');
      assert.equal(await page.locator('canvas.connected-desktop:visible').count(), 1);

      // A real poll failure must enter recovery without a manual click.
      await page.evaluate(() => { window.failPoll = true; });
      // Cancel inside the one-second retry window even when a background
      // renderer suspends animation frames between two Playwright commands.
      await page.waitForFunction(() => {
        const button = document.querySelector('.remote-tab-reconnect-cancel');
        if (window.connects.length !== 3 || !button || button.disabled || !button.getClientRects().length) return false;
        button.click();
        return true;
      }, undefined, { polling: 25 });
      await page.waitForTimeout(1200);
      assert.equal(await page.evaluate(() => window.connects.length), 3, 'cancel stops a scheduled retry');
      assert.ok(await page.evaluate(() => window.released.includes('recovered')));
      await reconnect.click();
      await page.waitForFunction(() => window.released.includes('unattached'));
      await page.waitForTimeout(700);
      assert.equal(await page.evaluate(() => window.connects.length), 4, 'never retry expired access');
      assert.equal(await cancel.count(), 0);
    }
    await page.evaluate(() => window.nativeClose());
    await page.waitForFunction(() => window.closedSize);
    assert.deepEqual(JSON.parse(await page.evaluate(() => window.closedSize)), { width: 1320, height: 780 });
  }
  for (const winner of ['snapshot', 'stream']) {
    await page.goto('http://localhost/?slow=' + winner + '#remote-session');
    await page.addStyleTag({ content: outputFiles.find(f => f.path.endsWith('.css')).text });
    await page.addScriptTag({ content: outputFiles.find(f => f.path.endsWith('.js')).text });
    await page.waitForFunction(() => !!window.finishSnapshot, null, { polling: 25 });
    const request = await page.evaluate(() => window.snapshots[0]);
    assert.deepEqual([request.quality, request.max_width, request.max_height, request.screenshot], [35, 640, 360, false]);
    assert.equal(await page.evaluate(() => window.signals.length), 0);
    if (winner === 'snapshot') {
      await page.evaluate(() => window.finishSnapshot());
      await page.waitForFunction(() => window.signals.length === 1);
      assert.equal(await page.evaluate(() => window.signals[0].green), 0, 'real snapshot renders first');
    } else {
      // The stream must survive even when neither path has painted at 15 seconds.
      await page.waitForTimeout(14000);
      assert.equal(await page.evaluate(() => window.signals.length), 0);
    }
    await page.evaluate(() => window.sendPicture());
    await page.waitForFunction(() => document.querySelector('canvas.connected-desktop')
      .getContext('2d').getImageData(0, 0, 1, 1).data[1] > 180);
    if (winner === 'stream') await page.evaluate(() => window.finishSnapshot());
    await page.waitForTimeout(150);
    assert.deepEqual(await page.evaluate(() => [
      window.subscriptions, window.snapshots.length, window.signals.length, window.released.length,
      document.querySelector('canvas.connected-desktop').width,
    ]), [1, 1, 1, 0, 80], 'no double handoff, premature close, stale fallback or duplicate subscription');
  }
  console.log('Small first picture, long startup and late fallback suppression passed');
  // Reproduce the long host outage without waiting several real minutes.
  await page.clock.install();
  await page.goto('http://localhost/?outage=1#remote-session');
  await page.addStyleTag({ content: outputFiles.find(f => f.path.endsWith('.css')).text });
  await page.addScriptTag({ content: outputFiles.find(f => f.path.endsWith('.js')).text });
  await page.waitForFunction(() => typeof window.sendPicture === 'function');
  await page.evaluate(() => window.sendPicture());
  await page.waitForFunction(() => window.audioOps.some(a => a.op === 'stream'));
  await page.evaluate(() => {
    window.recoverOnFirstAttempt = true;
    window.online = false;
    window.failPoll = true;
  });
  await page.waitForFunction(() => window.presenceChecks > 0);
  await page.clock.pauseAt(new Date(await page.evaluate(() => Date.now() + 500)));
  for (let i = 0; i < 44; i++) await page.clock.fastForward(5000);
  await page.evaluate(() => { window.online = true; window.ready = false; });
  await page.clock.fastForward(5000);
  const readyAt = await page.evaluate(() => {
    window.ready = true;
    return { checks: window.presenceChecks, attempts: window.connects.length, time: performance.now() };
  });
  assert.ok(readyAt.checks >= 45);
  assert.equal(readyAt.attempts, 0, '225 seconds without a live endpoint must cost zero invitations');
  await page.clock.fastForward(5000);
  await page.clock.resume();
  await page.waitForFunction(() => window.activeStream === 'recovered');
  const attempts = await page.evaluate(() => window.connects);
  assert.deepEqual(attempts.map(c => c.mode), ['reconnect']);
  assert.ok(attempts[0].time - readyAt.time <= 5000, 'reconnect on the first ready probe');
  await page.evaluate(() => window.sendPicture());
  await page.waitForFunction(() => window.signals.some(s => s.id === 'recovered' && s.green > 180));
  await page.waitForFunction(() => window.audioOps.some(a => a.op === 'stream' && a.session === 'recovered'));
  assert.equal(await page.locator('canvas.connected-desktop:visible').count(), 1);
  console.log('225-second outage, endpoint readiness and automatic picture and audio recovery passed');
  assert.deepEqual(errors, []);
  console.log('First picture, HTTP 429 cooldown, reconnect handoff, paused tab restoration, automatic system audio, interruption recovery, permission denial, manual mute, OS close, high-DPI size and window reopen passed');
} finally {
  await browser.close();
}
