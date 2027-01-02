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
      import { DeviceConnection } from "./src/features/DeviceConnection";
      import { useState } from "react";
      function Session() {
        const [ended, setEnded] = useState("");
        if (ended) return <output>{ended}</output>;
        return <DeviceConnection deviceId="222222222222" targetDeviceId="111111111111"
          targetDeviceName="MacBook" initialTool="desktop" activeWorkspace refreshKey={0}
          onManageDevices={() => setEnded("devices")} onMobileSessionEnd={setEnded}
          onRemoteCtunWorkspaceChange={next => window.released = !next.direct_ctun}
          remoteCtunWorkspace={{source_device_id:"111111111111",direct_ctun:{id:"mobile-1",state:"direct_pinned"}}} />;
      }
      createRoot(document.getElementById("root")).render(<I18nProvider><Session /></I18nProvider>);
    `,
  },
  bundle: true, write: false, minify: true, jsx: 'automatic', outfile: 'viewer.js',
  loader: { '.webp': 'dataurl', '.svg': 'dataurl', '.woff2': 'dataurl', '.png': 'dataurl' },
});

function bridge() {
  let nextId = 0;
  window.closedIds = [];
  window.rotation = [];
  window.__TAURI_INTERNALS__ = {
    metadata: { currentWindow: { label: "main" } },
    transformCallback() { return ++nextId; },
    unregisterCallback() {},
    async invoke(name, args) {
      switch (name) {
        case 'plugin:app|register_listener': window.back = () => args.handler.onmessage({ canGoBack: false }); return;
        case "list_native_audio_outputs": return [];
        case 'control_plane_config': return { authenticated: true };
        case 'set_viewer_fullscreen': window.rotation.push(args.enabled ? args.orientation : 'off'); return;
        case 'close_remote_ctun_session':
          window.closedIds.push(args.ctunId);
          if (window.closeError) throw 'Native close failed';
          return;
        case 'get_remote_device_info':
          if (window.disconnected) throw 'Connection is closed';
          return { name:'MacBook', os:'macos', permissions:{desktop:true,clipboard:true,mouse:true,keyboard:true} };
        case 'list_remote_ctun_displays': return [{ index:0,width:80,height:60,primary:true }];
        case 'stream_desktop':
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
      }
    }
  };
}
const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const page = await browser.newPage({ viewport:{width:320,height:640}, hasTouch:true, isMobile:true,
    userAgent:'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Mobile', locale:'zh-CN' });
  page.setDefaultTimeout(15000);
  page.on('pageerror', console.error);
  await page.route('http://localhost/**', r => r.fulfill({contentType:'text/html',body:'<meta name="viewport" content="width=device-width"><div id="root"></div>'}));
  const button = name => page.getByRole('button',{ name, exact:true });
  for (const scenario of ['exit','disconnected']) {
    await page.goto('http://localhost/'+scenario,{waitUntil:'domcontentloaded'});
    await page.evaluate(bridge);
    await page.addStyleTag({content:outputFiles.find(f=>f.path.endsWith('.css')).text});
    await page.addScriptTag({content:outputFiles.find(f=>f.path.endsWith('.js')).text});
    await page.waitForFunction(()=>window.sendPicture);
    await page.evaluate(()=>window.sendPicture());
    await button('键盘').waitFor();
    const rect = await page.locator('.mobile-session-tools').boundingBox();
    assert(rect.x>=0 && rect.x+rect.width<=320);
    await button('切换横竖屏').tap();
    await page.waitForFunction(()=>window.rotation.at(-1)==='landscape');
    await button('切换横竖屏').tap();
    await page.waitForFunction(()=>window.rotation.at(-1)==='portrait');
    await button('画面与工具').tap();
    await button('断开').waitFor();
    assert.equal(await page.locator('.mobile-session-sheet .desktop-clipboard, .mobile-viewer-orientation').count(),0);
    await button('断开').tap();
    await button('取消').tap();
    await page.evaluate(()=>window.back());
    await button('确认退出').waitFor();
    await page.keyboard.press('Escape');
    await button('退出远控').tap();
    assert.deepEqual(await page.evaluate(()=>window.closedIds),[]);
    if(scenario==='exit') {
      await page.evaluate(()=>window.closeError=true);
      await button('确认退出').tap();
      await page.getByText('断开失败，请重试。').waitFor();
      await page.evaluate(()=>window.closeError=false);
      await button('确认退出').tap();
    }
    else await page.evaluate(()=>window.disconnected=true);
    await page.waitForFunction(reason=>document.querySelector('output')?.textContent===reason,scenario);
    await page.waitForFunction(()=>window.released && window.rotation.at(-1)==='off');
    assert.deepEqual(await page.evaluate(()=>window.closedIds),scenario==='exit' ? ['mobile-1','mobile-1'] : ['mobile-1']);
  }
  console.log('Mobile rotation, cancel, exit and disconnect passed');
} finally { await browser.close(); }
