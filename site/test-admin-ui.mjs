// Local production-build fixture: never connects to a real API or uses real credentials.
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile, stat, mkdir} from 'node:fs/promises';
import {resolve, extname} from 'node:path';
import {fileURLToPath} from 'node:url';
const {chromium} = await import(process.env.PLAYWRIGHT_MODULE ?? 'playwright');
const root = resolve(fileURLToPath(new URL('./dist', import.meta.url)));
const evidence = resolve(process.env.ADMIN_EVIDENCE_DIR ?? '/tmp/aixnn-admin-evidence');
await mkdir(evidence, {recursive:true});
const server = createServer(async (request,response) => {
  try {
    const pathname = new URL(request.url,'http://localhost').pathname;
    let path = resolve(root,'.'+decodeURIComponent(pathname));
    if (!path.startsWith(root+'/') && path !== root) throw new Error('path');
    if ((await stat(path)).isDirectory()) {
      if (!pathname.endsWith('/')) {response.writeHead(308,{Location:pathname+'/'}).end();return;}
      path=resolve(path,'index.html');
    }
    response.writeHead(200,{'Content-Type':({'.html':'text/html','.js':'application/javascript','.css':'text/css','.svg':'image/svg+xml'})[extname(path)] ?? 'application/octet-stream'}).end(await readFile(path));
  } catch {response.writeHead(404).end();}
});
await new Promise(done=>server.listen(0,'127.0.0.1',done));
const origin=`http://127.0.0.1:${server.address().port}`;
const browser=await chromium.launch({headless:true, channel: process.env.ADMIN_BROWSER_CHANNEL ?? "chrome"});
const context=await browser.newContext({viewport:{width:1440,height:1050},locale:'en-US'});
const page=await context.newPage();
let sessionTtl = 30*86400_000;
const sessionExpiry = () => new Date(Date.now()+sessionTtl).toISOString();
let loginMode='denied'; let listMode='normal'; const requests=[]; const pageErrors=[];
page.on('pageerror',error=>pageErrors.push(String(error)));
await page.route('**/v1/**',async route=>{
  const request=route.request();const url=new URL(request.url());
  if(url.pathname.startsWith('/v1/admin/')) assert.equal(request.headers()['authorization'],'Bearer fixture-only-token');
  requests.push({path:url.pathname,search:url.search,method:request.method(),body:request.postDataJSON()});
  const json=(value,status=200)=>route.fulfill({status,json:value});
  if(url.pathname==='/v1/auth/login') {
    if(loginMode==='denied')return json({},401);
    if(loginMode==='mfa')return json({status:'mfa_required',challenge_token:'fixture-challenge',expires_at:new Date(Date.now()+300000).toISOString()});
    return json({status:'authenticated',access_token:'fixture-only-token',account_id:'fixture-admin',expires_at:sessionExpiry()});
  }
  if(url.pathname==='/v1/auth/mfa/challenge/verify')return json({access_token:'fixture-only-token',account_id:'fixture-admin',expires_at:sessionExpiry()});
  if(url.pathname==='/v1/admin/session')return json({account_id:'fixture-admin',managed_mode:true});
  if(url.pathname==='/v1/auth/logout')return route.fulfill({status:204});
  if(url.pathname==='/v1/admin/relay-servers') {
    if(request.method()==='POST')return json({},201);
    return json({managed_mode:true,servers:[{id:'fixture-relay',name:'Tokyo relay',region:'ap-northeast',udp_address:'203.0.113.10:4433',wss_url:'wss://relay.example/v1/relay/ws',priority:10,enabled:true,key_ref:'TOKYO_PRIMARY',key_configured:true,active_assignments:2,active_endpoints:1,version:1,created_at:'2026-10-01T00:00:00Z',updated_at:'2026-10-01T00:00:00Z'}]});
  }
  if(url.pathname==='/v1/admin/relay-servers/probe' && request.method()==='POST') {
    const checked_at=new Date().toISOString();
    return json({checked_at,results:[{id:'fixture-relay',overall:'healthy',udp:{status:'ok',latency_ms:14},wss:{status:'ok',latency_ms:28},best_latency_ms:14,checked_at}]});
  }
  if(url.pathname==='/v1/admin/relay-servers/fixture-relay/probe' && request.method()==='POST') {
    const checked_at=new Date().toISOString();
    return json({id:'fixture-relay',overall:'healthy',udp:{status:'ok',latency_ms:14},wss:{status:'ok',latency_ms:28},best_latency_ms:14,checked_at});
  }
  if(url.pathname==='/v1/admin/users') {
    const p=Number(url.searchParams.get('page'));const size=Number(url.searchParams.get('page_size'));
    if(url.searchParams.get('search')==='slow')await new Promise(done=>setTimeout(done,700));
    const empty=listMode==='empty'||url.searchParams.get('search')==='missing';
    return json({items:empty?[]:Array.from({length:Math.min(size,53-(p-1)*size)},(_,i)=>({id:`account-${(p-1)*size+i+1}`,email:`user${(p-1)*size+i+1}@example.test`,verified:i%2===0,created_at:'2026-10-01T00:00:00Z'})),total:empty?0:53,page:p,page_size:size});
  }
  return json({},404);
});
try {
  const response=await page.goto(origin+'/aixadmin');assert.equal(response.status(),200);assert.ok(page.url().endsWith('/aixadmin/'));
  await page.getByRole('heading',{name:'Administrator sign in'}).waitFor();
  await page.screenshot({path:evidence+'/login-desktop.png',fullPage:true});
  await page.getByRole('textbox',{name:'Email',exact:true}).fill('fixture-admin@example.test');
  await page.getByLabel('Password',{exact:true}).fill('fixture-password-not-a-real-secret');
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await page.getByRole('alert').filter({hasText:'Check your email'}).waitFor();
  await page.screenshot({path:evidence+'/login-error.png',fullPage:true});
  loginMode='mfa';await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await page.getByLabel('Authenticator code').waitFor();await page.screenshot({path:evidence+'/login-mfa.png',fullPage:true});
  await page.getByLabel('Authenticator code').fill('123456');await page.getByRole('button',{name:'Verify and sign in'}).click();
  await page.waitForTimeout(100);
  assert.equal(await page.getByRole('alert').filter({hasText:'Your session expired'}).count(),0,'A real 30-day backend session must not expire immediately');
  await page.getByRole('cell',{name:'Tokyo relay ap-northeast',exact:true}).waitFor();
  await page.screenshot({path:evidence+'/relays-desktop.png',fullPage:true});
  await page.getByRole('button',{name:'Edit Tokyo relay'}).click();await page.getByRole('dialog').waitFor();
  await page.screenshot({path:evidence+'/relay-editor.png',fullPage:true});await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await page.getByRole('button',{name:'Status & latency',exact:true}).click();
  await page.getByText('Healthy',{exact:true}).waitFor();
  await page.getByText('14 ms',{exact:true}).first().waitFor();
  await page.getByText('28 ms',{exact:true}).waitFor();
  await page.getByText('1 endpoints',{exact:true}).waitFor();
  await page.getByText('2 assignments',{exact:true}).waitFor();
  await page.getByRole('button',{name:'Probe',exact:true}).click();
  await page.waitForTimeout(100);
  assert.ok(requests.some(r=>r.path==='/v1/admin/relay-servers/fixture-relay/probe'&&r.method==='POST'));
  await page.screenshot({path:evidence+'/relay-status-desktop.png',fullPage:true});
  await page.getByRole('button',{name:'Deployment',exact:true}).click();
  await page.getByLabel('WSS domain',{exact:true}).fill('relay-sg.example.com');
  await page.getByText('server_name relay-sg.example.com;').waitFor();
  await page.screenshot({path:evidence+'/relay-deploy-desktop.png',fullPage:true});
  await page.getByRole('button',{name:'Open Add Relay with these parameters',exact:true}).click();
  await page.getByRole('dialog').waitFor();
  assert.equal(await page.getByLabel('WSS URL (optional)',{exact:true}).inputValue(),'wss://relay-sg.example.com/v1/relay/ws');
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await page.getByRole('button',{name:'Users',exact:true}).click();await page.getByRole('cell',{name:'user1@example.test',exact:true}).waitFor();
  await page.getByRole('button',{name:'Next',exact:true}).click();await page.getByRole('cell',{name:'user26@example.test',exact:true}).waitFor();
  assert.ok(requests.some(r=>r.path==='/v1/admin/users'&&r.search.includes('page=2')));
  await page.screenshot({path:evidence+'/users-pagination.png',fullPage:true});
  await page.getByLabel('Search users').fill('slow');await page.waitForTimeout(350);await page.getByLabel('Search users').fill('missing');
  await page.getByText('No matching users.',{exact:true}).waitFor();await page.waitForTimeout(750);
  assert.equal(await page.getByRole('cell',{name:'user1@example.test',exact:true}).count(),0);
  await page.screenshot({path:evidence+'/users-empty.png',fullPage:true});
  assert.ok(requests.some(r=>r.path==='/v1/admin/users'&&r.search.includes('page=1')&&r.search.includes('search=missing')));
  await page.setViewportSize({width:390,height:844});await page.screenshot({path:evidence+'/users-mobile.png',fullPage:true});
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
  await page.getByRole('button',{name:'Status & latency',exact:true}).click();
  await page.getByText('14 ms',{exact:true}).first().waitFor();
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'Relay status must not overflow on 390px mobile');
  await page.getByRole('button',{name:'Deployment',exact:true}).click();
  await page.getByText('server_name relay-sg.example.com;').waitFor();
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'Relay deploy must not overflow on 390px mobile');
  await page.getByRole('button',{name:'Users',exact:true}).click();
  await page.getByLabel('Search users').fill('');await page.getByRole('cell',{name:'user1@example.test',exact:true}).waitFor();await page.screenshot({path:evidence+'/users-mobile-populated.png',fullPage:true});
  const stored=await page.evaluate(()=>({local:{...localStorage},session:{...sessionStorage}}));assert.ok(!JSON.stringify(stored).includes('fixture-only-token'));
  await page.reload();await page.getByRole('heading',{name:'Administrator sign in'}).waitFor();await page.screenshot({path:evidence+'/login-mobile.png',fullPage:true});
  loginMode='authenticated';sessionTtl=2000;
  await page.getByRole('textbox',{name:'Email',exact:true}).fill('fixture-admin@example.test');
  await page.getByLabel('Password',{exact:true}).fill('fixture-password-not-a-real-secret');
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await page.getByRole('cell',{name:'Tokyo relay ap-northeast',exact:true}).waitFor();
  await page.getByRole('alert').filter({hasText:'Your session expired'}).waitFor();
  await page.getByRole('heading',{name:'Administrator sign in'}).waitFor();
  await page.screenshot({path:evidence+'/session-expired.png',fullPage:true});
  await page.goto(origin+'/');assert.equal(await page.locator('a[href*="aixadmin"]').count(),0);
  assert.deepEqual(pageErrors,[]);
  console.log(`Admin local UI checks passed; evidence: ${evidence}`);
} finally {await browser.close();server.close();}
