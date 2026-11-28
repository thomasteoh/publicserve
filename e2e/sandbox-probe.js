const { chromium } = require('playwright');
const fs = require('fs');
const BASE = 'http://127.0.0.1:18090';
const LOG = process.env.PS_LOG || '/tmp/pse2e/server.log';
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function linkFor(email) {
  for (let i = 0; i < 50; i++) {
    const text = fs.readFileSync(LOG, 'utf8');
    const at = text.lastIndexOf('to\u001b[0m\u001b[2m=\u001b[0m' + email);
    if (at >= 0) { const m = text.slice(at).match(/(http:\/\/\S+\/auth\/verify\?t=[A-Za-z0-9_-]+)/); if (m) return m[1]; }
    await sleep(100);
  }
  throw new Error('no link for ' + email);
}
async function login(page, email) {
  await page.goto(BASE + '/login');
  await page.fill('#email', email);
  await page.click('button[type=submit]');
  await page.waitForSelector('text=Check your email');
  await page.goto(await linkFor(email));
  await page.click('button:has-text("Sign in")');
  await page.waitForURL(BASE + '/');
}
(async () => {
  const browser = await chromium.launch();
  const root = await (await browser.newContext()).newPage();
  await login(root, 'root@example.com');
  await root.goto(BASE + '/admin');
  await root.fill('input[name=name]', 'Acme Health');
  await root.fill('input[name=slug]', 'acme');
  await root.fill('input[name=admin_email]', 'ada@acme.test');
  await root.click('button:has-text("Create and invite")');
  await root.screenshot({ path: (process.env.PS_OUT || '/tmp') + '/admin.png' });

  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 2 });
  const ada = await ctx.newPage();
  await login(ada, 'ada@acme.test');
  await ada.goto(BASE + '/o/acme');
  await ada.fill('input[name=name]', 'Finance');
  await ada.fill('input[name=slug]', 'finance');
  await ada.click('button:has-text("Create")');
  await ada.waitForURL(BASE + '/o/acme/s/finance');
  await ada.fill('input[name=title]', 'Sandbox probe');
  await ada.fill('input[name=slug]', 'probe');
  await ada.setInputFiles('input[name=file]', require('path').join(__dirname, 'probe.html'));
  await ada.click('button:has-text("Publish")');
  await ada.waitForSelector('text=Published');
  await ada.screenshot({ path: (process.env.PS_OUT || '/tmp') + '/published.png' });
  await ada.goto(BASE + '/o/acme/s/finance/r/probe');
  const frame = ada.frameLocator('iframe.report');
  await frame.locator('#exfil').waitFor({ timeout: 10000 });
  await frame.locator('#fetch_account').waitFor({ timeout: 10000 });
  const results = await frame.locator('#out').innerText();
  console.log(results);
  await ada.screenshot({ path: (process.env.PS_OUT || '/tmp') + '/viewer.png' });
  const cookies = await ctx.cookies();
  console.log('session cookie httpOnly:', cookies.filter(c => c.name.includes('session')).map(c => c.httpOnly));
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
