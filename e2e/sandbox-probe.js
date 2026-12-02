// Publishes hostile and multi-file probe reports and checks, in Chromium, what
// report content can and can't do. Exits non-zero if anything is off.
//
// Run against a fresh dev server:
//   PUBLICSERVE_DEV=1 PUBLICSERVE_BASE_URL=http://127.0.0.1:18090 PUBLICSERVE_LISTEN=127.0.0.1:18090 \
//   PUBLICSERVE_MASTER_KEY=$(publicserve gen-key) PUBLICSERVE_DATA_DIR=$(mktemp -d) \
//   PUBLICSERVE_BOOTSTRAP_ADMIN_EMAIL=root@example.com publicserve > /tmp/ps.log 2>&1 &
//   PS_LOG=/tmp/ps.log node e2e/sandbox-probe.js
const { chromium } = require('playwright');
const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const BASE = process.env.PS_BASE || 'http://127.0.0.1:18090';
const LOG = process.env.PS_LOG || '/tmp/pse2e/server.log';
const OUT = process.env.PS_OUT || os.tmpdir();
const sleep = ms => new Promise(r => setTimeout(r, ms));
let failures = 0;

function expect(label, got, want) {
  const ok = typeof want === 'function' ? want(got) : got === want;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}: ${got}`);
  if (!ok) failures++;
}

async function linkFor(email) {
  for (let i = 0; i < 50; i++) {
    const text = fs.readFileSync(LOG, 'utf8');
    const at = text.lastIndexOf('to\u001b[0m\u001b[2m=\u001b[0m' + email);
    if (at >= 0) {
      const m = text.slice(at).match(/(http:\/\/\S+\/auth\/verify\?t=[A-Za-z0-9_-]+)/);
      if (m) return m[1];
    }
    await sleep(100);
  }
  throw new Error('no sign-in link for ' + email);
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

async function publish(page, title, slug, file) {
  await page.goto(BASE + '/o/acme/s/finance');
  await page.fill('input[name=title]', title);
  await page.fill('input[name=slug]', slug);
  await page.setInputFiles('input[name=file]', file);
  await page.click('button:has-text("Publish")');
  await page.waitForSelector('text=Published');
}

async function results(page, slug, ids) {
  await page.goto(`${BASE}/o/acme/s/finance/r/${slug}`);
  const frame = page.frameLocator('iframe.report');
  // Whether a click in the report opens a window, as the browser sees it. The
  // app's COOP header hides the new window from report code, so ask Playwright.
  let popup;
  if (ids.includes('popup')) {
    const opened = page.context().waitForEvent('page', { timeout: 3000 }).then(() => 'OPENED', () => 'blocked');
    await frame.locator('#popbtn').click();
    popup = await opened;
    ids = ids.filter(i => i !== 'popup');
  }
  for (const id of ids) await frame.locator('#' + id).waitFor({ timeout: 10000 });
  const out = {};
  for (const id of ids) out[id] = (await frame.locator('#' + id).innerText()).replace(/^[^:]+:\s*/, '');
  if (popup) out.popup = popup;
  return out;
}

function zipSite() {
  const zip = path.join(os.tmpdir(), 'publicserve-multifile.zip');
  fs.rmSync(zip, { force: true });
  execFileSync('python3', ['-c', `
import os, sys, zipfile
src, dest = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dest, 'w', zipfile.ZIP_DEFLATED) as z:
    for root, _, files in os.walk(src):
        for f in files:
            p = os.path.join(root, f)
            z.write(p, os.path.relpath(p, src))
`, path.join(__dirname, 'multifile', 'site'), zip]);
  return zip;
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

  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 2 });
  const ada = await ctx.newPage();
  await login(ada, 'ada@acme.test');
  await ada.goto(BASE + '/o/acme');
  await ada.fill('input[name=name]', 'Finance');
  await ada.fill('input[name=slug]', 'finance');
  await ada.click('button:has-text("Create")');
  await ada.waitForURL(BASE + '/o/acme/s/finance');

  console.log('Hostile single-file report');
  await publish(ada, 'Sandbox probe', 'probe', path.join(__dirname, 'probe.html'));
  const p = await results(ada, 'probe', ['script', 'cookie', 'storage', 'origin', 'parent', 'exfil', 'fetch_account', 'popup', 'webrtc']);
  expect('script runs', p.script, 'ran');
  expect('cookie', p.cookie, v => v.startsWith('blocked'));
  expect('localStorage', p.storage, v => v.startsWith('blocked'));
  expect('origin is opaque', p.origin, 'null');
  expect('parent page', p.parent, v => v.startsWith('blocked'));
  expect('request to another site', p.exfil, v => v.startsWith('blocked'));
  expect('app API as reader', p.fetch_account, v => !v.includes('LEAKED'));
  expect('popup to another site', p.popup, v => v.startsWith('blocked'));
  // No CSP directive closes WebRTC in today's browsers, so this is reported,
  // not enforced. The docs say so.
  console.log(`info WebRTC from report code: ${p.webrtc}`);
  await ada.screenshot({ path: path.join(OUT, 'probe.png') });

  console.log('Popups when the org allows them');
  await ada.goto(BASE + '/o/acme/settings');
  await ada.check('input[name=allow_popups]');
  await ada.click('form[action$="/settings"] button:has-text("Save")');
  const pp = await results(ada, 'probe', ['popup']);
  expect('popup allowed by org setting', pp.popup, 'OPENED');
  await ada.goto(BASE + '/o/acme/settings');
  await ada.uncheck('input[name=allow_popups]');
  await ada.click('form[action$="/settings"] button:has-text("Save")');

  console.log('Multi-file site');
  await publish(ada, 'Multi-file probe', 'multifile', zipSite());
  const m = await results(ada, 'multifile', ['script_file', 'stylesheet', 'image', 'fetch_json', 'cookie']);
  expect('script file', m.script_file, 'loaded');
  expect('stylesheet', m.stylesheet, 'applied');
  expect('image', m.image, 'loaded');
  expect('fetch of a sibling JSON file', m.fetch_json, 'ok');
  expect('cookie', m.cookie, 'blocked');

  console.log('Hostile report through a share link, no session');
  await ada.goto(BASE + '/o/acme/settings');
  await ada.check('input[name=share_links]');
  await ada.click('button:has-text("Save sharing settings")');
  await ada.goto(BASE + '/o/acme/s/finance/r/probe');
  await ada.click('summary');
  await ada.fill('form[action$="/links"] input[name=label]', 'Probe link');
  await ada.click('button:has-text("Create link")');
  const linkUrl = (await ada.locator('pre').first().innerText()).trim();
  expect('link URL issued', linkUrl, v => v.includes('/l/'));
  const anon = await (await browser.newContext()).newPage();
  const resp = await anon.goto(linkUrl);
  expect('link page is noindex', resp.headers()['x-robots-tag'], 'noindex, nofollow');
  const frame = anon.frameLocator('iframe.report');
  for (const id of ['script', 'cookie', 'storage', 'origin', 'exfil', 'fetch_account']) await frame.locator('#' + id).waitFor({ timeout: 10000 });
  const l = {};
  for (const id of ['script', 'cookie', 'storage', 'origin', 'exfil', 'fetch_account']) l[id] = (await frame.locator('#' + id).innerText()).replace(/^[^:]+:\s*/, '');
  expect('script runs via link', l.script, 'ran');
  expect('cookie via link', l.cookie, v => v.startsWith('blocked'));
  expect('origin via link', l.origin, 'null');
  expect('request to another site via link', l.exfil, v => v.startsWith('blocked'));
  await anon.screenshot({ path: path.join(OUT, 'link.png') });

  const cookies = await ctx.cookies();
  expect('session cookie is HttpOnly', String(cookies.filter(c => c.name.includes('session')).every(c => c.httpOnly)), 'true');
  await browser.close();
  if (failures) {
    console.error(`${failures} check(s) failed`);
    process.exit(1);
  }
  console.log('all checks passed');
})().catch(e => { console.error(e); process.exit(1); });
