// Opens the published page the way a visitor does and goes down every path of a sign-in: the console, an account
// with two-step codes, a stolen token, consent, a lockout and the unlock. Then takes the pictures. First it checks that
// the page's own advice, unlocking Ben, still holds for a visitor who comes back later or leaves the tab open.
// Usage: node walk.mjs <page-url> <out-dir>
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import AxeBuilder from '@axe-core/playwright';

const [site, out] = process.argv.slice(2);
const browser = await chromium.launch();
const errors = [];

/** Lets `minutes` pass for the server in this browser: its worker is asleep and everything it stored is that much older. */
async function later(page, minutes) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('ServiceWorker.enable');
  await cdp.send('ServiceWorker.stopAllWorkers');
  await page.evaluate((ms) => new Promise((ok, no) => {
    const open = indexedDB.open('auth-server', 1);
    open.onerror = () => no(open.error);
    open.onsuccess = () => {
      const kv = open.result.transaction('kv', 'readwrite').objectStore('kv');
      kv.get('state').onsuccess = (e) => {
        const s = e.target.result;
        s.at -= ms;
        s.db = s.db.replace(/"\$date":(\d+)/g, (_, t) => `"$date":${t - ms}`);
        kv.put(s, 'state').onsuccess = () => { open.result.close(); ok(); };
      };
    };
  }), minutes * 60_000);
}
{
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  let page = await context.newPage();
  page.on('pageerror', (e) => errors.push(e.message));
  let app = page.frameLocator('#app');
  const opened = async () => { await app.locator('.kpi').first().waitFor(); await page.locator('#cover').waitFor({ state: 'hidden' }); };
  // What the page asks for has to be there, and what it says about Ben has to agree with itself.
  const canUnlock = async (when) => {
    assert.match(await page.locator('#try').innerText(), /Ben Carter just got locked out/, when);
    await app.getByRole('link', { name: 'Overview' }).click();
    await app.getByText('1 locked · 1 disabled').waitFor();
    await app.getByRole('link', { name: 'Users' }).click();
    await app.locator('tr[data-id]', { hasText: 'Ben Carter' }).click();
    await app.getByRole('button', { name: 'Unlock' }).waitFor();
    assert.match(await app.locator('.ev', { hasText: 'Account locked' }).first().innerText(), /just now|\b[1-9] min ago|\b1[0-5] min ago/, when);
    assert.ok(await page.locator('#wire li').count() > 3, `${when}: the steps are listed`);
    const last = await app.locator('.facts div', { hasText: 'Last sign-in' }).locator('b').innerText();
    const signIn = await app.locator('.ev', { hasText: 'Signed in' }).first().locator('time, .meta').last().getAttribute('title').catch(() => null);
    console.log(`${when}: Ben is locked and can be unlocked; last sign-in ${last}${signIn ? `, in the log ${signIn}` : ''}`);
  };
  await page.goto(site); await opened();
  await canUnlock('first visit');
  await later(page, 20);
  await canUnlock('tab left open for 20 minutes');
  await later(page, 20);
  await page.reload(); await opened();
  await canUnlock('reload 20 minutes later');
  await later(page, 20);
  await page.close();
  page = await context.newPage(); app = page.frameLocator('#app');
  page.on('pageerror', (e) => errors.push(e.message));
  await page.goto(site); await opened();
  await canUnlock('new tab 20 minutes later');
  await later(page, 45);
  await app.getByRole('link', { name: 'Security log', exact: true }).click(); // the server begins again, and the page signs in again
  await page.locator('#cover').waitFor({ state: 'visible' }); await opened();
  await canUnlock('tab left open for 45 minutes');
  await later(page, 60 * 24 * 3);
  await page.reload(); await opened();
  await canUnlock('three days later');
  await app.getByRole('button', { name: 'Unlock' }).click();
  await page.locator('#try', { hasText: 'Ben Carter can sign in again' }).waitFor();
  await later(page, 20);
  await page.reload(); await opened();
  await app.getByText('0 locked · 1 disabled').waitFor();
  assert.match(await page.locator('#try').innerText(), /Ben Carter can sign in again/, 'once unlocked, the advice moves on');
  await context.close();
}
// On a slow computer the pages arrive in pieces; the console still has to open by itself, first time and after a reload.
for (let i = 0; i < 4; i++) {
  const page = await (await browser.newContext()).newPage();
  page.on('pageerror', (e) => errors.push(`slow computer: ${e.message}`));
  await (await page.context().newCDPSession(page)).send('Emulation.setCPUThrottlingRate', { rate: 14 });
  for (const open of [() => page.goto(site), () => page.reload()]) { await open(); await page.frameLocator('#app').locator('.kpi').first().waitFor(); }
  await page.context().close();
}
console.log('slow computer: signed in to the console 8 times out of 8');
for (const [name, options] of [
  ['desktop', { viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 }],
  ['phone', { viewport: { width: 390, height: 844 }, deviceScaleFactor: 3, isMobile: true, hasTouch: true }],
]) {
  const page = await (await browser.newContext(options)).newPage();
  page.on('pageerror', (e) => errors.push(e.message));
  // A refused sign-in is a 401 and the browser prints it; the walk causes those on purpose.
  page.on('console', (m) => m.type() === 'error' && !/status of 40[01]/.test(m.text()) && errors.push(m.text()));
  const app = page.frameLocator('#app');
  const told = (text) => page.locator('#wire li', { hasText: text }).last().waitFor();
  const tab = (t) => page.getByRole('tab', { name: t }).click();
  const shot = async (what) => { await page.waitForTimeout(400); await page.evaluate(() => scrollTo(0, 0)); await page.screenshot({ path: `${out}/${what}${name === 'phone' ? '-phone' : ''}.png` }); };
  const t = Date.now();
  await page.goto(site);
  await app.locator('.kpi').first().waitFor();
  await page.locator('#cover').waitFor({ state: 'hidden' });
  console.log(`${name}: signed in to the console after ${Date.now() - t} ms`);
  await told('checks the signature itself');
  await shot('console');

  // The console: unlock Ben.
  await app.getByRole('link', { name: 'Users' }).click();
  await app.locator('tr[data-id]', { hasText: 'Ben Carter' }).click();
  await shot('locked');
  await app.getByRole('button', { name: /Unlock/ }).first().click();
  await told('An admin unlocked the account');

  // Notebook: an account of one's own, two-step sign-in with the phone on the page.
  await tab('Notebook');
  await app.getByRole('button', { name: 'Create an account' }).click();
  await app.getByLabel('Name').fill('Alex Rivera');
  await app.getByLabel('Email').fill('alex.rivera@example.com');
  await app.getByLabel('Password').fill('a long passphrase 42');
  await app.getByRole('button', { name: 'Create account and sign in' }).click();
  await app.getByRole('heading', { name: 'Sign in' }).waitFor();
  const signIn = async (password) => {
    await app.getByLabel('Email').fill('alex.rivera@example.com');
    await app.getByLabel('Password').fill(password);
    await app.getByRole('button', { name: 'Continue' }).click();
  };
  await shot('sign-in');
  await signIn('a long passphrase 42');
  await app.getByRole('link', { name: 'Account & security' }).click();
  await app.getByRole('button', { name: 'Set up' }).click();
  await app.locator('.qr svg').waitFor();
  const code = async () => (await page.locator('#code').innerText()).replace(' ', '');
  await page.waitForFunction(() => document.getElementById('code').textContent !== '000000');
  await app.getByLabel('Code', { exact: true }).fill(await code());
  await shot('two-step');
  await app.getByRole('button', { name: 'Turn on' }).click();
  await app.locator('.codes').waitFor();
  await told('8 recovery codes');

  // A stolen token.
  await app.getByRole('link', { name: 'Under the hood' }).click();
  await app.getByRole('button', { name: 'Get new tokens' }).click();
  await told('trades its refresh token');
  await app.getByRole('button', { name: 'Reuse the old refresh token' }).click();
  await told('An old refresh token came back');
  await shot('stolen');

  // Signing in again takes the code; five wrong passwords lock the account.
  await tab('Notebook');
  await app.getByRole('button', { name: 'Sign out' }).click();
  await app.getByRole('button', { name: 'Sign in with Auth Server' }).click();
  await signIn('a long passphrase 42');
  await told('Now the code from the phone');
  await app.getByLabel('Code', { exact: true }).fill(await code());
  await app.getByRole('button', { name: 'Verify' }).click();
  await app.getByRole('button', { name: 'Sign out' }).click();
  await app.getByRole('button', { name: 'Sign in with Auth Server' }).click();
  for (let i = 1; i <= 5; i++) {
    await signIn('not the password');
    if (i < 5) { await page.waitForFunction((n) => [...document.querySelectorAll('#wire li')].filter((l) => l.textContent.includes('Wrong email or password')).length === n, i); await app.getByText('Wrong email or password.').waitFor(); }
  }
  await told('Five wrong passwords');

  // Acme has to ask.
  await tab('Acme');
  await app.getByRole('button', { name: 'Connect with Auth Server' }).click();
  await app.getByRole('button', { name: 'Fill it in for me' }).click();
  await app.getByRole('button', { name: 'Continue' }).click();
  await app.getByRole('button', { name: 'Allow' }).waitFor();
  await shot('consent');
  await app.getByRole('button', { name: 'Allow' }).click();
  await app.getByText("you're connected").waitFor();

  // It is all in the log, and still there after a reload.
  await page.reload();
  await app.locator('.kpi').first().waitFor();
  await app.getByRole('link', { name: 'Security log', exact: true }).click();
  await app.getByText('alex.rivera@example.com').first().waitFor();
  await shot('log');

  await page.locator('#wire summary').first().click().catch(() => {});
  const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  assert.deepEqual(violations.map((v) => `${v.id}: ${v.nodes[0].target} ${v.nodes[0].any[0]?.message ?? ''}`), [], `axe on ${name}`);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), 0, 'no sideways scrolling');
  console.log(`${name}: unlock, two-step, stolen token, lockout and consent all work; axe is clean`);
}
await browser.close();
assert.deepEqual(errors, [], 'browser errors');
