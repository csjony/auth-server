// Opens the published page the way a visitor does and goes down every path of a sign-in: the console, an account
// with two-step codes, a stolen token, consent, a lockout and the unlock. Then takes the pictures.
// Usage: node walk.mjs <page-url> <out-dir>
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import AxeBuilder from '@axe-core/playwright';

const [site, out] = process.argv.slice(2);
const browser = await chromium.launch();
const errors = [];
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
