// Walks through the live demo like a visitor and saves the screenshots for the demo page.
// Usage: node shots.mjs <server-url> <out-dir>
import { generate } from 'otplib';
import { chromium } from 'playwright';

const [base, out] = process.argv.slice(2);
const url = (p) => new URL(p, base).toString();
const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 });
const page = await ctx.newPage();
const errors = [];
page.on('pageerror', (e) => errors.push(e.message));
const shot = (name, opts = {}) => page.screenshot({ path: `${out}/${name}.png`, ...opts });
const settle = () => page.waitForTimeout(400);
// The server's own pages are one small card in the middle of the window, so those shots are framed
// on the card (16:10, with room around it) to stay readable as thumbnails.
async function cardShot(p, name) {
  const b = await p.locator('.box .card').first().boundingBox();
  const vp = p.viewportSize();
  let h = Math.min(vp.height, b.height + 120), w = Math.min(vp.width, Math.max(b.width + 240, h * 1.6));
  h = Math.min(vp.height, w / 1.6);
  const x = Math.max(0, Math.min(vp.width - w, b.x + b.width / 2 - w / 2));
  const y = Math.max(0, Math.min(vp.height - h, b.y + b.height / 2 - h / 2));
  await p.screenshot({ path: `${out}/${name}.png`, clip: { x, y, width: w, height: h } });
}

async function signIn(email, password) {
  await page.getByLabel('Email').waitFor();
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Continue' }).click();
}

// The start page.
await page.goto(url('/'));
await shot('landing');

// The admin console signs in through the server like any other app.
await page.goto(url('/admin/'));
await page.getByRole('button', { name: 'Sign in with Auth Server' }).click();
await page.waitForURL(/\/authorize/);
await cardShot(page, 'sign-in');
await signIn('demo@auth.example', 'demo password 2026');
await page.locator('.kpi').first().waitFor();
await settle();
await shot('overview');

await page.goto(url('/admin/#/users'));
await page.locator('tr[data-id]').first().waitFor();
await settle();
await shot('users');
await page.locator('tr[data-id]', { hasText: 'Ben Carter' }).click();
await page.getByText('Activity').waitFor();
await settle();
await shot('user-locked');

await page.goto(url('/admin/#/sessions'));
await page.locator('[data-end]').first().waitFor();
await settle();
await shot('sessions');
await page.goto(url('/admin/#/apps'));
await page.locator('.app-card').first().waitFor();
await settle();
await shot('apps');
await page.goto(url('/admin/#/log'));
await page.getByRole('button', { name: 'Stolen tokens' }).click();
await settle();
await page.getByRole('button', { name: 'All', exact: true }).click();
await page.locator('.ev').nth(10).waitFor();
await settle();
await shot('security-log');

// Notebook: a new account turns on MFA.
const ctx2 = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 });
const nb = await ctx2.newPage();
nb.on('pageerror', (e) => errors.push(e.message));
const nbShot = (name) => nb.screenshot({ path: `${out}/${name}.png` });
await nb.goto(url('/demo/'));
await nb.getByRole('button', { name: 'Create an account' }).click();
await nb.getByLabel('Name').fill('Alex Rivera');
await nb.getByLabel('Email').fill('alex.rivera@example.com');
await nb.getByLabel('Password').fill('a long passphrase 42');
await nb.getByRole('button', { name: 'Create account and sign in' }).click();
await nb.waitForURL(/\/authorize/);
await nb.getByLabel('Password').fill('a long passphrase 42');
await nb.getByRole('button', { name: 'Continue' }).click();
await nb.locator('.note').first().waitFor();
await nbShot('notebook');
await nb.getByRole('link', { name: 'Account & security' }).click();
await nb.getByRole('button', { name: 'Set up' }).click();
await nb.locator('.qr svg').waitFor();
await nbShot('mfa-setup');
const secret = (await nb.locator('.secret').textContent()).trim();
await nb.getByLabel('Code', { exact: true }).fill(await generate({ secret }));
await nb.getByRole('button', { name: 'Turn on' }).click();
await nb.locator('.codes').waitFor();
await nbShot('recovery-codes');

// Signing in again now takes a code.
await nb.getByRole('button', { name: 'Sign out' }).click();
await nb.getByRole('button', { name: 'Sign in with Auth Server' }).click();
await nb.waitForURL(/\/authorize/);
await nb.getByLabel('Email').fill('alex.rivera@example.com');
await nb.getByLabel('Password').fill('a long passphrase 42');
await nb.getByRole('button', { name: 'Continue' }).click();
await nb.getByLabel('Code', { exact: true }).waitFor();
await cardShot(nb, 'mfa-step');
await nb.getByLabel('Code', { exact: true }).fill(await generate({ secret }));
await nb.getByRole('button', { name: 'Verify' }).click();
await nb.locator('.note').first().waitFor();
await nb.goto(url('/demo/#tokens'));
await nb.locator('#claims tr').first().waitFor();
await nb.getByRole('button', { name: 'Get new tokens' }).click();
await nb.locator('#log li').first().waitFor();
await nb.getByRole('button', { name: 'Reuse the old refresh token' }).click();
await nb.locator('#log li').nth(2).waitFor();
await nbShot('token-reuse');

// Acme, a third-party app: the consent screen.
const ctx3 = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 });
const acme = await ctx3.newPage();
acme.on('pageerror', (e) => errors.push(e.message));
await acme.goto(url('/acme/'));
await acme.getByRole('button', { name: 'Connect with Auth Server' }).click();
await acme.waitForURL(/\/authorize/);
await acme.getByLabel('Email').fill('demo@auth.example');
await acme.getByLabel('Password').fill('demo password 2026');
await acme.getByRole('button', { name: 'Continue' }).click();
await acme.getByRole('button', { name: 'Allow' }).waitFor();
await cardShot(acme, 'consent');
await acme.getByRole('button', { name: 'Allow' }).click();
await acme.getByText("you're connected").waitFor();
await acme.screenshot({ path: `${out}/acme.png` });

await browser.close();
if (errors.length) {
  console.error(errors.join('\n'));
  process.exit(1);
}
