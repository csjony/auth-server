// Signs in to the demo app through the auth server and saves the screenshots.
// Usage: node shots.mjs <app-url> <out-dir>
import { chromium } from 'playwright';

const [base, out] = process.argv.slice(2);
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 860 }, deviceScaleFactor: 2 });
const errors = [];
page.on('pageerror', (e) => errors.push(e.message));

await page.goto(base);
await page.getByRole('button', { name: 'Sign in with Auth Server' }).waitFor();
await page.screenshot({ path: `${out}/app.png` });
await page.getByRole('button', { name: 'Sign in with Auth Server' }).click();

await page.getByLabel('Email').waitFor();
await page.screenshot({ path: `${out}/sign-in.png` });
await page.getByLabel('Email').fill('demo@auth.example');
await page.getByLabel('Password').fill('demo password 2026');
await page.getByRole('button', { name: 'Sign in' }).click();

await page.locator('#claims tr').first().waitFor();
await page.screenshot({ path: `${out}/signed-in.png` });

await page.getByRole('button', { name: 'Get new tokens' }).click();
await page.locator('#log li').first().waitFor();
await page.getByRole('button', { name: 'Reuse the old refresh token' }).click();
await page.locator('#log li').nth(2).waitFor();
await page.screenshot({ path: `${out}/reuse.png`, fullPage: true });

await browser.close();
if (errors.length) {
  console.error(errors.join('\n'));
  process.exit(1);
}
