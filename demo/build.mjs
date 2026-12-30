// Builds the copy of this server that runs in a visitor's browser, into <out>.
// Usage: npx tsc -p . && node demo/build.mjs <out> [/base-path]     (the path it will be served under)
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { build } from 'esbuild';

const [out, base = '/auth-server'] = process.argv.slice(2);
mkdirSync(out, { recursive: true });

// 1. The server itself: src/ as compiled by tsc (which writes down constructor and route types), bundled for a
//    service worker, with small stand-ins for what only exists in Node.
const here = (f) => join(import.meta.dirname, f);
const { outputFiles } = await build({
  entryPoints: [here('browser/sw.mjs')],
  bundle: true,
  minify: true,
  write: false,
  format: 'iife',
  platform: 'browser',
  target: 'es2022',
  define: { __VERSION__: '"@@VERSION@@"', global: 'globalThis' },
  alias: {
    '@nestjs/common': here('browser/nest.mjs'),
    '@nestjs/throttler': here('browser/nest.mjs'),
    '@node-rs/argon2': here('browser/argon2.mjs'),
    '@prisma/client': here('memory.cjs'),
    'node:crypto': here('browser/node.mjs'),
  },
  logLevel: 'warning',
});
const code = outputFiles[0].text;
const version = createHash('sha256').update(code).digest('hex').slice(0, 10);
writeFileSync(join(out, 'sw.js'), code.replace('@@VERSION@@', version));

// 2. The pages the server serves, unchanged but for their addresses: here everything lives under one folder.
const PAGES = ['admin', 'demo', 'acme', 'shared', 'fonts'];
const PATHS = [...PAGES.map((p) => `${p}/`), 'token', 'revoke', 'authorize', 'account/', 'admin/api', '.well-known/'];
for (const p of PAGES) cpSync(here(`../public/${p}`), join(out, p), { recursive: true });
for (const p of PAGES.slice(0, 4)) {
  for (const f of readdirSync(join(out, p))) {
    const file = join(out, p, f);
    let text = readFileSync(file, 'utf8');
    for (const path of PATHS) for (const q of ['"', "'", '`', '(']) text = text.replaceAll(`${q}/${path}`, `${q}${base}/${path}`);
    text = text.replaceAll('href="/"', `href="${base}/" target="_top"`).replace(/Changes reset when the server restarts\./, 'It all runs in your browser.');
    // Inside the page's window the page itself says what this is.
    if (f.endsWith('.html')) text = text.replace('</head>', '<style>.framed .banner { display: none }</style><script>if (self !== top) document.documentElement.classList.add("framed")</script></head>');
    writeFileSync(file, text);
  }
}
// Each app waits for the server to be there before its first request.
const oidc = join(out, 'shared/oidc.js');
writeFileSync(oidc, `import { ready } from '../boot.js';\nawait ready;\n${readFileSync(oidc, 'utf8')}`);

// 3. The page around them.
for (const f of ['index.html', 'page.css', 'page.js', 'wire.js', 'boot.js', 'icon.svg']) cpSync(here(f), join(out, f));
console.log(`sw.js ${(code.length / 1024).toFixed(0)} KB, version ${version}`);
