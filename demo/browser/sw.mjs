// The sign-in server inside a service worker: it answers this site's own /authorize, /token, /account and
// /admin/api requests with the controllers and services from src/, so the pages, redirects and tokens are the
// real ones. The database is demo/memory.cjs, filled by the server's own prisma/demo.ts, and kept in the
// browser for half an hour after the last visit.
import './env.mjs';
import { exportPKCS8, generateKeyPair } from 'jose';
import { PrismaClient } from '../memory.cjs';
import { get, knows, serve } from './nest.mjs';
import { config } from '../../dist/src/config.js';
import '../../dist/src/oidc.controller.js';
import '../../dist/src/account.controller.js';
import '../../dist/src/admin.controller.js';
import { LOCKED_EMAIL } from '../../dist/src/demo.js';
import { PrismaService } from '../../dist/src/prisma.service.js';

const base = new URL(self.registration.scope).pathname.replace(/\/$/, '');
const VERSION = __VERSION__;
const KEEP = 30 * 60_000;

/* ---- one stored text, in IndexedDB ---- */
const idb = (mode, act) => new Promise((ok, no) => {
  const open = indexedDB.open('auth-server', 1);
  open.onupgradeneeded = () => open.result.createObjectStore('kv');
  open.onerror = () => no(open.error);
  open.onsuccess = () => { const t = open.result.transaction('kv', mode); const r = act(t.objectStore('kv')); t.oncomplete = () => { open.result.close(); ok(r.result); }; t.onerror = () => no(t.error); };
});
const readSaved = () => idb('readonly', (s) => s.get('state')).catch(() => null);
const save = (state) => idb('readwrite', (s) => s.put(state, 'state')).catch(() => {});

let up;
let prisma;
let born; // when this visitor's server first started: a page that knew an earlier one signs in again
let savedAt = 0;
async function start() {
  const saved = await readSaved();
  if (saved && saved.version === VERSION && Date.now() - saved.at < KEEP) {
    config.signingKeyPem = saved.pem;
    prisma = await get(PrismaService);
    prisma.load(saved.db);
    born = saved.born;
    return;
  }
  if (!config.signingKeyPem) config.signingKeyPem = await exportPKCS8((await generateKeyPair('RS256', { extractable: true })).privateKey);
  // The server's demo script makes the company; it says so by disconnecting.
  const seeded = new Promise((done) => { PrismaClient.onDisconnect = (db) => done(db.dump()); });
  runSeed();
  const db = await seeded;
  PrismaClient.onDisconnect = null;
  prisma = await get(PrismaService);
  prisma.load(db);
  born = Date.now();
  await keep();
}
const keep = () => save({ version: VERSION, at: (savedAt = Date.now()), born, pem: config.signingKeyPem, db: prisma.dump() });
// The page's advice depends on it: the account to unlock is one nobody has unlocked yet.
const state = () => ({ born, toUnlock: prisma.tables.user.some((u) => u.email === LOCKED_EMAIL && u.lockedUntil) });
const runSeed = () => require('../../dist/prisma/demo.js');
const ready = () => (up ??= start());

/* ---- telling the page what happened ---- */
const tell = async (msg) => { for (const c of await self.clients.matchAll({ includeUncontrolled: true })) c.postMessage(msg); };
let log = [];
PrismaClient.onChange = (model, row) => { if (model === 'auditEvent' && row) log.push({ type: row.type, email: row.email, detail: row.detail }); };
const HIDE = new Set(['password']);
const show = (o) => Object.fromEntries(Object.entries(o ?? {}).filter(([, v]) => typeof v === 'string' || typeof v === 'number').map(([k, v]) => [k, HIDE.has(k) ? '••••••••' : v]));

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim().then(ready)));
self.addEventListener('message', (e) => { if (e.data === 'ready?') e.waitUntil(ready().then(() => e.source.postMessage({ ready: true, ...state() }), (x) => e.source.postMessage({ failed: String(x) }))); });

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== location.origin || !url.pathname.startsWith(`${base}/`)) return;
  const path = url.pathname.slice(base.length);
  if (!knows(event.request.method, path)) return; // a page, a script, a font: the network has those
  event.respondWith(answer(event, url, path));
});

async function answer(event, url, path) {
  await ready();
  const r = event.request;
  const headers = Object.fromEntries(r.headers);
  headers['user-agent'] ??= navigator.userAgent;
  let body;
  if (!['GET', 'DELETE'].includes(r.method)) {
    const text = await r.text();
    body = (headers['content-type'] ?? '').includes('json') ? JSON.parse(text || '{}') : Object.fromEntries(new URLSearchParams(text));
  }
  const before = prisma.serial;
  log = [];
  const query = Object.fromEntries(url.searchParams);
  const out = await serve({ method: r.method, path, query, headers, body, ip: 'this browser' });
  const events = log;
  // Forms on the server's own pages post to /authorize…; here the server lives under this site's folder.
  if (typeof out.body === 'string' && out.headers['content-type']?.startsWith('text/html')) out.body = out.body.replaceAll('action="/', `action="${base}/`).replaceAll('url(/fonts/', `url(${base}/fonts/`);
  let json = null;
  try { if (out.headers['content-type'] === 'application/json') json = JSON.parse(out.body); } catch { /* not JSON */ }
  const title = /<title>([^<]*)/.exec(out.body ?? '')?.[1];
  event.waitUntil(Promise.all([
    tell({ wire: { method: r.method, path, sent: show(body ?? query), bearer: headers.authorization?.startsWith('Bearer') ?? false, status: out.status, to: out.headers.location, title, json: path === '/token' || path.startsWith('/account/mfa') || out.status >= 400 ? json : null, events }, ...state() }),
    // Reading counts as being here too, so it is noted now and then.
    r.method !== 'GET' || prisma.serial !== before || Date.now() - savedAt > 60_000 ? keep() : null,
  ]));
  if (out.status === 302) return Response.redirect(out.headers.location, 302);
  return new Response(out.status === 204 ? null : out.body, { status: out.status, headers: out.headers });
}
