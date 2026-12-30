import { ready } from './boot.js';
import { jwt, tell, totp } from './wire.js';

const $ = (id) => document.getElementById(id);
const frame = $('app');
const base = new URL('./', location.href);
const TRY = {
  admin: 'You are the demo admin. <b>Ben Carter</b> just got locked out: open Users and unlock the account.',
  demo: 'Sign in with the demo account, or <b>make your own</b> and turn on two-step sign-in under Account &amp; security.',
  acme: 'Acme is not part of the company. <b>Connect it</b> and see what it has to ask you first.',
};

/* ---- the open app ---- */
let current = 'admin';
function select(app) {
  current = app;
  for (const t of document.querySelectorAll('[data-app]')) t.setAttribute('aria-selected', String(t.dataset.app === app));
  $('try').innerHTML = TRY[app];
}
function open(app) { select(app); frame.src = `${app}/`; }
for (const t of document.querySelectorAll('[data-app]')) t.onclick = () => open(t.dataset.app);
const address = () => {
  try {
    const u = new URL(frame.contentWindow.location.href);
    if (u.protocol === 'about:') return;
    const path = u.pathname.slice(base.pathname.length - 1);
    $('address').textContent = `auth.example${path}${u.search.length > 60 ? `${u.search.slice(0, 60)}…` : u.search}${u.hash}`;
    const app = /^\/(admin|demo|acme)\//.exec(path)?.[1];
    if (app && app !== current) select(app);
  } catch { /* between two pages */ }
};
frame.addEventListener('load', address);
setInterval(address, 400);

/* ---- what just happened ---- */
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
const rows = (o) => Object.entries(o).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(typeof v === 'object' ? JSON.stringify(v) : String(v).length > 90 ? `${String(v).slice(0, 90)}…` : v)}</dd>`).join('');
const list = $('wire');
function add(w) {
  const line = tell(w);
  if (w.path === '/account/mfa/setup' && w.json?.secret) phone(w.json.secret);
  if (!line) return;
  const li = document.createElement('li');
  li.className = line.tone ?? '';
  const claims = line.token && jwt(line.token);
  const sent = rows(w.sent ?? {});
  li.innerHTML = `<p>${esc(line.text)}</p>${line.note ? `<p class="note">${esc(line.note)}</p>` : ''}<details><summary><code>${w.method} ${esc(w.path)}</code> <span>${w.status}</span></summary>${sent ? `<h3>Sent</h3><dl>${sent}</dl>` : ''}${claims ? `<h3>Inside the token</h3><dl>${rows(claims)}</dl>` : ''}${w.to ? `<h3>Sent back to</h3><p class="to">${esc(w.to.replace(base.href.slice(0, -1), 'auth.example').slice(0, 180))}</p>` : ''}</details>`;
  list.append(li);
  while (list.children.length > 40) list.firstChild.remove();
  list.scrollTo({ top: list.scrollHeight, behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
}
navigator.serviceWorker?.addEventListener('message', (e) => { if (e.data.wire) add(e.data.wire); });

/* ---- the phone ---- */
let secret = sessionStorage.getItem('phone');
function phone(s) { secret = s; sessionStorage.setItem('phone', s); tick(); }
async function tick() {
  $('phone').hidden = !secret;
  if (!secret) return;
  const code = await totp(secret);
  $('code').textContent = `${code.slice(0, 3)} ${code.slice(3)}`;
  $('left').style.scale = `${1 - (Date.now() % 30_000) / 30_000} 1`;
}
setInterval(tick, 1000);
tick();

/* ---- start: the server, then the console signs in through it like any other app ---- */
const seen = (sel) => new Promise((ok, no) => {
  const t = Date.now();
  const look = () => {
    const el = frame.contentDocument?.querySelector(sel);
    if (el && el.offsetParent !== null) ok(el); else if (Date.now() - t > 15_000) no(new Error(`${sel} did not show`)); else setTimeout(look, 40);
  };
  look();
});
select('admin');
try {
  await ready;
  $('cover-text').textContent = 'Signing in to the console as the demo admin';
  frame.src = 'admin/';
  await Promise.race([seen('#signin'), seen('.kpi')]);
  if (!frame.contentDocument.querySelector('.kpi')) {
    frame.contentDocument.querySelector('#signin').click();
    (await seen('.fill')).click();
    $('cover').classList.add('clear');
    await new Promise((ok) => setTimeout(ok, 500));
    frame.contentDocument.querySelector('form [type=submit]').click();
    await seen('.kpi');
  }
  $('cover').hidden = true;
} catch (e) {
  $('cover').classList.add('failed');
  $('cover-text').innerHTML = `This browser would not start the server here. ${esc(e.message)} <a href="https://auth-server-demo.onrender.com/">Open the hosted one</a>, which can take a minute to wake.`;
}

$('about-open').onclick = () => $('about').showModal();
$('about').onclick = (e) => { if (e.target === $('about')) $('about').close(); };
fetch('live.json').then((r) => (r.ok ? r.json() : null)).then((c) => { if (c?.url) $('live-link').href = c.url; }).catch(() => {});
