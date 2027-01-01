// Notebook: a sample app that signs in through the auth server (authorization code + PKCE),
// checks the ID token itself, and uses the account API for MFA, sessions and app access.
import { ago, client, device, esc } from '/auth-server/shared/oidc.js';

const auth = client({ clientId: 'demo-web', redirectPath: '/auth-server/demo/' });
const $ = (id) => document.getElementById(id);
let me = null;

function toast(text) {
  const t = $('toast');
  t.textContent = text;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (t.hidden = true), 3500);
}

// ---------- signed out ----------
$('signin').addEventListener('click', () => auth.signIn());
$('show-register').addEventListener('click', () => { $('register').hidden = false; $('show-register').hidden = true; $('register').email.focus(); });
$('register').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = Object.fromEntries(new FormData(e.target));
  const r = await fetch('/auth-server/account/register', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(f) });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) { $('error').textContent = Array.isArray(data.message) ? data.message.join(', ') : data.message || 'Could not create the account'; return; }
  // The account exists; now sign in through the server like always.
  auth.signIn({ login_hint: f.email });
});

// ---------- notes (kept in this browser, one list per account) ----------
const notesKey = () => `notebook:notes:${me.sub}`;
const loadNotes = () => JSON.parse(localStorage.getItem(notesKey()) || 'null');
function saveNotes(notes) { localStorage.setItem(notesKey(), JSON.stringify(notes)); renderNotes(); }
function renderNotes() {
  let notes = loadNotes();
  if (!notes) {
    notes = [
      { id: 1, title: 'Welcome to Notebook', body: 'This app signed you in through the auth server. Open "Account & security" to turn on two-step verification or see your sessions.', at: Date.now() },
      { id: 2, title: 'Try a third-party app', body: 'Open Acme Analytics from the Account tab. It asks for your permission first, because it isn\'t ours.', at: Date.now() - 60_000 },
    ];
    localStorage.setItem(notesKey(), JSON.stringify(notes));
  }
  $('notes').innerHTML = notes.length
    ? notes.map((n) => `<article class="note"><b>${esc(n.title)}</b><p>${esc(n.body)}</p><div class="meta"><span>${esc(ago(n.at))}</span><button data-del="${n.id}">Delete</button></div></article>`).join('')
    : '<div class="empty">No notes yet. Write one on the left.</div>';
  $('notes').querySelectorAll('[data-del]').forEach((b) => b.addEventListener('click', () => saveNotes(loadNotes().filter((n) => n.id !== Number(b.dataset.del)))));
}
$('new-note').addEventListener('submit', (e) => {
  e.preventDefault();
  const f = e.target;
  saveNotes([{ id: Date.now(), title: f.title.value, body: f.body.value, at: Date.now() }, ...(loadNotes() || [])]);
  f.reset();
});

// ---------- account & security ----------
async function renderAccount() {
  let a;
  try { a = await auth.api('/auth-server/account/me'); } catch (e) { $('profile').innerHTML = `<p class="error">${esc(e.message)}</p>`; return; }
  $('profile').innerHTML = `<table class="kv">
    <tr><td>Name</td><td>${esc(a.name || '—')}</td></tr>
    <tr><td>Email</td><td>${esc(a.email)}</td></tr>
    <tr><td>Role</td><td>${a.role === 'admin' ? 'Admin · <a href="/auth-server/admin/">open the admin console</a>' : 'Member'}</td></tr>
    <tr><td>Member since</td><td>${esc(new Date(a.created_at).toLocaleDateString('en-GB', { dateStyle: 'medium' }))}</td></tr></table>`;
  renderMfa(a);
  const thisSession = me.sid;
  $('sessions').innerHTML = a.sessions.length ? `<table class="list"><tbody>${a.sessions.map((s) => `<tr>
      <td><b>${esc(device(s.user_agent))}</b> ${s.id === thisSession ? '<span class="badge this">This browser</span>' : ''}<div class="muted small">${esc(s.app)} · ${esc(s.ip)}</div></td>
      <td>${s.amr.includes('otp') ? '<span class="badge ok">Password + code</span>' : '<span class="badge">Password</span>'}</td>
      <td class="muted small">Active ${esc(ago(s.last_used_at))}</td>
      <td style="text-align:right">${s.id === thisSession ? '' : `<button class="btn sm danger" data-end="${esc(s.id)}">Sign out</button>`}</td></tr>`).join('')}</tbody></table>` : '<p class="muted">No other sessions.</p>';
  $('sessions').querySelectorAll('[data-end]').forEach((b) => b.addEventListener('click', async () => {
    await auth.api(`/auth-server/account/sessions/${b.dataset.end}`, { method: 'DELETE' });
    toast('That device is signed out');
    renderAccount();
  }));
  $('consents').innerHTML = a.consents.length ? `<table class="list"><tbody>${a.consents.map((c) => `<tr>
      <td><b>${esc(c.app)}</b><div class="muted small">Can see: ${esc(c.scope.split(' ').filter((s) => s !== 'openid').join(', ') || 'who you are')}</div></td>
      <td class="muted small">Since ${esc(ago(c.granted_at))}</td>
      <td style="text-align:right"><button class="btn sm danger" data-revoke="${esc(c.client_id)}">Remove access</button></td></tr>`).join('')}</tbody></table>` : '<p class="muted">No third-party apps have access.</p>';
  $('consents').querySelectorAll('[data-revoke]').forEach((b) => b.addEventListener('click', async () => {
    await auth.api(`/auth-server/account/consents/${encodeURIComponent(b.dataset.revoke)}`, { method: 'DELETE' });
    toast('Access removed. The app is signed out and must ask again.');
    renderAccount();
  }));
}

function renderMfa(a, codes) {
  const box = $('mfa');
  if (codes) {
    box.innerHTML = `<p><span class="badge ok">On</span> Two-step verification is on.</p>
      <p class="small"><b>Save these recovery codes now.</b> Each one signs you in once if you lose your phone. They won't be shown again.</p>
      <div class="codes">${codes.map((c) => `<span>${esc(c)}</span>`).join('')}</div>
      <button class="btn" id="mfa-done">I've saved them</button>`;
    $('mfa-done').onclick = () => renderAccount();
    return;
  }
  if (a.mfa) {
    box.innerHTML = `<p><span class="badge ok">On</span> You'll enter a code from your authenticator app when you sign in.</p>
      <p class="muted small">${a.recovery_codes_left} of 8 recovery codes left.</p>
      <div class="inline"><input id="mfa-code" inputmode="numeric" maxlength="6" placeholder="123456" aria-label="Current code"><button class="btn" id="new-codes">New recovery codes</button><button class="btn danger" id="mfa-off">Turn off</button></div>
      <p class="muted small">Both need a current code from your app.</p>`;
    $('new-codes').onclick = async () => {
      try { const r = await auth.api('/auth-server/account/recovery-codes', { method: 'POST', body: { code: $('mfa-code').value } }); renderMfa(a, r.recovery_codes); } catch (e) { toast(e.message); }
    };
    $('mfa-off').onclick = async () => {
      try { await auth.api('/auth-server/account/mfa/disable', { method: 'POST', body: { code: $('mfa-code').value } }); toast('Two-step verification is off'); renderAccount(); } catch (e) { toast(e.message); }
    };
    return;
  }
  box.innerHTML = `<p><span class="badge warn">Off</span> Add a second step to your sign-in: a 6-digit code from an app like Google Authenticator, 1Password or Authy.</p>
    <button class="btn primary" id="mfa-start">Set up</button>`;
  $('mfa-start').onclick = async () => {
    let s;
    try { s = await auth.api('/auth-server/account/mfa/setup', { method: 'POST' }); } catch (e) { toast(e.message); return; }
    box.innerHTML = `<p class="small">1. Scan this with your authenticator app.</p>
      <div class="qr">${s.qrSvg}<div><p class="muted small">Can't scan? Enter this key:</p><span class="secret">${esc(s.secret)}</span></div></div>
      <p class="small">2. Enter the 6-digit code it shows.</p>
      <div class="inline"><input id="mfa-code" inputmode="numeric" maxlength="6" placeholder="123456" aria-label="Code"><button class="btn primary" id="mfa-on">Turn on</button></div>`;
    $('mfa-on').onclick = async () => {
      try { const r = await auth.api('/auth-server/account/mfa/enable', { method: 'POST', body: { code: $('mfa-code').value } }); renderMfa(a, r.recovery_codes); } catch (e) { toast(e.message); }
    };
  };
}

// ---------- under the hood ----------
function renderTokens() {
  const claims = auth.claims();
  $('verified').textContent = 'Notebook checked the ID token itself: its RS256 signature matches the key the server publishes (JWKS), it was issued by this server for Notebook, it hasn\'t expired, and its nonce matches the one Notebook sent.';
  const time = (v) => `${v} (${new Date(v * 1000).toLocaleTimeString('en-GB')})`;
  $('claims').innerHTML = Object.entries(claims).map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(['iat', 'exp', 'auth_time'].includes(k) ? time(v) : Array.isArray(v) ? v.join(', ') : v)}</td></tr>`).join('');
}
const log = (text, bad = false) => $('log').insertAdjacentHTML('beforeend', `<li class="${bad ? 'bad' : ''}">${text}</li>`);
let oldRefresh = null;
$('refresh').addEventListener('click', async () => {
  try {
    const { old } = await auth.refresh();
    oldRefresh = old.refresh_token;
    log(`New access token and a new refresh token issued. The old refresh token (…${esc(oldRefresh.slice(-6))}) is now used up.`);
    $('reuse').disabled = false;
  } catch (e) { log(`Refused: ${esc(e.message)}`, true); }
});
$('reuse').addEventListener('click', async () => {
  try {
    await auth.token({ grant_type: 'refresh_token', refresh_token: oldRefresh });
    log('The old token worked, which should not happen.', true);
  } catch (e) {
    log(`Refused (${esc(e.code)}): ${esc(e.message)}. The server treated it as a stolen token and ended this whole sign-in. It's in the admin console's security log.`, true);
    try { await auth.refresh(); log('The newest refresh token still works, which should not happen.', true); } catch { log('Even the newest refresh token no longer works. Sign in again to start a new session.', true); }
  }
  $('reuse').disabled = true; $('refresh').disabled = true;
});

// ---------- tabs and start ----------
function showTab() {
  const tab = ['notes', 'account', 'tokens'].includes(location.hash.slice(1)) ? location.hash.slice(1) : 'notes';
  document.querySelectorAll('.tab').forEach((s) => (s.hidden = s.id !== `tab-${tab}`));
  document.querySelectorAll('.tabs a').forEach((a) => a.classList.toggle('on', a.dataset.tab === tab));
  if (tab === 'account') renderAccount();
  if (tab === 'tokens') renderTokens();
}
window.addEventListener('hashchange', showTab);
$('signout').addEventListener('click', () => auth.signOut());

(async () => {
  let session;
  try { session = await auth.resume(); } catch (e) { $('out').hidden = false; $('error').textContent = e.message; return; }
  if (!session) { $('out').hidden = false; return; }
  me = session.claims;
  $('who').textContent = me.name || me.email;
  $('in').hidden = false;
  renderNotes();
  showTab();
})();
