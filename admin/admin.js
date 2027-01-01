import { ago, client, device, esc } from '/auth-server/shared/oidc.js';

const auth = client({ clientId: 'admin-console', redirectPath: '/auth-server/admin/' });
const $ = (id) => document.getElementById(id);
const view = $('view');
const api = (path, opts) => auth.api(`/auth-server/admin/api${path}`, opts);
let me = null;

// ---------- small helpers ----------
const COLORS = ['#0f766e', '#4f46e5', '#b45309', '#be185d', '#2563eb', '#7c3aed', '#047857', '#c2410c'];
const initials = (name, email) => (name || email).split(/[\s.@]/).filter(Boolean).slice(0, 2).map((s) => s[0].toUpperCase()).join('');
const avatar = (u) => {
  const c = COLORS[[...(u.email || '')].reduce((a, ch) => a + ch.charCodeAt(0), 0) % COLORS.length];
  return `<span class="avatar" style="background:${c}">${esc(initials(u.name, u.email))}</span>`;
};
const who = (u) => `<div class="who">${avatar(u)}<div><b>${esc(u.name || u.email)}</b><span>${esc(u.email)}</span></div></div>`;
const when = (v) => (v ? `<span title="${esc(new Date(v).toLocaleString('en-GB'))}">${esc(ago(v))}</span>` : '<span class="muted">never</span>');
const num = (n) => Number(n).toLocaleString('en-GB');

function toast(text) {
  const t = $('toast');
  t.textContent = text;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (t.hidden = true), 3200);
}

/** A modal that resolves with the form's values, or null when cancelled. */
function modal(html, { onOpen } = {}) {
  const m = $('modal');
  const card = m.querySelector('.modal-card');
  card.innerHTML = html;
  m.hidden = false;
  onOpen?.(card);
  card.querySelector('input,textarea,button.primary,button.danger')?.focus();
  return new Promise((resolve) => {
    const close = (v) => { m.hidden = true; card.innerHTML = ''; resolve(v); };
    card.querySelector('[data-cancel]')?.addEventListener('click', () => close(null));
    m.onclick = (e) => { if (e.target === m) close(null); };
    document.onkeydown = (e) => { if (e.key === 'Escape' && !m.hidden) close(null); };
    card.querySelector('form')?.addEventListener('submit', (e) => {
      e.preventDefault();
      close(Object.fromEntries(new FormData(e.target).entries()));
    });
  });
}

const confirmAction = (title, body, label, danger = false) =>
  modal(`<form><h3>${esc(title)}</h3><p class="muted" style="margin:0">${body}</p>
    <div class="row"><button type="button" class="btn" data-cancel>Cancel</button>
    <button class="btn ${danger ? 'danger solid' : 'primary'}">${esc(label)}</button></div></form>`);

async function act(fn, done) {
  try { await fn(); if (done) toast(done); route(); } catch (e) { toast(e.message); }
}

// ---------- the security log's words ----------
const EVENTS = {
  'sign_in.success': ['Signed in', 'ok', '→'],
  'sign_in.failure': ['Sign-in failed', 'bad', '!'],
  sign_out: ['Signed out', '', '←'],
  'mfa.challenge_failed': ['Wrong MFA code', 'bad', '!'],
  'mfa.enabled': ['Turned on MFA', 'ok', '✓'],
  'mfa.disabled': ['MFA turned off', 'warn', '○'],
  'mfa.recovery_code_used': ['Used a recovery code', 'warn', '⚿'],
  'recovery_codes.regenerated': ['New recovery codes', '', '⚿'],
  'account.locked': ['Account locked', 'bad', '⊘'],
  'account.unlocked': ['Account unlocked', 'brand', '⊙'],
  'user.created': ['Account created', 'brand', '+'],
  'user.disabled': ['Account disabled', 'bad', '⊘'],
  'user.enabled': ['Account enabled', 'ok', '⊙'],
  'user.role_changed': ['Role changed', 'brand', '★'],
  'user.password_changed': ['Password changed', 'brand', '⚿'],
  'consent.granted': ['Gave an app access', 'brand', '✓'],
  'consent.denied': ['Refused an app access', '', '✕'],
  'consent.revoked': ['Took an app’s access back', 'warn', '✕'],
  'session.revoked': ['Session ended', 'warn', '⧉'],
  'token.reuse_detected': ['Stolen token suspected', 'bad', '⚠'],
  'client.created': ['App added', 'brand', '▣'],
  'client.updated': ['App changed', '', '▣'],
  'client.deleted': ['App deleted', 'warn', '▣'],
};
const REASONS = {
  wrong_password: 'Wrong password',
  unknown_email: 'Unknown email',
  locked: 'Account was locked',
  disabled: 'Account is disabled',
  mfa_code: 'Wrong MFA code',
};
function detailText(e) {
  const d = e.detail || {};
  const parts = [];
  if (d.reason) parts.push(REASONS[d.reason] || d.reason);
  if (d.amr) parts.push(d.amr.includes('otp') ? 'password + MFA' : 'password only');
  if (d.by) parts.push(`by ${d.by}`);
  if (d.from && d.to) parts.push(`${d.from} → ${d.to}`);
  if (d.after_failures) parts.push(`after ${d.after_failures} wrong passwords, for ${d.minutes} min`);
  if (d.sessions_ended != null) parts.push(`${d.sessions_ended} session(s) ended`);
  if (d.sessions != null) parts.push(`${d.sessions} session(s)`);
  if (d.scope) parts.push(`scopes: ${d.scope}`);
  if (d.name) parts.push(d.name);
  if (e.type === 'token.reuse_detected') parts.push('an old refresh token came back, so the whole sign-in was ended');
  return parts.join(' · ');
}
const appName = (id) => apps.get(id) || id || '';
let apps = new Map();

function eventRow(e, { showUser = true } = {}) {
  const [label, tone, icon] = EVENTS[e.type] || [e.type, '', '•'];
  const user = showUser && (e.email ? `<a href="#/users/${esc(e.userId || '')}" ${e.userId ? '' : 'onclick="return false"'}>${esc(e.email)}</a>` : '');
  return `<div class="ev"><span class="ev-icon ${tone}">${icon}</span>
    <div><b>${esc(label)}</b> ${user ? `<span class="muted">·</span> ${user}` : ''}
      <div class="meta">${esc([detailText(e), appName(e.clientId), e.ip, e.userAgent && device(e.userAgent)].filter(Boolean).join(' · '))}</div></div>
    <span class="meta">${when(e.at)}</span></div>`;
}

// ---------- views ----------
async function overview() {
  const o = await api('/overview');
  const max = Math.max(1, ...o.days.map((d) => d.success + d.failure));
  const W = 700, H = 210, pad = 26, bw = (W - pad) / o.days.length;
  const bars = o.days.map((d, i) => {
    const x = pad + i * bw + bw * 0.18, w = bw * 0.64;
    const hs = ((H - 24) * d.success) / max, hf = ((H - 24) * d.failure) / max;
    const day = new Date(d.day);
    return `<g><title>${day.toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'short' })}: ${d.success} sign-ins, ${d.failure} failures</title>
      <rect x="${x}" y="${H - 20 - hs - hf}" width="${w}" height="${hf}" rx="3" fill="#f87171"/>
      <rect x="${x}" y="${H - 20 - hs}" width="${w}" height="${hs}" rx="3" fill="#0f766e"/>
      ${i % 2 === 0 ? `<text x="${x + w / 2}" y="${H - 4}" text-anchor="middle">${day.getUTCDate()} ${day.toLocaleDateString('en-GB', { month: 'short' })}</text>` : ''}</g>`;
  }).join('');
  const grid = [0, 0.5, 1].map((f) => `<line x1="${pad}" x2="${W}" y1="${H - 20 - (H - 24) * f}" y2="${H - 20 - (H - 24) * f}" stroke="#eef0f5"/><text x="0" y="${H - 16 - (H - 24) * f}">${Math.round(max * f)}</text>`).join('');
  const maxReason = Math.max(1, ...o.failure_reasons_7d.map((r) => r.n));
  const maxApp = Math.max(1, ...o.sign_ins_by_app_7d.map((r) => r.n));
  view.innerHTML = `
    <div class="cards">
      <div class="kpi"><div class="label">Users</div><div class="value">${num(o.users)}</div><div class="sub">${o.admins} admins</div></div>
      <div class="kpi ${o.mfa_percent >= 70 ? 'ok' : ''}"><div class="label">MFA turned on</div><div class="value">${o.mfa_percent}%</div><div class="sub">of all accounts</div></div>
      <div class="kpi"><div class="label">Active sessions</div><div class="value">${num(o.active_sessions)}</div><div class="sub">across all apps</div></div>
      <div class="kpi"><div class="label">Sign-ins, last 24 h</div><div class="value">${num(o.sign_ins_24h)}</div><div class="sub">successful</div></div>
      <div class="kpi ${o.failures_24h ? 'bad' : ''}"><div class="label">Failed, last 24 h</div><div class="value">${num(o.failures_24h)}</div><div class="sub">passwords and MFA codes</div></div>
      <div class="kpi ${o.locked ? 'bad' : ''}"><div class="label">Locked or disabled</div><div class="value">${o.locked + o.disabled}</div><div class="sub">${o.locked} locked · ${o.disabled} disabled</div></div>
    </div>
    <div class="grid2">
      <div class="panel chart"><h2>Sign-ins per day <small>last 14 days</small></h2>
        <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${grid}${bars}</svg>
        <div class="legend"><span><i style="background:#0f766e"></i>Successful</span><span><i style="background:#f87171"></i>Failed</span></div></div>
      <div class="panel"><h2>Why sign-ins failed <small>7 days</small></h2>
        <div class="bars">${o.failure_reasons_7d.map((r) => `<div class="bar-row"><span>${esc(REASONS[r.reason] || r.reason)}</span><div class="bar-track"><div class="bar-fill bad" style="width:${(100 * r.n) / maxReason}%"></div></div><b>${r.n}</b></div>`).join('') || '<p class="muted">No failures.</p>'}</div>
        <h2 style="margin-top:22px">Sign-ins by app <small>7 days</small></h2>
        <div class="bars">${o.sign_ins_by_app_7d.map((r) => `<div class="bar-row"><span>${esc(r.name)}</span><div class="bar-track"><div class="bar-fill" style="width:${(100 * r.n) / maxApp}%"></div></div><b>${r.n}</b></div>`).join('')}</div>
      </div>
    </div>
    <div class="panel"><h2>Needs a look <small><a href="#/log">Full security log →</a></small></h2>
      <div class="events">${o.recent.map((e) => eventRow(e)).join('') || '<p class="empty">Nothing yet.</p>'}</div></div>`;
}

let userQuery = { q: '', filter: '' };
async function users() {
  const params = new URLSearchParams(userQuery);
  const { users } = await api(`/users?${params}`);
  const filters = [['', 'All'], ['admins', 'Admins'], ['mfa', 'MFA on'], ['no-mfa', 'No MFA'], ['locked', 'Locked'], ['disabled', 'Disabled']];
  view.innerHTML = `
    <div class="toolbar">
      <input id="q" type="search" placeholder="Search name or email" value="${esc(userQuery.q)}">
      <div class="chips">${filters.map(([v, l]) => `<button class="chip ${userQuery.filter === v ? 'on' : ''}" data-filter="${v}">${l}</button>`).join('')}</div>
      <span class="spacer"></span><span class="muted">${users.length} ${users.length === 1 ? 'person' : 'people'}</span>
    </div>
    <div class="panel" style="padding:4px 8px"><table class="t stack">
      <thead><tr><th>Person</th><th>Role</th><th>MFA</th><th>Status</th><th>Sessions</th><th>Last sign-in</th></tr></thead>
      <tbody>${users.map((u) => `<tr class="click" data-id="${esc(u.id)}">
        <td>${who(u)}</td>
        <td data-l="Role">${u.role === 'admin' ? '<span class="badge brand">Admin</span>' : '<span class="muted">Member</span>'}</td>
        <td data-l="MFA">${u.mfa ? '<span class="badge ok">On</span>' : '<span class="badge warn">Off</span>'}</td>
        <td data-l="Status">${u.disabled ? '<span class="badge bad"><span class="dot"></span>Disabled</span>' : u.locked ? `<span class="badge bad"><span class="dot"></span>Locked · ${esc(ago(u.locked_until))}</span>` : '<span class="badge ok"><span class="dot"></span>Active</span>'}</td>
        <td data-l="Sessions">${u.active_sessions || '<span class="muted">0</span>'}</td>
        <td data-l="Last sign-in">${when(u.last_sign_in_at)}</td></tr>`).join('') || '<tr><td colspan="6" class="empty">No one matches.</td></tr>'}</tbody></table></div>`;
  let t;
  $('q').addEventListener('input', (e) => { clearTimeout(t); t = setTimeout(() => { userQuery.q = e.target.value; users().then(() => { $('q').focus(); $('q').setSelectionRange(99, 99); }); }, 250); });
  view.querySelectorAll('[data-filter]').forEach((b) => b.addEventListener('click', () => { userQuery.filter = b.dataset.filter; users(); }));
  view.querySelectorAll('tr[data-id]').forEach((r) => r.addEventListener('click', () => (location.hash = `#/users/${r.dataset.id}`)));
}

async function userPage(id) {
  const { user: u, sessions, consents, events } = await api(`/users/${encodeURIComponent(id)}`);
  $('title').textContent = u.name || u.email;
  const self = u.id === me.sub;
  const status = u.disabled ? '<span class="badge bad">Disabled</span>' : u.locked ? '<span class="badge bad">Locked</span>' : '<span class="badge ok">Active</span>';
  view.innerHTML = `
    <a class="back" href="#/users">← All users</a>
    <div class="panel">
      <div class="profile">${avatar(u)}<div><h2>${esc(u.name || u.email)}</h2><div class="muted">${esc(u.email)} · ${status} ${u.role === 'admin' ? '<span class="badge brand">Admin</span>' : ''}</div></div>
        <div class="actions">
          ${u.locked ? '<button class="btn" data-do="unlock">Unlock</button>' : ''}
          ${u.mfa ? '<button class="btn" data-do="reset-mfa">Reset MFA</button>' : ''}
          <button class="btn" data-do="revoke-sessions" ${sessions.some((s) => !s.revokedAt) ? '' : 'disabled'}>End all sessions</button>
          ${self ? '' : `<button class="btn" data-do="role">${u.role === 'admin' ? 'Remove admin' : 'Make admin'}</button>`}
          ${self ? '' : u.disabled ? '<button class="btn primary" data-do="enable">Enable account</button>' : '<button class="btn danger" data-do="disable">Disable account</button>'}
        </div></div>
      <div class="facts">
        <div><span>MFA</span><b>${u.mfa ? `On · ${u.recovery_codes_left} recovery codes left` : 'Off'}</b></div>
        <div><span>Last sign-in</span><b>${u.last_sign_in_at ? esc(new Date(u.last_sign_in_at).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' })) : 'Never'}</b></div>
        <div><span>Member since</span><b>${esc(new Date(u.created_at).toLocaleDateString('en-GB', { dateStyle: 'medium' }))}</b></div>
        <div><span>Active sessions</span><b>${sessions.filter((s) => !s.revokedAt).length}</b></div>
      </div>
    </div>
    <div class="grid2e">
      <div class="panel"><h2>Sessions</h2>${sessionsTable(sessions, { showUser: false })}</div>
      <div class="panel"><h2>Apps with access <small>third-party apps only</small></h2>
        ${consents.length ? `<table class="t"><tbody>${consents.map((c) => `<tr><td><b>${esc(c.app)}</b><div class="muted small">${esc(c.scope)}</div></td><td class="muted">${when(c.granted_at)}</td></tr>`).join('')}</tbody></table>` : '<p class="muted">No third-party apps.</p>'}</div>
    </div>
    <div class="panel"><h2>Activity</h2><div class="events">${events.map((e) => eventRow(e, { showUser: false })).join('') || '<p class="empty">No activity yet.</p>'}</div></div>`;

  const name = esc(u.name || u.email);
  const handlers = {
    unlock: () => act(() => api(`/users/${id}/unlock`, { method: 'POST' }), `${u.name || u.email} can sign in again`),
    'reset-mfa': async () => (await confirmAction('Reset MFA?', `${name} will sign in with a password only, then can set up a new authenticator. Use this when they've lost their phone and their recovery codes.`, 'Reset MFA')) && act(() => api(`/users/${id}/reset-mfa`, { method: 'POST' }), 'MFA reset'),
    'revoke-sessions': async () => (await confirmAction('End all sessions?', `${name} will be signed out of every app and device. Their refresh tokens stop working at once.`, 'End sessions', true)) && act(() => api(`/users/${id}/revoke-sessions`, { method: 'POST' }), 'Sessions ended'),
    role: async () => {
      const to = u.role === 'admin' ? 'user' : 'admin';
      if (await confirmAction(to === 'admin' ? 'Make admin?' : 'Remove admin?', to === 'admin' ? `${name} will be able to use this console: manage users, sessions and apps.` : `${name} will no longer be able to use this console.`, to === 'admin' ? 'Make admin' : 'Remove admin')) {
        act(() => api(`/users/${id}/role`, { method: 'POST', body: { role: to } }), 'Role changed');
      }
    },
    disable: async () => (await confirmAction('Disable this account?', `${name} won't be able to sign in, and every session ends now. You can enable the account again later.`, 'Disable account', true)) && act(() => api(`/users/${id}/disable`, { method: 'POST' }), 'Account disabled'),
    enable: () => act(() => api(`/users/${id}/enable`, { method: 'POST' }), 'Account enabled'),
  };
  view.querySelectorAll('[data-do]').forEach((b) => b.addEventListener('click', handlers[b.dataset.do]));
  bindSessionButtons();
}

function sessionsTable(sessions, { showUser = true } = {}) {
  if (!sessions.length) return '<p class="empty">No sessions.</p>';
  return `<table class="t stack"><thead><tr>${showUser ? '<th>Person</th>' : ''}<th>App</th><th>Device</th><th>Started</th><th>Last active</th><th></th></tr></thead><tbody>
    ${sessions.map((s) => `<tr>
      ${showUser ? `<td>${who({ name: s.name, email: s.email })}</td>` : ''}
      <td data-l="App">${esc(s.app)} ${s.amr?.includes('otp') ? '<span class="badge ok" title="Signed in with password and MFA">MFA</span>' : ''}</td>
      <td data-l="Device">${esc(device(s.userAgent))}<div class="muted small mono">${esc(s.ip)}</div></td>
      <td data-l="Started">${when(s.createdAt)}</td><td data-l="Last active">${s.revokedAt ? `<span class="badge">Ended · ${esc((s.revokedReason || '').replace(/_/g, ' '))}</span>` : when(s.lastUsedAt)}</td>
      <td class="act" style="text-align:right">${s.revokedAt ? '' : `<button class="btn sm danger" data-end="${esc(s.id)}">End</button>`}</td></tr>`).join('')}</tbody></table>`;
}
function bindSessionButtons() {
  view.querySelectorAll('[data-end]').forEach((b) => b.addEventListener('click', async () => {
    if (await confirmAction('End this session?', 'That device is signed out, and its refresh token stops working at once.', 'End session', true)) {
      act(() => api(`/sessions/${b.dataset.end}`, { method: 'DELETE' }), 'Session ended');
    }
  }));
}

async function sessions() {
  const { sessions } = await api('/sessions?active=1');
  const people = new Set(sessions.map((s) => s.userId)).size;
  view.innerHTML = `<p class="muted" style="margin-top:0">${sessions.length} active sessions for ${people} people. A session is one sign-in on one device; ending it stops its refresh token, so the app has to sign in again.</p>
    <div class="panel" style="padding:4px 8px">${sessionsTable(sessions)}</div>`;
  bindSessionButtons();
}

async function appsView() {
  const { clients } = await api('/clients');
  view.innerHTML = `
    <div class="toolbar"><span class="muted">Apps that may sign people in. Every app uses PKCE; third-party apps show a consent screen first.</span><span class="spacer"></span><button class="btn primary" id="new-app">New app</button></div>
    <div class="apps">${clients.map((c) => `<div class="app-card">
      <div class="app-head"><span class="app-logo" style="background:${/^#[0-9a-f]{6}$/i.test(c.color) ? c.color : '#4f46e5'}">${esc(c.name[0])}</span>
        <div><b>${esc(c.name)}</b><span class="mono muted">${esc(c.id)}</span></div>
        <span class="spacer"></span>${c.firstParty ? '<span class="badge brand">First-party</span>' : '<span class="badge warn">Third-party</span>'}</div>
      ${c.description ? `<div class="muted">${esc(c.description)}</div>` : ''}
      <div class="uris">${c.redirectUris.map((u) => `<code>${esc(u)}</code>`).join('')}</div>
      <div class="app-stats"><span><b>${c.active_sessions}</b> active ${c.active_sessions === 1 ? 'session' : 'sessions'}</span>${c.firstParty ? '' : `<span><b>${c.consents}</b> ${c.consents === 1 ? 'person' : 'people'} gave access</span>`}<span class="spacer"></span>
        <button class="btn sm" data-edit="${esc(c.id)}">Edit</button>${c.built_in ? '' : `<button class="btn sm danger" data-del="${esc(c.id)}">Delete</button>`}</div>
    </div>`).join('')}</div>`;
  const byId = new Map(clients.map((c) => [c.id, c]));
  $('new-app').addEventListener('click', () => appForm());
  view.querySelectorAll('[data-edit]').forEach((b) => b.addEventListener('click', () => appForm(byId.get(b.dataset.edit))));
  view.querySelectorAll('[data-del]').forEach((b) => b.addEventListener('click', async () => {
    const c = byId.get(b.dataset.del);
    if (await confirmAction(`Delete ${c.name}?`, 'People signed in to it are signed out, and it can no longer sign anyone in.', 'Delete app', true)) {
      act(() => api(`/clients/${c.id}`, { method: 'DELETE' }), 'App deleted');
    }
  }));
}

async function appForm(c) {
  const v = await modal(`<form><h3>${c ? `Edit ${esc(c.name)}` : 'New app'}</h3>
    <label>Name <input name="name" required maxlength="60" value="${esc(c?.name || '')}"></label>
    <label>Description <input name="description" maxlength="200" value="${esc(c?.description || '')}"></label>
    <label>Redirect URIs <textarea name="redirect_uris" rows="3" required placeholder="https://app.example.com/callback" ${c?.built_in ? 'disabled' : ''}>${esc((c?.redirectUris || []).join('\n'))}</textarea>
      <span class="muted small" style="font-weight:400">One per line. HTTPS, or http://localhost while you develop.${c?.built_in ? ' Fixed for the built-in apps.' : ''}</span></label>
    <label class="check"><input type="checkbox" name="first_party" ${c?.firstParty ? 'checked' : ''}> First-party: made by us, so no consent screen</label>
    <label>Colour <input type="color" name="color" value="${esc(c?.color || '#4f46e5')}"></label>
    <div class="row"><button type="button" class="btn" data-cancel>Cancel</button><button class="btn primary">${c ? 'Save' : 'Add app'}</button></div></form>`);
  if (!v) return;
  const body = {
    name: v.name, description: v.description, color: v.color, first_party: v.first_party === 'on',
    redirect_uris: (v.redirect_uris ?? (c?.redirectUris || []).join('\n')).split('\n').map((s) => s.trim()).filter(Boolean),
  };
  act(() => (c ? api(`/clients/${c.id}`, { method: 'PUT', body }) : api('/clients', { method: 'POST', body })), c ? 'App saved' : 'App added');
}

let logFilter = '';
async function log(before) {
  const filters = [['', 'All'], ['sign_in.', 'Sign-ins'], ['sign_in.failure', 'Failures'], ['mfa.', 'MFA'], ['account.', 'Lockouts'], ['user.', 'Account changes'], ['session.revoked', 'Sessions'], ['token.reuse_detected', 'Stolen tokens'], ['consent.', 'Consent'], ['client.', 'Apps']];
  const params = new URLSearchParams({ type: logFilter, limit: '60', ...(before ? { before } : {}) });
  const { events, next_before } = await api(`/events?${params}`);
  const rows = events.map((e) => eventRow(e)).join('');
  if (before) {
    view.querySelector('.events').insertAdjacentHTML('beforeend', rows);
  } else {
    view.innerHTML = `<div class="toolbar"><div class="chips">${filters.map(([v, l]) => `<button class="chip ${logFilter === v ? 'on' : ''}" data-type="${v}">${l}</button>`).join('')}</div></div>
      <div class="panel"><div class="events">${rows || '<p class="empty">Nothing here.</p>'}</div><div class="more"></div></div>`;
    view.querySelectorAll('[data-type]').forEach((b) => b.addEventListener('click', () => { logFilter = b.dataset.type; log(); }));
  }
  const more = view.querySelector('.more');
  more.innerHTML = next_before ? '<button class="btn">Show older</button>' : '';
  more.querySelector('button')?.addEventListener('click', () => log(String(next_before)));
}

// ---------- routing ----------
const VIEWS = { '': ['Overview', overview, 'overview'], users: ['Users', users, 'users'], sessions: ['Active sessions', sessions, 'sessions'], apps: ['Apps', appsView, 'apps'], log: ['Security log', () => log(), 'log'] };
async function route() {
  const [, page = '', id] = location.hash.replace(/^#/, '').split('/');
  const [title, fn, nav] = VIEWS[page] || VIEWS[''];
  $('title').textContent = title;
  document.querySelectorAll('#nav a').forEach((a) => a.classList.toggle('on', a.dataset.view === nav));
  window.scrollTo(0, 0);
  try {
    if (page === 'users' && id) await userPage(id);
    else await fn();
  } catch (e) {
    view.innerHTML = `<div class="panel"><p class="error">${esc(e.message)}</p></div>`;
  }
}
window.addEventListener('hashchange', route);

$('signin').addEventListener('click', () => auth.signIn());
$('signout').addEventListener('click', () => auth.signOut());

(async () => {
  let session;
  try { session = await auth.resume(); } catch (e) { $('gate').hidden = false; $('gate-error').textContent = e.message; return; }
  if (!session) { $('gate').hidden = false; return; }
  me = session.claims;
  try {
    const { clients } = await api('/clients');
    apps = new Map(clients.map((c) => [c.id, c.name]));
  } catch (e) {
    $('gate').hidden = false;
    $('gate-error').textContent = e.status === 403 ? `${me.email} isn't an admin. Sign in with an admin account.` : e.message;
    $('signin').textContent = 'Sign in as someone else';
    auth.forget();
    return;
  }
  $('me-name').textContent = me.name || me.email;
  $('app').hidden = false;
  route();
})();
