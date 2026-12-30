import { config } from './config';
import { DEMO_EMAIL, DEMO_PASSWORD } from './demo';

const escape = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

export interface PageClient {
  name: string;
  color: string;
  firstParty: boolean;
  description?: string;
}

const OAUTH_FIELDS = ['client_id', 'redirect_uri', 'scope', 'state', 'code_challenge', 'code_challenge_method', 'nonce'];

/** OAuth parameters ride along between steps as hidden fields, every value escaped. */
function hidden(params: Record<string, string | undefined>, extra: Record<string, string> = {}) {
  return [...OAUTH_FIELDS.filter((k) => params[k] !== undefined).map((k) => [k, params[k]!]), ...Object.entries(extra)]
    .map(([k, v]) => `<input type="hidden" name="${k}" value="${escape(v)}">`)
    .join('\n      ');
}

const SCOPES: Record<string, string> = {
  openid: 'Know who you are on this server',
  email: 'See your email address',
  profile: 'See your name',
};

function layout(title: string, client: PageClient, body: string) {
  const color = /^#[0-9a-fA-F]{6}$/.test(client.color) ? client.color : '#4f46e5';
  const host = escape(new URL(config.issuer).host);
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escape(title)} · Auth Server</title>
  <style>
    @font-face { font-family: Manrope; src: url(/fonts/manrope-latin-400-normal.woff2) format("woff2"); font-weight: 400; font-display: swap; }
    @font-face { font-family: Manrope; src: url(/fonts/manrope-latin-700-normal.woff2) format("woff2"); font-weight: 600 800; font-display: swap; }
    :root { --brand: ${color}; }
    * { box-sizing: border-box; }
    body { font-family: Manrope, ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; background: #f4f5f8; margin: 0; color: #111827; min-height: 100vh; display: grid; grid-template-columns: minmax(0, 380px); justify-content: center; align-content: center; padding: 24px 16px; }
    .box { min-width: 0; }
    .card { background: #fff; border: 1px solid #e5e7eb; border-radius: 16px; padding: 28px; box-shadow: 0 18px 50px rgb(17 24 39 / .08); display: grid; gap: 14px; }
    .app { display: flex; align-items: center; gap: 12px; }
    .logo { width: 40px; height: 40px; border-radius: 10px; background: var(--brand); color: #fff; display: grid; place-items: center; font-weight: 800; font-size: 18px; flex: none; }
    h1 { font-size: 21px; margin: 0; letter-spacing: -.01em; }
    p { margin: 0; }
    .muted { color: #6b7280; font-size: 14px; }
    .demo { background: #f1f5f4; border-radius: 10px; padding: 10px 13px; font-size: 13.5px; line-height: 1.55; color: #26403c; }
    label { display: grid; gap: 5px; font-size: 13.5px; font-weight: 600; color: #374151; }
    input[type=email], input[type=password], input[type=text] { padding: 10px 12px; font: inherit; font-weight: 400; border: 1px solid #d1d5db; border-radius: 9px; }
    input:focus { outline: 3px solid color-mix(in srgb, var(--brand) 28%, transparent); border-color: var(--brand); }
    .otp { font-size: 24px; letter-spacing: .35em; text-align: center; font-variant-numeric: tabular-nums; }
    button { padding: 11px; font: inherit; font-weight: 600; background: var(--brand); color: #fff; border: 0; border-radius: 9px; cursor: pointer; }
    button.fill { padding: 0; background: none; color: #0b5f58; font-size: 13.5px; text-decoration: underline; text-underline-offset: 3px; }
    button.secondary { background: #fff; color: #111827; border: 1px solid #d1d5db; }
    .row { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .error { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; border-radius: 9px; padding: 9px 12px; font-size: 14px; }
    ul.scopes { list-style: none; margin: 0; padding: 0; display: grid; gap: 8px; }
    ul.scopes li { display: flex; gap: 10px; align-items: center; font-size: 14.5px; }
    ul.scopes li::before { content: "✓"; color: #059669; font-weight: 800; }
    .third { font-size: 12.5px; color: #92400e; background: #fffbeb; border: 1px solid #fde68a; border-radius: 9px; padding: 8px 11px; }
    footer { text-align: center; font-size: 12.5px; color: #6b7280; margin-top: 14px; }
    details { font-size: 13px; color: #4b5563; }
  </style>
</head>
<body>
  <div class="box">
    <div class="card">
      <div class="app"><span class="logo">${escape(client.name.charAt(0).toUpperCase())}</span><div><h1>${escape(title)}</h1><p class="muted">to continue to <b>${escape(client.name)}</b></p></div></div>
      ${body}
    </div>
    <footer>Secured by ${host} · OAuth 2.1 and OpenID Connect</footer>
  </div>
</body>
</html>`;
}

/** Step 1: email and password. */
export function loginPage(params: Record<string, string | undefined>, client: PageClient, error?: string): string {
  return layout(
    'Sign in',
    client,
    `${config.demo ? `<p class="demo">Demo account: <b>${DEMO_EMAIL}</b><br>Password: <b>${DEMO_PASSWORD}</b><br>
      <button type="button" class="fill" onclick="const f=document.forms[0];f.email.value='${DEMO_EMAIL}';f.password.value='${DEMO_PASSWORD}';f.querySelector('[type=submit]').focus()">Fill it in for me</button></p>` : ''}
    ${error ? `<p class="error" role="alert">${escape(error)}</p>` : ''}
    <form method="post" action="/authorize" style="display:grid;gap:12px">
      ${hidden(params)}
      <label>Email <input name="email" type="email" autocomplete="username" required value="${escape(params.email ?? params.login_hint ?? '')}"></label>
      <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
      <button type="submit">Continue</button>
    </form>`,
  );
}

/** Step 2, only for accounts with MFA: the authenticator code, or a recovery code. */
export function mfaPage(params: Record<string, string | undefined>, client: PageClient, ticket: string, error?: string): string {
  return layout(
    'Two-step verification',
    client,
    `<p class="muted">Enter the 6-digit code from your authenticator app.</p>
    ${error ? `<p class="error" role="alert">${escape(error)}</p>` : ''}
    <form method="post" action="/authorize/mfa" style="display:grid;gap:12px">
      ${hidden(params, { ticket })}
      <label>Code <input name="otp" class="otp" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="\\d{6}" maxlength="6" autofocus></label>
      <details><summary>Lost your phone? Use a recovery code</summary>
        <label style="margin-top:8px">Recovery code <input name="recovery_code" type="text" autocomplete="off" placeholder="abcde-fghjk"></label></details>
      <button type="submit">Verify</button>
    </form>`,
  );
}

/** Step 3, only for third-party apps the user hasn't approved yet. */
export function consentPage(params: Record<string, string | undefined>, client: PageClient, ticket: string, email: string): string {
  const scopes = (params.scope ?? '').split(' ').filter((s) => SCOPES[s]);
  return layout(
    `Allow ${client.name}?`,
    client,
    `<p class="muted">Signed in as <b>${escape(email)}</b>. ${escape(client.name)} would like to:</p>
    <ul class="scopes">${scopes.map((s) => `<li>${escape(SCOPES[s])}</li>`).join('')}<li>Stay signed in until you sign out</li></ul>
    <p class="third">${escape(client.name)} isn't made by the people who run this server. Share only with apps you trust. You can take access back at any time from your account page.</p>
    <form method="post" action="/authorize/consent" class="row">
      ${hidden(params, { ticket })}
      <button type="submit" name="decision" value="deny" class="secondary">Cancel</button>
      <button type="submit" name="decision" value="allow">Allow</button>
    </form>`,
  );
}

export function errorPage(message: string): string {
  return layout('Can’t sign in', { name: 'this app', color: '#6b7280', firstParty: true }, `<p class="error">${escape(message)}</p>`);
}
