import { config } from './config';
import { DEMO_EMAIL, DEMO_PASSWORD } from './demo';

const escape = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

/** The sign-in form. Every value is HTML-escaped, and OAuth parameters ride along as hidden fields. */
export function loginPage(params: Record<string, string | undefined>, clientName: string, error?: string): string {
  const hidden = ['client_id', 'redirect_uri', 'scope', 'state', 'code_challenge', 'code_challenge_method', 'nonce']
    .filter((k) => params[k] !== undefined)
    .map((k) => `<input type="hidden" name="${k}" value="${escape(params[k]!)}">`)
    .join('\n      ');
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sign in</title>
  <style>
    body { font-family: Inter, system-ui, sans-serif; background: #f2f5f3; display: grid; place-items: center; min-height: 100vh; margin: 0; color: #15201b; }
    form { background: #fff; padding: 28px; border-radius: 14px; border: 1px solid #e0e6e2; width: 320px; display: grid; gap: 12px; box-shadow: 0 10px 30px rgba(20,40,30,.06); }
    .demo { background: #eef6f1; border: 1px solid #cfe5d8; border-radius: 8px; padding: 8px 10px; font-size: 13px; line-height: 1.5; }
    label { display: grid; gap: 4px; font-size: 14px; }
    input { padding: 8px; font: inherit; border: 1px solid #ccc; border-radius: 6px; }
    button { padding: 10px; font: inherit; background: #1f5f46; color: #fff; border: 0; border-radius: 6px; cursor: pointer; }
    .error { color: #b3261e; font-size: 14px; margin: 0; }
    small { color: #666; }
  </style>
</head>
<body>
  <form method="post" action="/authorize">
    <h1 style="margin:0;font-size:20px">Sign in</h1>
    <small>to continue to ${escape(clientName)}</small>
    ${config.demo ? `<p class="demo">Demo account: <b>${DEMO_EMAIL}</b><br>Password: <b>${DEMO_PASSWORD}</b></p>` : ''}
    ${error ? `<p class="error">${escape(error)}</p>` : ''}
    ${hidden}
    <label>Email <input name="email" type="email" autocomplete="username" required></label>
    <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
    <label>Authenticator code <small>(only if you turned on MFA)</small>
      <input name="otp" inputmode="numeric" autocomplete="one-time-code" pattern="\\d{6}"></label>
    <button type="submit">Sign in</button>
  </form>
</body>
</html>`;
}

export function errorPage(message: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Sign-in error</title></head>
<body style="font-family:system-ui,sans-serif;padding:40px"><h1>Can't sign in</h1><p>${escape(message)}</p></body></html>`;
}
