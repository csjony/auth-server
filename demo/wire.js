// Puts each request between an app, the browser and the server into a sentence, with the details under it.
const APPS = { 'demo-web': 'Notebook', 'admin-console': 'The console', 'acme-analytics': 'Acme' };
let last = 'The app';
const app = (sent) => (last = APPS[sent?.client_id] ?? last);

export const jwt = (token) => {
  try { return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(token.split('.')[1].replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0)))); } catch { return null; }
};

const DONE = {
  'account.locked': ['bad', 'Five wrong passwords in a row, so the account is locked for 15 minutes.'],
  'account.unlocked': ['ok', 'An admin unlocked the account.'],
  'user.disabled': ['bad', 'An admin disabled the account and ended its sessions.'],
  'user.enabled': ['ok', 'An admin enabled the account again.'],
  'user.role_changed': ['ok', 'An admin changed a role.'],
  'session.revoked': ['ok', 'A session was ended, so its refresh token stops working.'],
  'mfa.disabled': ['ok', 'Two-step sign-in was switched off for the account.'],
  'client.created': ['ok', 'A new app may now send people here to sign in.'],
  'client.updated': ['ok', 'The app\'s settings were saved.'],
  'client.deleted': ['ok', 'The app was removed.'],
  'recovery_codes.regenerated': ['ok', 'New recovery codes replace the old ones.'],
  'consent.revoked': ['ok', 'Access taken back. The app is signed out as well.'],
};

/** { tone, text, note } for one request, or null for the ones not worth a line. */
export function tell(w) {
  const { method, path, status, title = '' } = w;
  const did = Object.fromEntries((w.events ?? []).map((e) => [e.type, e]));
  if (path === '/authorize' && method === 'GET') return { text: `${app(w.sent)} sends you to the sign-in page.`, note: 'It keeps a secret and sends only its fingerprint (PKCE), so a stolen code is useless.' };
  if (path.startsWith('/authorize')) {
    app(w.sent);
    if (did['account.locked']) return { tone: 'bad', text: DONE['account.locked'][1], note: 'It is in the security log, with the address and the device.' };
    if (did['consent.denied']) return { tone: 'bad', text: `You said no, so ${last} gets nothing.` };
    if (status === 302) return { tone: 'ok', text: `You are signed in. ${last} gets a code, not your password.`, note: 'The code works once, for 60 seconds, and only with the secret from step one.' };
    if (did['mfa.challenge_failed']) return { tone: 'bad', text: 'That code was wrong.' };
    if (status === 401) return { tone: 'bad', text: 'Wrong email or password.', note: 'The answer is the same for both, so nobody can test which emails exist.' };
    if (title.startsWith('Two-step')) return { text: 'The password is right. Now the code from the phone.', note: 'A signed ticket carries the sign-in to the next step, so the password is not sent twice.' };
    if (title.startsWith('Allow')) return { text: `The password is right. ${last} is not one of the company's apps, so it has to ask.` };
    return { tone: 'bad', text: 'The sign-in could not go on.' };
  }
  if (path === '/token') {
    app(w.sent);
    if (did['token.reuse_detected']) return { tone: 'bad', text: 'An old refresh token came back. Someone may have copied it, so the whole sign-in is ended.' };
    if (status >= 400) return { tone: 'bad', text: `No tokens: ${w.json?.error_description ?? 'refused'}.` };
    if (w.sent.grant_type === 'refresh_token') return { tone: 'ok', text: `${last} trades its refresh token for new tokens.`, note: 'Each refresh token works once.', token: w.json?.access_token };
    return { tone: 'ok', text: `${last} swaps the code and its secret for signed tokens.`, token: w.json?.id_token };
  }
  if (path === '/jwks.json') return { text: `${last} fetches the public key and checks the signature itself.` };
  if (path === '/revoke') return { text: 'Signed out. The refresh token stops working.' };
  if (path === '/account/register') return status < 400 ? { tone: 'ok', text: 'A new account. The password is stored as an Argon2id hash.' } : { tone: 'bad', text: w.json?.message ?? 'The account was not made.' };
  if (path === '/account/mfa/setup' && status < 400) return { text: 'A new secret for your authenticator. The phone here has scanned it.' };
  if (path === '/account/mfa/enable') return status < 400 ? { tone: 'ok', text: 'Two-step sign-in is on, with 8 recovery codes shown once.' } : { tone: 'bad', text: 'That code is not valid.' };
  if (method !== 'GET') for (const type of Object.keys(did)) if (DONE[type]) return { tone: DONE[type][0], text: DONE[type][1] };
  if (status === 401 && w.bearer) return { text: `${path.startsWith('/admin/') ? 'The console' : last}'s access token has run out.`, note: 'It lasts ten minutes, so a stolen one is soon useless.' };
  if (status >= 400) return { tone: 'bad', text: `Refused: ${w.json?.message ?? status}.` };
  return null;
}

/** The six digits an authenticator app would show for this secret now (TOTP, RFC 6238). */
export async function totp(secret, at = Date.now()) {
  const bits = [...secret.replace(/=+$/, '')].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
  const key = Uint8Array.from(bits.match(/.{8}/g), (b) => parseInt(b, 2));
  const step = new DataView(new ArrayBuffer(8));
  step.setBigUint64(0, BigInt(Math.floor(at / 30_000)));
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']), step));
  const o = mac[19] & 15;
  return String((((mac[o] & 127) << 24) | (mac[o + 1] << 16) | (mac[o + 2] << 8) | mac[o + 3]) % 1e6).padStart(6, '0');
}
