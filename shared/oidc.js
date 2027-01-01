import { ready } from '../boot.js';
await ready;
// A small OpenID Connect client for browser apps: authorization code flow with PKCE,
// ID token checked in the browser against the server's published keys (JWKS).
// The admin console, Notebook and Acme Analytics all use it, like any other app would.
const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64url = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const random = (n = 32) => b64url(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (text) => b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

export function client({ clientId, redirectPath, scope = 'openid email profile' }) {
  const redirectUri = `${location.origin}${redirectPath}`;
  const key = (k) => `${clientId}:${k}`;
  const store = {
    get: (k) => JSON.parse(sessionStorage.getItem(key(k)) || 'null'),
    set: (k, v) => sessionStorage.setItem(key(k), JSON.stringify(v)),
    del: (k) => sessionStorage.removeItem(key(k)),
  };

  async function token(params) {
    const r = await fetch('/auth-server/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: clientId, ...params }),
    });
    const data = await r.json();
    if (!r.ok) throw Object.assign(new Error(data.error_description || data.error), { code: data.error });
    return data;
  }

  async function verifyIdToken(jwt, nonce) {
    const [h, p, sig] = jwt.split('.');
    const header = JSON.parse(new TextDecoder().decode(fromB64url(h)));
    const discovery = await (await fetch('/auth-server/.well-known/openid-configuration')).json();
    const { keys } = await (await fetch(discovery.jwks_uri)).json();
    const jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk || header.alg !== 'RS256') throw new Error('No matching signing key');
    const k = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    if (!(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', k, fromB64url(sig), new TextEncoder().encode(`${h}.${p}`)))) throw new Error('Bad signature');
    const claims = JSON.parse(new TextDecoder().decode(fromB64url(p)));
    if (claims.iss !== discovery.issuer) throw new Error('Wrong issuer');
    if (claims.aud !== clientId && !(Array.isArray(claims.aud) && claims.aud.includes(clientId))) throw new Error('Wrong audience');
    if (claims.exp * 1000 < Date.now()) throw new Error('Expired');
    if (claims.nonce !== nonce) throw new Error('Nonce does not match');
    return claims;
  }

  return {
    clientId,
    async signIn(extra = {}) {
      const verifier = random(), state = random(16), nonce = random(16);
      store.set('pkce', { verifier, state, nonce });
      const q = new URLSearchParams({
        response_type: 'code', client_id: clientId, redirect_uri: redirectUri, scope,
        state, nonce, code_challenge: await sha256(verifier), code_challenge_method: 'S256', ...extra,
      });
      location.assign(`/auth-server/authorize?${q}`);
    },
    /** Finishes a sign-in when the page comes back with ?code=..., or loads the saved one. */
    async resume() {
      const q = new URLSearchParams(location.search);
      if (q.get('error')) {
        history.replaceState(null, '', redirectPath);
        throw Object.assign(new Error(q.get('error') === 'access_denied' ? 'You cancelled the sign-in.' : `Sign-in failed: ${q.get('error')}`), { code: q.get('error') });
      }
      if (q.get('code')) {
        history.replaceState(null, '', redirectPath);
        const pkce = store.get('pkce');
        if (!pkce || q.get('state') !== pkce.state) throw new Error('The sign-in response did not match this browser (state check failed).');
        const tokens = await token({ grant_type: 'authorization_code', code: q.get('code'), redirect_uri: redirectUri, code_verifier: pkce.verifier });
        store.del('pkce');
        const claims = await verifyIdToken(tokens.id_token, pkce.nonce);
        store.set('tokens', tokens);
        store.set('claims', claims);
        return { tokens, claims, fresh: true };
      }
      const tokens = store.get('tokens');
      return tokens ? { tokens, claims: store.get('claims'), fresh: false } : null;
    },
    tokens: () => store.get('tokens'),
    claims: () => store.get('claims'),
    async refresh() {
      const old = store.get('tokens');
      const fresh = await token({ grant_type: 'refresh_token', refresh_token: old.refresh_token });
      store.set('tokens', { ...old, ...fresh });
      return { old, fresh };
    },
    token,
    /** Calls an API with the access token, refreshing it once if it has expired. */
    async api(path, { method = 'GET', body } = {}) {
      const call = () => fetch(path, {
        method,
        headers: { Authorization: `Bearer ${store.get('tokens')?.access_token}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
        body: body ? JSON.stringify(body) : undefined,
      });
      let r = await call();
      if (r.status === 401 && store.get('tokens')?.refresh_token) {
        try { await this.refresh(); r = await call(); } catch { this.forget(); location.reload(); }
      }
      if (r.status === 204) return null;
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw Object.assign(new Error(Array.isArray(data.message) ? data.message.join(', ') : data.message || data.error_description || `HTTP ${r.status}`), { status: r.status });
      return data;
    },
    forget() { store.del('tokens'); store.del('claims'); },
    async signOut(to = redirectPath) {
      const t = store.get('tokens');
      if (t) await fetch('/auth-server/revoke', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ token: t.refresh_token, client_id: clientId }) });
      this.forget();
      location.assign(to);
    },
  };
}

/** "3 min ago", "yesterday", "Dec 12" */
export function ago(v) {
  if (!v) return '—';
  const d = new Date(v), s = (Date.now() - d) / 1000;
  if (s < 0) return `in ${Math.ceil(-s / 60)} min`;
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 172800) return 'yesterday';
  if (s < 7 * 86400) return `${Math.floor(s / 86400)} days ago`;
  return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
}

/** "Chrome on macOS" from a user agent string. */
export function device(ua = '') {
  if (!ua) return 'Unknown device';
  if (/python|curl|wget|go-http|axios|node/i.test(ua)) return 'Script';
  const browser = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
  const os = /iPhone|iPad/.test(ua) ? 'iPhone' : /Android/.test(ua) ? 'Android' : /Mac OS X/.test(ua) ? 'macOS' : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : 'unknown OS';
  return `${browser} on ${os}`;
}
