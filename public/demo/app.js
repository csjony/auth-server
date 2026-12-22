// Notebook: a browser app that signs in through the auth server with the
// authorization code flow and PKCE, then verifies the ID token itself.
const $ = (id) => document.getElementById(id);
const CLIENT_ID = 'demo-web';
const REDIRECT_URI = `${location.origin}/demo/`;
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64url = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const random = (n = 32) => b64url(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (text) => b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));

$('signin').addEventListener('click', async () => {
  const verifier = random(), state = random(16), nonce = random(16);
  sessionStorage.setItem('pkce', JSON.stringify({ verifier, state, nonce }));
  const q = new URLSearchParams({
    response_type: 'code', client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, scope: 'openid email',
    state, nonce, code_challenge: await sha256(verifier), code_challenge_method: 'S256',
  });
  location.assign(`/authorize?${q}`);
});

async function token(params) {
  const r = await fetch('/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_id: CLIENT_ID, ...params }) });
  const data = await r.json();
  if (!r.ok) throw Object.assign(new Error(data.error_description || data.error), { code: data.error });
  return data;
}

// Verifies an RS256 JWT against the server's JWKS with Web Crypto, then checks its claims.
async function verifyIdToken(jwt, nonce) {
  const [h, p, sig] = jwt.split('.');
  const header = JSON.parse(new TextDecoder().decode(fromB64url(h)));
  const discovery = await (await fetch('/.well-known/openid-configuration')).json();
  const { keys } = await (await fetch(discovery.jwks_uri)).json();
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk || header.alg !== 'RS256') throw new Error('No matching signing key');
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, fromB64url(sig), new TextEncoder().encode(`${h}.${p}`));
  if (!ok) throw new Error('Bad signature');
  const claims = JSON.parse(new TextDecoder().decode(fromB64url(p)));
  if (claims.iss !== discovery.issuer) throw new Error('Wrong issuer');
  if (claims.aud !== CLIENT_ID && !(Array.isArray(claims.aud) && claims.aud.includes(CLIENT_ID))) throw new Error('Wrong audience');
  if (claims.exp * 1000 < Date.now()) throw new Error('Expired');
  if (claims.nonce !== nonce) throw new Error('Nonce does not match');
  return claims;
}

function log(text, bad = false) { $('log').insertAdjacentHTML('beforeend', `<li class="${bad ? 'bad' : ''}">${text}</li>`); }

async function showSignedIn(tokens, claims) {
  sessionStorage.setItem('tokens', JSON.stringify(tokens));
  sessionStorage.setItem('claims', JSON.stringify(claims));
  const user = await (await fetch('/userinfo', { headers: { Authorization: `Bearer ${tokens.access_token}` } })).json();
  $('out').hidden = true; $('in').hidden = false;
  $('who').textContent = user.email;
  $('hello').textContent = `Signed in as ${user.email}`;
  $('verified').textContent = 'Notebook checked the ID token itself: the RS256 signature is valid for the server\'s published key, it was issued for Notebook, it hasn\'t expired, and its nonce matches the one Notebook sent.';
  const time = (v) => `${v} (${new Date(v * 1000).toLocaleTimeString('en-GB')})`;
  $('claims').innerHTML = Object.entries(claims).map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(['iat', 'exp', 'auth_time'].includes(k) ? time(v) : Array.isArray(v) ? v.join(', ') : v)}</td></tr>`).join('');
}

$('refresh').addEventListener('click', async () => {
  const tokens = JSON.parse(sessionStorage.getItem('tokens'));
  try {
    const fresh = await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token });
    sessionStorage.setItem('old_refresh', tokens.refresh_token);
    sessionStorage.setItem('tokens', JSON.stringify({ ...tokens, ...fresh }));
    log(`New access token and a new refresh token issued. The old refresh token (…${esc(tokens.refresh_token.slice(-6))}) is now used up.`);
    $('reuse').disabled = false;
  } catch (e) { log(`Refused: ${esc(e.message)}`, true); }
});

$('reuse').addEventListener('click', async () => {
  try {
    await token({ grant_type: 'refresh_token', refresh_token: sessionStorage.getItem('old_refresh') });
    log('The old token worked, which should not happen.', true);
  } catch (e) {
    log(`Refused (${esc(e.code)}): ${esc(e.message)}. The server treated it as a stolen token and ended this whole sign-in.`, true);
    try {
      await token({ grant_type: 'refresh_token', refresh_token: JSON.parse(sessionStorage.getItem('tokens')).refresh_token });
      log('The newest refresh token still works, which should not happen.', true);
    } catch { log('Even the newest refresh token no longer works. Signing in again starts a new session.', true); }
  }
  $('reuse').disabled = true; $('refresh').disabled = true;
});

$('signout').addEventListener('click', async () => {
  const tokens = JSON.parse(sessionStorage.getItem('tokens') || 'null');
  if (tokens) await fetch('/revoke', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ token: tokens.refresh_token }) });
  sessionStorage.clear();
  location.assign('/demo/');
});

// Coming back from the auth server with ?code=...
(async () => {
  const q = new URLSearchParams(location.search);
  if (q.get('error')) { $('error').textContent = `Sign-in failed: ${q.get('error')}`; return; }
  if (q.get('code')) {
    history.replaceState(null, '', '/demo/');
    const pkce = JSON.parse(sessionStorage.getItem('pkce') || 'null');
    if (!pkce || q.get('state') !== pkce.state) { $('error').textContent = 'The sign-in response did not match this browser (state check failed).'; return; }
    try {
      const tokens = await token({ grant_type: 'authorization_code', code: q.get('code'), redirect_uri: REDIRECT_URI, code_verifier: pkce.verifier });
      sessionStorage.removeItem('pkce');
      await showSignedIn(tokens, await verifyIdToken(tokens.id_token, pkce.nonce));
    } catch (e) { $('error').textContent = `Sign-in failed: ${e.message}`; }
    return;
  }
  const saved = sessionStorage.getItem('tokens');
  if (saved) await showSignedIn(JSON.parse(saved), JSON.parse(sessionStorage.getItem('claims')));
})();
