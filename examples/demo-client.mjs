// A tiny app that signs in through auth-server, the way a real client would.
// Run the server and `npm run seed` first, then: node examples/demo-client.mjs
// and open http://localhost:4000
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { createHash, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';

const ISSUER = process.env.ISSUER ?? 'http://localhost:3000';
const CLIENT_ID = 'demo-app';
const REDIRECT_URI = 'http://localhost:4000/callback';
const jwks = createRemoteJWKSet(new URL(`${ISSUER}/jwks.json`));

// state -> { verifier, nonce }. In a real app this lives in the user's session.
const pending = new Map();

createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost:4000');

  if (url.pathname === '/') {
    const state = randomBytes(16).toString('base64url');
    const nonce = randomBytes(16).toString('base64url');
    const verifier = randomBytes(32).toString('base64url');
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    pending.set(state, { verifier, nonce });

    const authorize = new URL(`${ISSUER}/authorize`);
    authorize.search = new URLSearchParams({
      response_type: 'code',
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      scope: 'openid email',
      state,
      nonce,
      code_challenge: challenge,
      code_challenge_method: 'S256',
    }).toString();
    res.writeHead(302, { Location: authorize.toString() }).end();
    return;
  }

  if (url.pathname === '/callback') {
    const saved = pending.get(url.searchParams.get('state'));
    pending.delete(url.searchParams.get('state'));
    if (!saved) return res.writeHead(400).end('Unknown or reused state');

    const tokenRes = await fetch(`${ISSUER}/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: CLIENT_ID,
        code: url.searchParams.get('code') ?? '',
        code_verifier: saved.verifier,
        redirect_uri: REDIRECT_URI,
      }),
    });
    const tokens = await tokenRes.json();
    if (!tokenRes.ok) return res.writeHead(400).end(JSON.stringify(tokens));

    const { payload } = await jwtVerify(tokens.id_token, jwks, { issuer: ISSUER, audience: CLIENT_ID });
    if (payload.nonce !== saved.nonce) return res.writeHead(400).end('Nonce mismatch');

    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end(`Signed in as ${payload.email}\n\nID token claims:\n${JSON.stringify(payload, null, 2)}\n`);
    return;
  }

  res.writeHead(404).end();
}).listen(4000, () => console.log('Demo client on http://localhost:4000'));
