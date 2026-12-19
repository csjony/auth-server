// End-to-end tests of the sign-in flow against a real PostgreSQL database.
// Run with: npm test (needs DATABASE_URL pointing at a migrated test database).
import { INestApplication } from '@nestjs/common';
import { createLocalJWKSet, jwtVerify } from 'jose';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { after, before, beforeEach, describe, it } from 'node:test';
import { generate } from 'otplib';
import request from 'supertest';
import { createApp } from '../src/app';
import { config } from '../src/config';
import { PrismaService } from '../src/prisma.service';

const CLIENT = 'test-app';
const REDIRECT = 'http://localhost:4000/callback';
const EMAIL = 'ana@example.com';
const PASSWORD = 'correct horse battery';

let app: INestApplication;
let http: ReturnType<typeof request>;
let prisma: PrismaService;

function pkce() {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

const authorizeParams = (challenge: string, extra: Record<string, string> = {}) => ({
  response_type: 'code',
  client_id: CLIENT,
  redirect_uri: REDIRECT,
  scope: 'openid email',
  state: 'xyz',
  nonce: 'n-123',
  code_challenge: challenge,
  code_challenge_method: 'S256',
  ...extra,
});

/** Signs in through the form and returns the authorization code. */
async function signIn(challenge: string, extra: Record<string, string> = {}) {
  const res = await http
    .post('/authorize')
    .type('form')
    .send({ ...authorizeParams(challenge), email: EMAIL, password: PASSWORD, ...extra });
  assert.equal(res.status, 302, res.text);
  const location = new URL(res.headers.location);
  assert.equal(location.origin + location.pathname, REDIRECT);
  assert.equal(location.searchParams.get('state'), 'xyz');
  return location.searchParams.get('code')!;
}

function exchange(code: string, verifier: string) {
  return http
    .post('/token')
    .type('form')
    .send({ grant_type: 'authorization_code', client_id: CLIENT, code, code_verifier: verifier, redirect_uri: REDIRECT });
}

function refresh(token: string) {
  return http.post('/token').type('form').send({ grant_type: 'refresh_token', client_id: CLIENT, refresh_token: token });
}

async function fullSignIn() {
  const { verifier, challenge } = pkce();
  const res = await exchange(await signIn(challenge), verifier);
  assert.equal(res.status, 200, res.text);
  return res.body as { access_token: string; refresh_token: string; id_token: string };
}

before(async () => {
  app = await createApp();
  await app.init();
  http = request(app.getHttpServer()) as unknown as ReturnType<typeof request>;
  prisma = app.get(PrismaService);
});

after(async () => {
  await app.close();
});

beforeEach(async () => {
  await prisma.refreshToken.deleteMany();
  await prisma.authorizationCode.deleteMany();
  await prisma.user.deleteMany();
  await prisma.client.deleteMany();
  await prisma.client.create({ data: { id: CLIENT, name: 'Test App', redirectUris: [REDIRECT] } });
  const res = await http.post('/account/register').send({ email: EMAIL, password: PASSWORD });
  assert.equal(res.status, 201, res.text);
});

describe('discovery', () => {
  it('publishes OIDC metadata and the signing key', async () => {
    const meta = (await http.get('/.well-known/openid-configuration')).body;
    assert.equal(meta.issuer, config.issuer);
    assert.deepEqual(meta.code_challenge_methods_supported, ['S256']);
    const jwks = (await http.get('/jwks.json')).body;
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].d, undefined, 'private key material must never be published');
  });
});

describe('authorization code flow with PKCE', () => {
  it('signs in and returns valid, verifiable tokens', async () => {
    const tokens = await fullSignIn();
    const jwks = createLocalJWKSet((await http.get('/jwks.json')).body);
    const { payload } = await jwtVerify(tokens.id_token, jwks, { issuer: config.issuer, audience: CLIENT });
    assert.equal(payload.nonce, 'n-123');
    assert.equal(payload.email, EMAIL);
    assert.deepEqual(payload.amr, ['pwd']);

    const info = await http.get('/userinfo').set('Authorization', `Bearer ${tokens.access_token}`);
    assert.equal(info.status, 200);
    assert.equal(info.body.email, EMAIL);
  });

  it('never redirects to an unregistered redirect URI', async () => {
    const { challenge } = pkce();
    const res = await http.get('/authorize').query(authorizeParams(challenge, { redirect_uri: 'https://evil.example/cb' }));
    assert.equal(res.status, 400);
    assert.equal(res.headers.location, undefined);
  });

  it('requires PKCE with S256', async () => {
    const { challenge } = pkce();
    const res = await http.get('/authorize').query(authorizeParams(challenge, { code_challenge_method: 'plain' }));
    assert.equal(res.status, 302);
    assert.equal(new URL(res.headers.location).searchParams.get('error'), 'invalid_request');
  });

  it('rejects a wrong code verifier', async () => {
    const { challenge } = pkce();
    const code = await signIn(challenge);
    const res = await exchange(code, pkce().verifier);
    assert.equal(res.status, 400);
    assert.equal(res.body.error, 'invalid_grant');
  });

  it('lets a code be used only once', async () => {
    const { verifier, challenge } = pkce();
    const code = await signIn(challenge);
    assert.equal((await exchange(code, verifier)).status, 200);
    const again = await exchange(code, verifier);
    assert.equal(again.status, 400);
    assert.equal(again.body.error, 'invalid_grant');
  });

  it('gives the same answer for a wrong password and an unknown email', async () => {
    const { challenge } = pkce();
    const wrongPassword = await http.post('/authorize').type('form').send({ ...authorizeParams(challenge), email: EMAIL, password: 'nope' });
    const unknownEmail = await http.post('/authorize').type('form').send({ ...authorizeParams(challenge), email: 'x@example.com', password: 'nope' });
    assert.equal(wrongPassword.status, 401);
    assert.equal(unknownEmail.status, 401);
    assert.ok(wrongPassword.text.includes('Wrong email or password.'));
    assert.ok(unknownEmail.text.includes('Wrong email or password.'));
  });

  it('does not accept an ID token as an access token', async () => {
    const tokens = await fullSignIn();
    const res = await http.get('/userinfo').set('Authorization', `Bearer ${tokens.id_token}`);
    assert.equal(res.status, 401);
  });
});

describe('refresh token rotation', () => {
  it('rotates on every use and revokes the whole sign-in when an old token is reused', async () => {
    const first = await fullSignIn();
    const second = await refresh(first.refresh_token);
    assert.equal(second.status, 200);
    assert.notEqual(second.body.refresh_token, first.refresh_token);

    // Replaying the old token looks like theft: it fails, and so does the newer one.
    const replay = await refresh(first.refresh_token);
    assert.equal(replay.body.error, 'invalid_grant');
    const afterReuse = await refresh(second.body.refresh_token);
    assert.equal(afterReuse.body.error, 'invalid_grant');
  });

  it('stops working after revocation', async () => {
    const tokens = await fullSignIn();
    assert.equal((await http.post('/revoke').type('form').send({ token: tokens.refresh_token })).status, 200);
    assert.equal((await refresh(tokens.refresh_token)).body.error, 'invalid_grant');
  });
});

describe('MFA with an authenticator app', () => {
  it('requires a valid code once turned on', async () => {
    const tokens = await fullSignIn();
    const auth = { Authorization: `Bearer ${tokens.access_token}` };
    const setup = await http.post('/account/mfa/setup').set(auth);
    assert.equal(setup.status, 201);
    assert.match(setup.body.otpauthUri, /^otpauth:\/\/totp\//);

    assert.equal((await http.post('/account/mfa/enable').set(auth).send({ code: '000000' })).status, 400);
    const code = await generate({ secret: setup.body.secret });
    assert.equal((await http.post('/account/mfa/enable').set(auth).send({ code })).status, 201);

    const { verifier, challenge } = pkce();
    const noCode = await http.post('/authorize').type('form').send({ ...authorizeParams(challenge), email: EMAIL, password: PASSWORD });
    assert.equal(noCode.status, 401);

    const signedIn = await signIn(challenge, { otp: await generate({ secret: setup.body.secret }) });
    const res = await exchange(signedIn, verifier);
    const jwks = createLocalJWKSet((await http.get('/jwks.json')).body);
    const { payload } = await jwtVerify(res.body.id_token, jwks, { issuer: config.issuer, audience: CLIENT });
    assert.deepEqual(payload.amr, ['pwd', 'otp']);
  });
});
