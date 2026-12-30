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
import { keepLockedOut, LOCKED_EMAIL } from '../src/demo';
import { PrismaService } from '../src/prisma.service';

const CLIENT = 'test-app';
const REDIRECT = 'http://localhost:4000/callback';
const EMAIL = 'ana@example.com';
const PASSWORD = 'correct horse battery';
const THIRD_PARTY = 'other-co';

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
  await prisma.auditEvent.deleteMany();
  await prisma.refreshToken.deleteMany();
  await prisma.authorizationCode.deleteMany();
  await prisma.user.deleteMany();
  await prisma.client.deleteMany();
  await prisma.client.create({ data: { id: CLIENT, name: 'Test App', redirectUris: [REDIRECT], firstParty: true } });
  await prisma.client.create({ data: { id: THIRD_PARTY, name: 'Other Co', redirectUris: [REDIRECT] } });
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

/** Turns MFA on for the signed-in user and returns the TOTP secret and recovery codes. */
async function turnOnMfa(accessToken: string) {
  const auth = { Authorization: `Bearer ${accessToken}` };
  const setup = await http.post('/account/mfa/setup').set(auth);
  assert.equal(setup.status, 201, setup.text);
  assert.match(setup.body.otpauthUri, /^otpauth:\/\/totp\//);
  assert.match(setup.body.qrSvg, /^<svg/);
  assert.equal((await http.post('/account/mfa/enable').set(auth).send({ code: '000000' })).status, 400);
  const on = await http.post('/account/mfa/enable').set(auth).send({ code: await generate({ secret: setup.body.secret }) });
  assert.equal(on.status, 201, on.text);
  return { secret: setup.body.secret as string, codes: on.body.recovery_codes as string[] };
}

/** Step 1 of a sign-in for a user with MFA: returns the ticket from the code page. */
async function passwordStep(challenge: string, params: Record<string, string> = {}) {
  const res = await http.post('/authorize').type('form').send({ ...authorizeParams(challenge, params), email: EMAIL, password: PASSWORD });
  assert.equal(res.status, 200, res.text);
  const ticket = /name="ticket" value="([^"]+)"/.exec(res.text)?.[1];
  assert.ok(ticket, 'the next step carries a ticket');
  return { ticket: ticket!, html: res.text };
}

describe('MFA with an authenticator app', () => {
  it('asks for a code after the password once MFA is on', async () => {
    const { secret, codes } = await turnOnMfa((await fullSignIn()).access_token);
    assert.equal(codes.length, 8);

    const { verifier, challenge } = pkce();
    const { ticket, html } = await passwordStep(challenge);
    assert.ok(html.includes('Two-step verification'));
    const wrong = await http.post('/authorize/mfa').type('form').send({ ...authorizeParams(challenge), ticket, otp: '000000' });
    assert.equal(wrong.status, 401);

    const ok = await http.post('/authorize/mfa').type('form').send({ ...authorizeParams(challenge), ticket, otp: await generate({ secret }) });
    assert.equal(ok.status, 302, ok.text);
    const res = await exchange(new URL(ok.headers.location).searchParams.get('code')!, verifier);
    const jwks = createLocalJWKSet((await http.get('/jwks.json')).body);
    const { payload } = await jwtVerify(res.body.id_token, jwks, { issuer: config.issuer, audience: CLIENT });
    assert.deepEqual(payload.amr, ['pwd', 'otp']);
  });

  it('takes each recovery code once', async () => {
    const { codes } = await turnOnMfa((await fullSignIn()).access_token);
    const { challenge } = pkce();
    const first = await passwordStep(challenge);
    const used = await http.post('/authorize/mfa').type('form').send({ ...authorizeParams(challenge), ticket: first.ticket, recovery_code: codes[0].toUpperCase() });
    assert.equal(used.status, 302);
    const second = await passwordStep(challenge);
    const again = await http.post('/authorize/mfa').type('form').send({ ...authorizeParams(challenge), ticket: second.ticket, recovery_code: codes[0] });
    assert.equal(again.status, 401);
    assert.equal(await prisma.auditEvent.count({ where: { type: 'mfa.recovery_code_used' } }), 1);
  });

  it("won't accept a ticket made for a different request", async () => {
    const { secret } = await turnOnMfa((await fullSignIn()).access_token);
    const { challenge } = pkce();
    const { ticket } = await passwordStep(challenge);
    const other = pkce().challenge;
    const res = await http.post('/authorize/mfa').type('form').send({ ...authorizeParams(other), ticket, otp: await generate({ secret }) });
    assert.equal(res.status, 400);
  });
});

describe('lockout', () => {
  it('locks the account for 15 minutes after five wrong passwords', async () => {
    const { challenge } = pkce();
    for (let i = 0; i < 5; i++) {
      await http.post('/authorize').type('form').send({ ...authorizeParams(challenge), email: EMAIL, password: 'wrong password' });
    }
    const locked = await http.post('/authorize').type('form').send({ ...authorizeParams(challenge), email: EMAIL, password: PASSWORD });
    assert.equal(locked.status, 401);
    assert.ok(locked.text.includes('locked'));
    assert.equal(await prisma.auditEvent.count({ where: { type: 'account.locked' } }), 1);
    assert.equal(await prisma.auditEvent.count({ where: { type: 'sign_in.failure' } }), 6);
  });
});

describe('consent for third-party apps', () => {
  const thirdParty = (challenge: string) => ({ ...authorizeParams(challenge), client_id: THIRD_PARTY });

  it('asks once, and sends access_denied when the user cancels', async () => {
    const { verifier, challenge } = pkce();
    const step = await http.post('/authorize').type('form').send({ ...thirdParty(challenge), email: EMAIL, password: PASSWORD });
    assert.equal(step.status, 200);
    assert.ok(step.text.includes('Allow Other Co?'));
    const ticket = /name="ticket" value="([^"]+)"/.exec(step.text)![1];

    const denied = await http.post('/authorize/consent').type('form').send({ ...thirdParty(challenge), ticket, decision: 'deny' });
    assert.equal(new URL(denied.headers.location).searchParams.get('error'), 'access_denied');

    const allowed = await http.post('/authorize/consent').type('form').send({ ...thirdParty(challenge), ticket, decision: 'allow' });
    const code = new URL(allowed.headers.location).searchParams.get('code')!;
    const res = await http.post('/token').type('form').send({ grant_type: 'authorization_code', client_id: THIRD_PARTY, code, code_verifier: verifier, redirect_uri: REDIRECT });
    assert.equal(res.status, 200, res.text);

    // The second time, no consent screen.
    const next = await http.post('/authorize').type('form').send({ ...thirdParty(pkce().challenge), email: EMAIL, password: PASSWORD });
    assert.equal(next.status, 302);
  });

  it('signs the app out when the user takes access back', async () => {
    const { verifier, challenge } = pkce();
    const step = await http.post('/authorize').type('form').send({ ...thirdParty(challenge), email: EMAIL, password: PASSWORD });
    const ticket = /name="ticket" value="([^"]+)"/.exec(step.text)![1];
    const allowed = await http.post('/authorize/consent').type('form').send({ ...thirdParty(challenge), ticket, decision: 'allow' });
    const code = new URL(allowed.headers.location).searchParams.get('code')!;
    const appTokens = (await http.post('/token').type('form').send({ grant_type: 'authorization_code', client_id: THIRD_PARTY, code, code_verifier: verifier, redirect_uri: REDIRECT })).body;

    const mine = await fullSignIn();
    const gone = await http.delete(`/account/consents/${THIRD_PARTY}`).set('Authorization', `Bearer ${mine.access_token}`);
    assert.equal(gone.status, 204);
    const res = await http.post('/token').type('form').send({ grant_type: 'refresh_token', client_id: THIRD_PARTY, refresh_token: appTokens.refresh_token });
    assert.equal(res.body.error, 'invalid_grant');
  });
});

describe('sessions', () => {
  it("lists the user's sessions and ends one from another device", async () => {
    const laptop = await fullSignIn();
    const phone = await fullSignIn();
    const me = await http.get('/account/me').set('Authorization', `Bearer ${laptop.access_token}`);
    assert.equal(me.body.sessions.length, 2);
    const jwks = createLocalJWKSet((await http.get('/jwks.json')).body);
    const phoneSid = (await jwtVerify(phone.id_token, jwks)).payload.sid;
    assert.equal((await http.delete(`/account/sessions/${phoneSid}`).set('Authorization', `Bearer ${laptop.access_token}`)).status, 204);
    assert.equal((await refresh(phone.refresh_token)).body.error, 'invalid_grant');
    assert.equal((await refresh(laptop.refresh_token)).status, 200);
  });
});

describe('admin API', () => {
  it('is for admins only', async () => {
    const tokens = await fullSignIn();
    const res = await http.get('/admin/api/overview').set('Authorization', `Bearer ${tokens.access_token}`);
    assert.equal(res.status, 403);
    assert.equal((await http.get('/admin/api/overview')).status, 401);
  });

  it('disables an account: its sessions end and it can no longer sign in', async () => {
    await http.post('/account/register').send({ email: 'boss@example.com', password: PASSWORD, name: 'Boss' });
    await prisma.user.update({ where: { email: 'boss@example.com' }, data: { role: 'admin' } });
    const victim = await fullSignIn();
    const { verifier, challenge } = pkce();
    const bossSignIn = await http.post('/authorize').type('form').send({ ...authorizeParams(challenge), email: 'boss@example.com', password: PASSWORD });
    const boss = (await exchange(new URL(bossSignIn.headers.location).searchParams.get('code')!, verifier)).body;
    const admin = { Authorization: `Bearer ${boss.access_token}` };

    const overview = await http.get('/admin/api/overview').set(admin);
    assert.equal(overview.status, 200);
    assert.equal(overview.body.users, 2);
    assert.equal(overview.body.days.length, 14);

    const ana = (await http.get('/admin/api/users').query({ q: 'ana@' }).set(admin)).body.users[0];
    const disabled = await http.post(`/admin/api/users/${ana.id}/disable`).set(admin);
    assert.equal(disabled.body.sessions_ended, 1);
    assert.equal((await refresh(victim.refresh_token)).body.error, 'invalid_grant');
    assert.equal((await http.get('/userinfo').set('Authorization', `Bearer ${victim.access_token}`)).status, 401);
    const blocked = await http.post('/authorize').type('form').send({ ...authorizeParams(pkce().challenge), email: EMAIL, password: PASSWORD });
    assert.ok(blocked.text.includes('disabled'));

    const self = (await http.get('/admin/api/users').query({ q: 'boss@' }).set(admin)).body.users[0];
    assert.equal((await http.post(`/admin/api/users/${self.id}/disable`).set(admin)).status, 403);

    const log = await http.get('/admin/api/events').query({ type: 'user.' }).set(admin);
    assert.deepEqual(log.body.events.map((e: { type: string }) => e.type).sort(), ['user.created', 'user.created', 'user.disabled']);
  });

  it('only registers apps with safe redirect URIs', async () => {
    await http.post('/account/register').send({ email: 'boss@example.com', password: PASSWORD });
    await prisma.user.update({ where: { email: 'boss@example.com' }, data: { role: 'admin' } });
    const { verifier, challenge } = pkce();
    const r = await http.post('/authorize').type('form').send({ ...authorizeParams(challenge), email: 'boss@example.com', password: PASSWORD });
    const admin = { Authorization: `Bearer ${(await exchange(new URL(r.headers.location).searchParams.get('code')!, verifier)).body.access_token}` };
    const bad = await http.post('/admin/api/clients').set(admin).send({ name: 'X', redirect_uris: ['http://evil.example/cb'] });
    assert.equal(bad.status, 400);
    const good = await http.post('/admin/api/clients').set(admin).send({ name: 'Reports', redirect_uris: ['https://reports.example.com/cb'] });
    assert.equal(good.status, 201, good.text);
    assert.match(good.body.id, /^reports-[0-9a-f]{6}$/);
  });
});

describe('the demo', () => {
  const locks = (email: string) => prisma.auditEvent.count({ where: { email, type: 'account.locked' } });
  const ben = () => prisma.user.findUniqueOrThrow({ where: { email: LOCKED_EMAIL } });

  it('locks its locked account again when the lock runs out, until an admin unlocks it', async () => {
    const lapsed = new Date(Date.now() - 28 * 60_000);
    await prisma.user.create({ data: { email: LOCKED_EMAIL, name: 'Ben Carter', passwordHash: 'x', lockedUntil: lapsed } });
    await Promise.all([keepLockedOut(prisma), keepLockedOut(prisma)]); // two requests at once write it down once
    const until = (await ben()).lockedUntil!.getTime();
    assert.ok(until > Date.now() + 10 * 60_000 && until <= Date.now() + 15 * 60_000);
    assert.equal(await locks(LOCKED_EMAIL), 1);
    assert.equal(await prisma.auditEvent.count({ where: { email: LOCKED_EMAIL, type: 'sign_in.failure' } }), 5);

    await keepLockedOut(prisma); // still locked: nothing to do
    assert.equal((await ben()).lockedUntil!.getTime(), until);
    await prisma.user.update({ where: { email: LOCKED_EMAIL }, data: { lockedUntil: null } });
    await keepLockedOut(prisma); // unlocked by an admin: it stays open
    assert.equal((await ben()).lockedUntil, null);
    assert.equal(await locks(LOCKED_EMAIL), 1);
  });
});
