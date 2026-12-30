import { hash } from '@node-rs/argon2';
import { PrismaClient } from '@prisma/client';
import { createHash, randomUUID } from 'node:crypto';
import { generateSecret } from 'otplib';
import { config } from '../src/config';
import {
  ADMIN_CLIENT_ID,
  ADMIN_CLIENT_PATH,
  DEMO_CLIENT_ID,
  DEMO_CLIENT_PATH,
  DEMO_LOCK_MINUTES,
  DEMO_EMAIL,
  DEMO_PASSWORD,
  lockout,
  LOCKED_EMAIL,
  THIRD_PARTY_CLIENT_ID,
} from '../src/demo';

/**
 * Sets up the public demo at every start: the built-in apps, a made-up company's users,
 * their sessions and two weeks of security events. The demo account is an admin without
 * MFA, so anyone can sign in to the console. Visitors' own accounts go after a week.
 */
const DOMAIN = 'northwind.example';

// A small deterministic random generator, so every start tells the same story.
let seed = 20261223;
const rand = () => ((seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31);
const pick = <T>(xs: T[]) => xs[Math.floor(rand() * xs.length)];

const PEOPLE = [
  ['Maya Brooks', 'admin', true], ['Sam Okafor', 'admin', true], ['Lena Fischer', 'user', true], ['Tomás García', 'user', true],
  ['Aisha Rahman', 'user', true], ['Jonas Berg', 'user', false], ['Clara Jensen', 'user', true], ['Hugo Martin', 'user', false],
  ['Iris Novak', 'user', true], ['Dev Patel', 'user', true], ['Grace Liu', 'user', false], ['Oskar Lind', 'user', true],
  ['Nora Haddad', 'user', false], ['Felix Wagner', 'user', true], ['Emma Rossi', 'user', true], ['Lucas Moreau', 'user', false],
  ['Zara Ahmed', 'user', true], ['Ben Carter', 'user', false], ['Mila Kowalski', 'user', true], ['Arjun Mehta', 'user', true],
  ['Sofia Costa', 'user', false], ['Elias Nyberg', 'user', true], ['Hana Sato', 'user', true], ['Noah Becker', 'user', false],
] as const;

const AGENTS = [
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 Edg/131.0',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15',
  'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0',
  'Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36',
];
// Addresses from the ranges reserved for documentation (RFC 5737), never real people's.
const ip = () => `${pick(['203.0.113', '198.51.100', '192.0.2'])}.${1 + Math.floor(rand() * 250)}`;

async function main() {
  if (!config.demo) throw new Error('Refusing to load demo data: AUTH_DEMO is not true.');
  const prisma = new PrismaClient();
  const now = Date.now();
  const iss = config.issuer;

  const clients = [
    { id: DEMO_CLIENT_ID, name: 'Notebook', description: 'Our note-taking web app', redirectUris: [`${iss}${DEMO_CLIENT_PATH}`], firstParty: true, color: '#0f766e' },
    { id: ADMIN_CLIENT_ID, name: 'Admin console', description: 'Manage users, apps and sessions', redirectUris: [`${iss}${ADMIN_CLIENT_PATH}`], firstParty: true, color: '#134e4a' },
    { id: THIRD_PARTY_CLIENT_ID, name: 'Acme Analytics', description: 'A third-party reporting tool (made up)', redirectUris: [`${iss}/acme/`], firstParty: false, color: '#ea580c' },
    { id: 'expenses-mobile', name: 'Expenses (iOS)', description: 'The mobile expenses app', redirectUris: ['https://expenses.northwind.example/auth/callback'], firstParty: true, color: '#2563eb' },
    { id: 'wiki', name: 'Team wiki', description: 'Internal documentation', redirectUris: ['https://wiki.northwind.example/auth/callback'], firstParty: true, color: '#7c3aed' },
  ];
  // Start from a clean slate for everything the demo made; keep visitors' accounts for a week.
  await prisma.auditEvent.deleteMany({});
  await prisma.session.deleteMany({});
  await prisma.refreshToken.deleteMany({});
  await prisma.authorizationCode.deleteMany({});
  await prisma.user.deleteMany({ where: { OR: [{ email: { endsWith: `@${DOMAIN}` } }, { email: DEMO_EMAIL }, { createdAt: { lt: new Date(now - 7 * 86_400_000) } }] } });
  await prisma.client.deleteMany({ where: { id: { notIn: clients.map((c) => c.id) } } });
  for (const c of clients) await prisma.client.upsert({ where: { id: c.id }, update: c, create: c });

  const passwordHash = await hash(randomUUID()); // nobody can sign in as the made-up staff
  const lockAt = new Date(now - 6 * 60_000);
  const users: { id: string; email: string; mfa: boolean }[] = [];
  const demo = await prisma.user.create({
    data: { email: DEMO_EMAIL, name: 'Demo Admin', role: 'admin', passwordHash: await hash(DEMO_PASSWORD), createdAt: new Date(now - 40 * 86_400_000) },
  });
  for (const [i, [name, role, mfa]] of PEOPLE.entries()) {
    const email = `${name.split(' ')[0].toLowerCase().normalize('NFD').replace(/[^a-z]/g, '')}.${name.split(' ')[1].toLowerCase().normalize('NFD').replace(/[^a-z]/g, '')}@${DOMAIN}`;
    const user = await prisma.user.create({
      data: {
        email, name, role, passwordHash,
        totpEnabled: mfa, totpSecret: mfa ? generateSecret() : null,
        // Noah joined two days ago; the last sign-in is filled in below, from the log.
        createdAt: new Date(now - (name === 'Noah Becker' ? 2 : 60 - i * 2) * 86_400_000),
        // One account is locked after a run of failed passwords, one was disabled when the person left.
        lockedUntil: email === LOCKED_EMAIL ? new Date(lockAt.getTime() + DEMO_LOCK_MINUTES * 60_000) : null,
        disabledAt: name === 'Lucas Moreau' ? new Date(now - 3 * 86_400_000) : null,
      },
    });
    users.push({ id: user.id, email, mfa });
  }

  const events: { type: string; at: Date; userId?: string; email?: string; clientId?: string; ip: string; userAgent: string; detail: object }[] = [];
  const firstParty = [DEMO_CLIENT_ID, 'wiki', 'expenses-mobile', DEMO_CLIENT_ID, 'wiki'];
  const byName = (n: string) => users.find((u) => u.email.startsWith(n))!;
  const ben = byName('ben.'), maya = byName('maya.'), lucas = byName('lucas.'), jonas = byName('jonas.'), aisha = byName('aisha.'), noah = byName('noah.');
  const active = users.filter((u) => u !== lucas);
  // How someone signed in then: Aisha has had an authenticator for two days only.
  const amr = (u: { mfa: boolean }, at: number) => (u.mfa && !(u === aisha && at < now - 50 * 3_600_000) ? ['pwd', 'otp'] : ['pwd']);
  for (let d = 13; d >= 0; d--) {
    const dayStart = now - d * 86_400_000 - (now % 86_400_000); // midnight UTC, d days ago
    const weekend = [0, 6].includes(new Date(dayStart).getUTCDay());
    const count = weekend ? 6 + Math.floor(rand() * 6) : 28 + Math.floor(rand() * 14);
    for (let k = 0; k < count; k++) {
      const at = new Date(dayStart + (7 + rand() * 12) * 3_600_000);
      if (at.getTime() > now - 30_000) continue;
      const u = pick(active);
      if (u === ben && at.getTime() > now - 3_600_000) continue; // someone is guessing this password right now
      if (u === noah && at.getTime() < now - 47 * 3_600_000) continue; // not here yet
      const base = { at, userId: u.id, email: u.email, clientId: pick(firstParty), ip: ip(), userAgent: pick(AGENTS) };
      const roll = rand();
      if (roll < 0.06) events.push({ ...base, type: 'sign_in.failure', detail: { reason: 'wrong_password' } });
      else if (roll < 0.08 && amr(u, at.getTime()).length > 1) events.push({ ...base, type: 'mfa.challenge_failed', detail: {} });
      events.push({ ...base, at: new Date(at.getTime() + 20_000), type: 'sign_in.success', detail: { amr: amr(u, at.getTime()) } });
    }
    // Someone tries passwords against an account that doesn't exist.
    if (d % 3 === 1) {
      for (let k = 0; k < 4; k++) {
        events.push({ type: 'sign_in.failure', at: new Date(dayStart + 3 * 3_600_000 + k * 7_000), email: `admin@${DOMAIN}`, clientId: ADMIN_CLIENT_ID, ip: '198.51.100.66', userAgent: 'python-requests/2.32', detail: { reason: 'unknown_email' } });
      }
    }
  }
  const story = (type: string, hoursAgo: number, who: { id: string; email: string } | null, detail: object, clientId?: string, agent = AGENTS[0], from = ip()) =>
    events.push({ type, at: new Date(now - hoursAgo * 3_600_000), userId: who?.id, email: who?.email, clientId, ip: from, userAgent: agent, detail });
  events.push(...lockout(ben, lockAt));
  story('user.disabled', 72, lucas, { by: maya.email, sessions_ended: 1 }, undefined, AGENTS[0]);
  story('session.revoked', 72, lucas, { by: maya.email, sessions: 1 });
  story('token.reuse_detected', 30, jonas, { session: randomUUID() }, 'expenses-mobile', AGENTS[2]);
  story('mfa.enabled', 50, aisha, {});
  story('mfa.recovery_code_used', 20, byName('iris.'), {}, 'wiki', AGENTS[5]);
  story('consent.granted', 26, byName('grace.'), { scope: 'openid email profile' }, THIRD_PARTY_CLIENT_ID, AGENTS[3]);
  story('consent.granted', 9, byName('dev.'), { scope: 'openid email' }, THIRD_PARTY_CLIENT_ID);
  story('consent.denied', 8, byName('nora.'), { scope: 'openid email profile' }, THIRD_PARTY_CLIENT_ID);
  story('client.created', 24 * 10, maya, { name: 'Acme Analytics' }, THIRD_PARTY_CLIENT_ID);
  story('user.role_changed', 24 * 6, byName('sam.'), { by: maya.email, from: 'user', to: 'admin' });
  story('user.created', 24 * 2, noah, { via: 'registration' });
  story('sign_in.success', 24 * 2 - 0.05, noah, { amr: ['pwd'] }, 'wiki');
  story('sign_in.success', 26, byName('grace.'), { amr: ['pwd'] }, THIRD_PARTY_CLIENT_ID, AGENTS[3]);
  story('sign_in.success', 9, byName('dev.'), { amr: ['pwd', 'otp'] }, THIRD_PARTY_CLIENT_ID);
  story('sign_in.success', 24 * 4, jonas, { amr: ['pwd'] }, 'expenses-mobile', AGENTS[2]);
  story('sign_in.success', 24 * 9, lucas, { amr: ['pwd'] }, 'wiki', AGENTS[1]);
  events.sort((a, b) => a.at.getTime() - b.at.getTime());
  await prisma.auditEvent.createMany({ data: events });
  const signIns = (u: { id: string }) => events.filter((e) => e.type === 'sign_in.success' && e.userId === u.id).reverse();
  await Promise.all(users.map((u) => prisma.user.update({ where: { id: u.id }, data: { lastSignInAt: signIns(u)[0]?.at ?? null } })));

  // Everyone with an authenticator has their recovery codes; Iris has used one of the eight.
  const codeHash = () => createHash('sha256').update(randomUUID()).digest('hex');
  const iris = byName('iris.');
  await prisma.recoveryCode.createMany({
    data: users.filter((u) => u.mfa).flatMap((u) => Array.from({ length: 8 }, (_, k) => ({ userId: u.id, codeHash: codeHash(), usedAt: u === iris && k === 0 ? new Date(now - 20 * 3_600_000) : null }))),
  });

  for (const [who, scope] of [['grace.', 'openid email profile'], ['dev.', 'openid email']] as const) {
    await prisma.consent.create({ data: { userId: byName(who).id, clientId: THIRD_PARTY_CLIENT_ID, scope } });
  }

  // Active sessions: the latest sign-ins in the log, on a laptop and often on a phone too.
  const sessions = [];
  for (const u of active) {
    for (const e of signIns(u).filter((e) => e.clientId !== THIRD_PARTY_CLIENT_ID).slice(0, 1 + Math.floor(rand() * 2.4))) {
      sessions.push({
        id: randomUUID(), userId: u.id, clientId: e.clientId!, amr: amr(u, e.at.getTime()), ip: e.ip, userAgent: e.userAgent,
        createdAt: e.at, lastUsedAt: new Date(Math.max(e.at.getTime(), now - rand() * 2 * 86_400_000)),
      });
    }
  }
  sessions.push({ id: randomUUID(), userId: byName('grace.').id, clientId: THIRD_PARTY_CLIENT_ID, amr: ['pwd'], ip: ip(), userAgent: AGENTS[3], createdAt: new Date(now - 26 * 3_600_000), lastUsedAt: new Date(now - 3_600_000) });
  // Ended sessions, for the history.
  sessions.push({ id: randomUUID(), userId: jonas.id, clientId: 'expenses-mobile', amr: ['pwd'], ip: ip(), userAgent: AGENTS[2], createdAt: new Date(now - 4 * 86_400_000), lastUsedAt: new Date(now - 30 * 3_600_000), revokedAt: new Date(now - 30 * 3_600_000), revokedReason: 'refresh_token_reuse' });
  sessions.push({ id: randomUUID(), userId: lucas.id, clientId: 'wiki', amr: ['pwd'], ip: ip(), userAgent: AGENTS[1], createdAt: new Date(now - 9 * 86_400_000), lastUsedAt: new Date(now - 74 * 3_600_000), revokedAt: new Date(now - 72 * 3_600_000), revokedReason: 'user_disabled' });
  await prisma.session.createMany({ data: sessions });

  await prisma.$disconnect();
  console.log(`Demo ready: ${users.length + 1} users, ${events.length} events, ${sessions.length} sessions`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
