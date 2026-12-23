import { hash } from '@node-rs/argon2';
import { PrismaClient } from '@prisma/client';
import { randomUUID } from 'node:crypto';
import { generateSecret } from 'otplib';
import { config } from '../src/config';
import {
  ADMIN_CLIENT_ID,
  ADMIN_CLIENT_PATH,
  DEMO_CLIENT_ID,
  DEMO_CLIENT_PATH,
  DEMO_EMAIL,
  DEMO_PASSWORD,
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
    { id: ADMIN_CLIENT_ID, name: 'Admin console', description: 'Manage users, apps and sessions', redirectUris: [`${iss}${ADMIN_CLIENT_PATH}`], firstParty: true, color: '#4f46e5' },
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
        createdAt: new Date(now - (60 - i * 2) * 86_400_000),
        lastSignInAt: new Date(now - Math.floor(rand() * 4 * 86_400_000)),
        // One account is locked after a run of failed passwords, one was disabled when the person left.
        lockedUntil: name === 'Ben Carter' ? new Date(now + 9 * 60_000) : null,
        disabledAt: name === 'Lucas Moreau' ? new Date(now - 3 * 86_400_000) : null,
      },
    });
    users.push({ id: user.id, email, mfa });
  }

  const events: { type: string; at: Date; userId?: string; email?: string; clientId?: string; ip: string; userAgent: string; detail: object }[] = [];
  const firstParty = [DEMO_CLIENT_ID, 'wiki', 'expenses-mobile', DEMO_CLIENT_ID, 'wiki'];
  const active = users.filter((u) => !u.email.startsWith('lucas.'));
  for (let d = 13; d >= 0; d--) {
    const dayStart = now - d * 86_400_000 - (now % 86_400_000); // midnight UTC, d days ago
    const weekend = [0, 6].includes(new Date(dayStart).getUTCDay());
    const count = weekend ? 6 + Math.floor(rand() * 6) : 28 + Math.floor(rand() * 14);
    for (let k = 0; k < count; k++) {
      const at = new Date(dayStart + (7 + rand() * 12) * 3_600_000);
      if (at.getTime() > now) continue;
      const u = pick(active);
      const base = { at, userId: u.id, email: u.email, clientId: pick(firstParty), ip: ip(), userAgent: pick(AGENTS) };
      const roll = rand();
      if (roll < 0.06) events.push({ ...base, type: 'sign_in.failure', detail: { reason: 'wrong_password' } });
      else if (roll < 0.08 && u.mfa) events.push({ ...base, type: 'mfa.challenge_failed', detail: {} });
      events.push({ ...base, at: new Date(at.getTime() + 20_000), type: 'sign_in.success', detail: { amr: u.mfa ? ['pwd', 'otp'] : ['pwd'] } });
    }
    // Someone tries passwords against an account that doesn't exist.
    if (d % 3 === 1) {
      for (let k = 0; k < 4; k++) {
        events.push({ type: 'sign_in.failure', at: new Date(dayStart + 3 * 3_600_000 + k * 7_000), email: `admin@${DOMAIN}`, clientId: ADMIN_CLIENT_ID, ip: '198.51.100.66', userAgent: 'python-requests/2.32', detail: { reason: 'unknown_email' } });
      }
    }
  }
  const byName = (n: string) => users.find((u) => u.email.startsWith(n))!;
  const story = (type: string, hoursAgo: number, who: { id: string; email: string } | null, detail: object, clientId?: string, agent = AGENTS[0], from = ip()) =>
    events.push({ type, at: new Date(now - hoursAgo * 3_600_000), userId: who?.id, email: who?.email, clientId, ip: from, userAgent: agent, detail });
  const ben = byName('ben.'), maya = byName('maya.'), lucas = byName('lucas.'), jonas = byName('jonas.'), aisha = byName('aisha.');
  for (let k = 0; k < 5; k++) story('sign_in.failure', 0.3 - k * 0.02, ben, { reason: 'wrong_password' }, DEMO_CLIENT_ID, AGENTS[4], '203.0.113.200');
  story('account.locked', 0.22, ben, { after_failures: 5, minutes: 15 }, undefined, AGENTS[4], '203.0.113.200');
  story('user.disabled', 72, lucas, { by: maya.email, sessions_ended: 2 }, undefined, AGENTS[0]);
  story('session.revoked', 72, lucas, { by: maya.email, sessions: 2 });
  story('token.reuse_detected', 30, jonas, { session: randomUUID() }, 'expenses-mobile', AGENTS[2]);
  story('mfa.enabled', 50, aisha, {});
  story('mfa.recovery_code_used', 20, byName('iris.'), {}, 'wiki', AGENTS[5]);
  story('consent.granted', 26, byName('grace.'), { scope: 'openid email profile' }, THIRD_PARTY_CLIENT_ID, AGENTS[3]);
  story('consent.granted', 9, byName('dev.'), { scope: 'openid email' }, THIRD_PARTY_CLIENT_ID);
  story('consent.denied', 8, byName('nora.'), { scope: 'openid email profile' }, THIRD_PARTY_CLIENT_ID);
  story('client.created', 24 * 10, maya, { name: 'Acme Analytics' }, THIRD_PARTY_CLIENT_ID);
  story('user.role_changed', 24 * 6, byName('sam.'), { by: maya.email, from: 'user', to: 'admin' });
  story('user.created', 24 * 2, byName('noah.'), { via: 'registration' });
  events.sort((a, b) => a.at.getTime() - b.at.getTime());
  await prisma.auditEvent.createMany({ data: events });

  for (const [who, scope] of [['grace.', 'openid email profile'], ['dev.', 'openid email']] as const) {
    await prisma.consent.create({ data: { userId: byName(who).id, clientId: THIRD_PARTY_CLIENT_ID, scope } });
  }

  // Active sessions: most people are signed in on a laptop, some on a phone too.
  const sessions = [];
  for (const u of active) {
    const n = u.email.startsWith('ben.') ? 0 : 1 + Math.floor(rand() * 2.4);
    for (let k = 0; k < n; k++) {
      const created = now - rand() * 9 * 86_400_000;
      sessions.push({
        id: randomUUID(), userId: u.id, clientId: pick(firstParty), amr: u.mfa ? ['pwd', 'otp'] : ['pwd'],
        ip: ip(), userAgent: pick(AGENTS), createdAt: new Date(created), lastUsedAt: new Date(Math.max(created, now - rand() * 2 * 86_400_000)),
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
