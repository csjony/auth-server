import type { PrismaService } from './prisma.service';

/** The public demo's made-up account and the apps that ship with the server. */
export const DEMO_EMAIL = 'demo@auth.example';
// Shown on the sign-in page of the public demo, so anyone can try it. Not a secret.
export const DEMO_PASSWORD = 'demo password 2026';
export const DEMO_CLIENT_ID = 'demo-web';
export const DEMO_CLIENT_PATH = '/demo/';
// The admin console signs in through this server like any other app.
export const ADMIN_CLIENT_ID = 'admin-console';
export const ADMIN_CLIENT_PATH = '/admin/';
// A made-up third-party app, to show the consent screen.
export const THIRD_PARTY_CLIENT_ID = 'acme-analytics';
export const BUILT_IN_CLIENTS = [DEMO_CLIENT_ID, ADMIN_CLIENT_ID, THIRD_PARTY_CLIENT_ID];

/** The made-up colleague whose account the demo asks you to unlock. */
export const LOCKED_EMAIL = 'ben.carter@northwind.example';
export const DEMO_LOCK_MINUTES = 15;
const GUESSER = { ip: '203.0.113.200', userAgent: 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0' };

/** Five wrong passwords from one place, and the lock that follows at `lockAt`. */
export function lockout(user: { id: string; email: string }, lockAt: Date, stepMs = 11_000) {
  const base = { userId: user.id, email: user.email, ...GUESSER };
  return [
    ...[4, 3, 2, 1, 0].map((k) => ({ ...base, type: 'sign_in.failure', at: new Date(lockAt.getTime() - k * stepMs), clientId: DEMO_CLIENT_ID, detail: { reason: 'wrong_password' } })),
    { ...base, type: 'account.locked', at: lockAt, detail: { after_failures: 5, minutes: DEMO_LOCK_MINUTES } },
  ];
}

/**
 * A lock ends by itself after 15 minutes, but the demo asks its visitor to end this one. So until an admin has
 * unlocked the account, whoever was guessing its password comes back when the lock runs out and is locked out again.
 */
export async function keepLockedOut(prisma: PrismaService) {
  const user = await prisma.user.findUnique({ where: { email: LOCKED_EMAIL } });
  const now = Date.now();
  if (!user?.lockedUntil || user.lockedUntil.getTime() > now) return; // unlocked by an admin, or still locked
  const from = Math.max(user.lockedUntil.getTime(), now - 4 * 60_000);
  const step = Math.min(11_000, Math.floor((now - from) / 6));
  const lockAt = new Date(from + 5 * step);
  // Two requests can get here together; only the one that moves the lock writes the story.
  const { count } = await prisma.user.updateMany({
    where: { id: user.id, lockedUntil: user.lockedUntil },
    data: { lockedUntil: new Date(lockAt.getTime() + DEMO_LOCK_MINUTES * 60_000), failedAttempts: 0 },
  });
  if (count) await prisma.auditEvent.createMany({ data: lockout(user, lockAt, step) });
}
