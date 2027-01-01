import { ConflictException, Injectable } from '@nestjs/common';
import { hash, verify as verifyHash } from '@node-rs/argon2';
import { User } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { generateSecret, generateURI, verify as verifyTotp } from 'otplib';
import QRCode from 'qrcode';
import { AuditService, RequestInfo } from './audit.service';
import { config } from './config';
import { open, seal, sha256 } from './crypto.util';
import { PrismaService } from './prisma.service';
import { DEMO_EMAIL } from './demo';

// Used when the email is unknown, so a wrong email takes as long as a wrong password.
const DUMMY_HASH = hash('not-a-real-password');

export const MAX_FAILED_ATTEMPTS = 5;
export const LOCK_MINUTES = 15;

export type PasswordCheck =
  | { ok: true; user: User }
  | { ok: false; reason: 'wrong_password' | 'unknown_email' | 'locked' | 'disabled'; user?: User };

@Injectable()
export class UsersService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
  ) {}

  async register(email: string, password: string, name = '', req?: RequestInfo): Promise<User> {
    const normalized = email.trim().toLowerCase();
    const existing = await this.prisma.user.findUnique({ where: { email: normalized } });
    if (existing) throw new ConflictException('That email is already registered');
    const user = await this.prisma.user.create({
      data: { email: normalized, name: name.trim().slice(0, 80), passwordHash: await hash(password) }, // Argon2id
    });
    await this.audit.log('user.created', { user, req, detail: { via: 'registration' } });
    return user;
  }

  /**
   * Checks a password with lockout: five wrong passwords or codes in a row lock the account for
   * 15 minutes. Unknown emails take as long as known ones and get the same message.
   */
  async checkPassword(email: string, password: string, req?: RequestInfo): Promise<PasswordCheck> {
    const user = await this.prisma.user.findUnique({ where: { email: email.trim().toLowerCase() } });
    if (!user) {
      await verifyHash(await DUMMY_HASH, password);
      return { ok: false, reason: 'unknown_email' };
    }
    const result = await this.attempt(user, () => verifyHash(user.passwordHash, password), req);
    if (result === 'locked') return { ok: false, reason: 'locked', user };
    if (result === 'failed') return { ok: false, reason: 'wrong_password', user };
    if (user.disabledAt) return { ok: false, reason: 'disabled', user };
    return { ok: true, user };
  }

  /**
   * One guess at a password or a code. The guess is counted before it's checked: a hundred guesses sent at
   * the same moment would otherwise all be checked before the first failure is written down. A right answer
   * takes its own count back, but earlier failures stay until the sign-in is complete (recordSignIn), so
   * somebody who knows the password still has only five tries at the second step.
   */
  async attempt(user: User, check: () => Promise<boolean>, req?: RequestInfo): Promise<'ok' | 'failed' | 'locked'> {
    // The public demo's shared account is never locked, so one visitor can't lock out the rest.
    if (config.demo && user.email === DEMO_EMAIL) return (await check()) ? 'ok' : 'failed';
    const { count } = await this.prisma.user.updateMany({
      where: { id: user.id, failedAttempts: { lt: MAX_FAILED_ATTEMPTS }, OR: [{ lockedUntil: null }, { lockedUntil: { lte: new Date() } }] },
      data: { failedAttempts: { increment: 1 } },
    });
    if (!count) {
      await this.lockIfSpent(user, req);
      await verifyHash(await DUMMY_HASH, 'x'); // a locked account answers no faster than an open one
      return 'locked';
    }
    if (await check()) {
      await this.prisma.user.updateMany({ where: { id: user.id, failedAttempts: { gt: 0 } }, data: { failedAttempts: { decrement: 1 } } });
      return 'ok';
    }
    return (await this.lockIfSpent(user, req)) ? 'locked' : 'failed';
  }

  /** Locks an account whose five tries are used up. One of any number of parallel requests does it. */
  private async lockIfSpent(user: User, req?: RequestInfo): Promise<boolean> {
    const { count } = await this.prisma.user.updateMany({
      where: { id: user.id, failedAttempts: { gte: MAX_FAILED_ATTEMPTS } },
      data: { failedAttempts: 0, lockedUntil: new Date(Date.now() + LOCK_MINUTES * 60_000) },
    });
    if (count) await this.audit.log('account.locked', { user, req, detail: { after_failures: MAX_FAILED_ATTEMPTS, minutes: LOCK_MINUTES } });
    return count > 0;
  }

  /** Checks an authenticator code. Each works once (RFC 6238 §5.2), so one that was watched being typed is no use. */
  async checkTotp(user: User, code: string | undefined): Promise<boolean> {
    if (!user.totpEnabled) return true;
    if (!user.totpSecret || typeof code !== 'string' || !/^\d{6}$/.test(code)) return false;
    // epochTolerance allows one 30-second step of clock drift either way.
    const result = await verifyTotp({ secret: open(user.totpSecret, user.id), token: code, epochTolerance: 30 });
    if (!result.valid) return false;
    const step = Math.floor(Date.now() / 30_000) + result.delta;
    const { count } = await this.prisma.user.updateMany({
      where: { id: user.id, OR: [{ totpLastStep: null }, { totpLastStep: { lt: step } }] },
      data: { totpLastStep: step },
    });
    return count === 1;
  }

  async changePassword(user: User, password: string, req?: RequestInfo) {
    await this.prisma.user.update({ where: { id: user.id }, data: { passwordHash: await hash(password) } });
    await this.audit.log('user.password_changed', { user, req });
  }

  /** Uses a recovery code if it's one of the user's unused ones. Each works once. */
  async useRecoveryCode(user: User, code: string | undefined): Promise<boolean> {
    const normalized = (code ?? '').replace(/[\s-]/g, '').toLowerCase();
    if (!/^[a-z0-9]{10}$/.test(normalized)) return false;
    const { count } = await this.prisma.recoveryCode.updateMany({
      where: { userId: user.id, codeHash: sha256(normalized), usedAt: null },
      data: { usedAt: new Date() },
    });
    return count === 1;
  }

  /** Replaces the user's recovery codes and returns the new ones. They're shown once. */
  async newRecoveryCodes(user: User): Promise<string[]> {
    const alphabet = 'abcdefghjkmnpqrstuvwxyz23456789';
    const codes = Array.from({ length: 8 }, () => {
      const bytes = randomBytes(10);
      return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join('');
    });
    await this.prisma.$transaction([
      this.prisma.recoveryCode.deleteMany({ where: { userId: user.id } }),
      this.prisma.recoveryCode.createMany({ data: codes.map((c) => ({ userId: user.id, codeHash: sha256(c) })) }),
    ]);
    return codes.map((c) => `${c.slice(0, 5)}-${c.slice(5)}`);
  }

  findById(id: string) {
    return this.prisma.user.findUnique({ where: { id } });
  }

  /** Starts MFA setup: stores a new secret (not active yet) and returns the link and a QR code. */
  async startTotpSetup(user: User) {
    const secret = generateSecret();
    await this.prisma.user.update({ where: { id: user.id }, data: { totpSecret: seal(secret, user.id), totpEnabled: false, totpLastStep: null } });
    const otpauthUri = generateURI({ issuer: new URL(config.issuer).host, label: user.email, secret });
    const qrSvg = await QRCode.toString(otpauthUri, { type: 'svg', margin: 1, width: 200 });
    return { secret, otpauthUri, qrSvg };
  }

  /** Turns MFA on once the user proves their authenticator app works, and returns recovery codes. */
  async enableTotp(user: User, code: string, req?: RequestInfo): Promise<string[] | null> {
    if (!user.totpSecret || typeof code !== 'string' || !/^\d{6}$/.test(code)) return null;
    const { valid } = await verifyTotp({ secret: open(user.totpSecret, user.id), token: code, epochTolerance: 30 });
    if (!valid) return null;
    await this.prisma.user.update({ where: { id: user.id }, data: { totpEnabled: true } });
    await this.audit.log('mfa.enabled', { user, req });
    return this.newRecoveryCodes(user);
  }

  async disableTotp(user: User, req?: RequestInfo, by?: { id: string; email: string }) {
    await this.prisma.$transaction([
      this.prisma.user.update({ where: { id: user.id }, data: { totpEnabled: false, totpSecret: null, totpLastStep: null } }),
      this.prisma.recoveryCode.deleteMany({ where: { userId: user.id } }),
    ]);
    await this.audit.log('mfa.disabled', { user, req, detail: by ? { by: by.email } : {} });
  }

  async recordSignIn(user: User) {
    await this.prisma.user.update({ where: { id: user.id }, data: { failedAttempts: 0, lastSignInAt: new Date() } });
  }
}
