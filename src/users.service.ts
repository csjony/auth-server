import { ConflictException, Injectable } from '@nestjs/common';
import { hash, verify as verifyHash } from '@node-rs/argon2';
import { User } from '@prisma/client';
import { generateSecret, generateURI, verify as verifyTotp } from 'otplib';
import { config } from './config';
import { PrismaService } from './prisma.service';

// Used when the email is unknown, so a wrong email takes as long as a wrong password.
const DUMMY_HASH = hash('not-a-real-password');

@Injectable()
export class UsersService {
  constructor(private readonly prisma: PrismaService) {}

  async register(email: string, password: string): Promise<User> {
    const normalized = email.trim().toLowerCase();
    const existing = await this.prisma.user.findUnique({ where: { email: normalized } });
    if (existing) throw new ConflictException('That email is already registered');
    return this.prisma.user.create({
      data: { email: normalized, passwordHash: await hash(password) }, // Argon2id
    });
  }

  /** Returns the user only if the password is right. */
  async checkPassword(email: string, password: string): Promise<User | null> {
    const user = await this.prisma.user.findUnique({ where: { email: email.trim().toLowerCase() } });
    const ok = await verifyHash(user?.passwordHash ?? (await DUMMY_HASH), password);
    return user && ok ? user : null;
  }

  async checkTotp(user: User, code: string | undefined): Promise<boolean> {
    if (!user.totpEnabled) return true;
    if (!user.totpSecret || !code || !/^\d{6}$/.test(code)) return false;
    // epochTolerance allows one 30-second step of clock drift either way.
    const result = await verifyTotp({ secret: user.totpSecret, token: code, epochTolerance: 30 });
    return result.valid;
  }

  findById(id: string) {
    return this.prisma.user.findUnique({ where: { id } });
  }

  /** Starts MFA setup: stores a new secret (not active yet) and returns the authenticator link. */
  async startTotpSetup(user: User) {
    const secret = generateSecret();
    await this.prisma.user.update({ where: { id: user.id }, data: { totpSecret: secret, totpEnabled: false } });
    return {
      secret,
      otpauthUri: generateURI({ issuer: new URL(config.issuer).host, label: user.email, secret }),
    };
  }

  /** Turns MFA on once the user proves their authenticator app works. */
  async enableTotp(user: User, code: string): Promise<boolean> {
    if (!user.totpSecret) return false;
    const { valid } = await verifyTotp({ secret: user.totpSecret, token: code, epochTolerance: 30 });
    if (valid) await this.prisma.user.update({ where: { id: user.id }, data: { totpEnabled: true } });
    return valid;
  }
}
