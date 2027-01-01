import {
  BadRequestException,
  Body,
  Controller,
  Delete,
  ForbiddenException,
  Get,
  HttpCode,
  NotFoundException,
  Param,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import { Request } from 'express';
import { AuthedRequest as Authed, FirstPartyGuard } from './access-token.guard';
import { AuditService, requestInfo } from './audit.service';
import { config } from './config';
import { DEMO_EMAIL } from './demo';
import { PrismaService } from './prisma.service';
import { TokensService } from './tokens.service';
import { UsersService } from './users.service';

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** Self-service for the signed-in user: profile, MFA, recovery codes, sessions and app access. */
@Controller('account')
export class AccountController {
  constructor(
    private readonly users: UsersService,
    private readonly tokens: TokensService,
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
  ) {}

  @Post('register')
  @Throttle({ default: { limit: config.authRateLimit, ttl: 60_000 } })
  async register(@Body() body: { email?: unknown; password?: unknown; name?: unknown }, @Req() req: Request) {
    const { email, password, name } = body;
    if (typeof email !== 'string' || !EMAIL.test(email) || email.length > 254) {
      throw new BadRequestException('A valid email is required');
    }
    const user = await this.users.register(email, this.newPassword(password), typeof name === 'string' ? name : '', requestInfo(req));
    return { id: user.id, email: user.email };
  }

  private newPassword(password: unknown): string {
    if (typeof password !== 'string' || password.length < 10 || password.length > 128) {
      throw new BadRequestException('Password must be 10 to 128 characters');
    }
    return password;
  }

  /** Needs the current password, which counts towards the lockout like any other guess. Every other session ends. */
  @Post('password')
  @HttpCode(200)
  @UseGuards(FirstPartyGuard)
  @Throttle({ default: { limit: config.authRateLimit, ttl: 60_000 } })
  async changePassword(@Req() req: Authed, @Body() body: { current?: unknown; password?: unknown }) {
    if (config.demo && req.user.email === DEMO_EMAIL) throw new ForbiddenException('The shared demo account keeps its password.');
    const password = this.newPassword(body.password);
    const check = await this.users.checkPassword(req.user.email, String(body.current ?? ''), requestInfo(req));
    if (!check.ok) throw new ForbiddenException(check.reason === 'locked' ? 'Too many wrong passwords. Try again later.' : 'The current password is wrong');
    await this.users.changePassword(req.user, password, requestInfo(req));
    return { ok: true, sessions_ended: await this.tokens.revokeAllForUser(req.user.id, 'password_changed', req.sid) };
  }

  @Get('me')
  @UseGuards(FirstPartyGuard)
  async me(@Req() req: Authed) {
    const u = req.user;
    const [sessions, consents, codesLeft] = await Promise.all([
      this.prisma.session.findMany({
        where: { userId: u.id, revokedAt: null },
        include: { client: { select: { name: true } } },
        orderBy: { lastUsedAt: 'desc' },
      }),
      this.prisma.consent.findMany({ where: { userId: u.id }, include: { client: { select: { name: true, description: true } } } }),
      this.prisma.recoveryCode.count({ where: { userId: u.id, usedAt: null } }),
    ]);
    return {
      id: u.id,
      email: u.email,
      name: u.name,
      role: u.role,
      mfa: u.totpEnabled,
      recovery_codes_left: codesLeft,
      created_at: u.createdAt,
      sessions: sessions.map((s) => ({
        id: s.id,
        app: s.client.name,
        ip: s.ip,
        user_agent: s.userAgent,
        amr: s.amr,
        created_at: s.createdAt,
        last_used_at: s.lastUsedAt,
      })),
      consents: consents.map((c) => ({ client_id: c.clientId, app: c.client.name, scope: c.scope, granted_at: c.updatedAt })),
    };
  }

  /** A current code from the app, with the same five tries as at sign-in. */
  private async needCode(req: Authed, code?: string) {
    const result = await this.users.attempt(req.user, () => this.users.checkTotp(req.user, code), requestInfo(req));
    if (result !== 'ok') throw new BadRequestException(result === 'locked' ? 'Too many wrong codes. Try again later.' : 'That code is not valid, or was used already. Wait for the next one.');
  }

  /** Step 1 of MFA: an authenticator link and its QR code. */
  @Post('mfa/setup')
  @UseGuards(FirstPartyGuard)
  setupMfa(@Req() req: Authed) {
    if (req.user.totpEnabled) throw new BadRequestException('MFA is already on. Turn it off first to set up a new app.');
    if (config.demo && req.user.email === DEMO_EMAIL) {
      throw new ForbiddenException('The shared demo account stays without MFA so everyone can sign in. Create your own account to try MFA.');
    }
    return this.users.startTotpSetup(req.user);
  }

  /** Step 2: prove the app works with a current code. MFA is on from then on. */
  @Post('mfa/enable')
  @UseGuards(FirstPartyGuard)
  async enableMfa(@Req() req: Authed, @Body('code') code?: string) {
    const codes = code ? await this.users.enableTotp(req.user, code, requestInfo(req)) : null;
    if (!codes) throw new BadRequestException('That code is not valid');
    return { mfa: 'enabled', recovery_codes: codes };
  }

  @Post('mfa/disable')
  @HttpCode(200)
  @UseGuards(FirstPartyGuard)
  async disableMfa(@Req() req: Authed, @Body('code') code?: string) {
    if (!req.user.totpEnabled) return { mfa: 'disabled' };
    await this.needCode(req, code);
    await this.users.disableTotp(req.user, requestInfo(req));
    return { mfa: 'disabled' };
  }

  /** New recovery codes replace the old ones. Needs a current authenticator code. */
  @Post('recovery-codes')
  @UseGuards(FirstPartyGuard)
  async recoveryCodes(@Req() req: Authed, @Body('code') code?: string) {
    if (!req.user.totpEnabled) throw new BadRequestException('Turn on MFA first');
    await this.needCode(req, code);
    const codes = await this.users.newRecoveryCodes(req.user);
    await this.audit.log('recovery_codes.regenerated', { user: req.user, req: requestInfo(req) });
    return { recovery_codes: codes };
  }

  @Delete('sessions/:id')
  @HttpCode(204)
  @UseGuards(FirstPartyGuard)
  async endSession(@Req() req: Authed, @Param('id') id: string) {
    const session = await this.prisma.session.findFirst({ where: { id, userId: req.user.id } });
    if (!session) throw new NotFoundException();
    await this.tokens.revokeFamily(id, 'signed_out_elsewhere');
    await this.audit.log('session.revoked', { user: req.user, clientId: session.clientId, req: requestInfo(req), detail: { by: 'user' } });
  }

  /** Takes an app's access back: its consent and every session it has. */
  @Delete('consents/:clientId')
  @HttpCode(204)
  @UseGuards(FirstPartyGuard)
  async revokeConsent(@Req() req: Authed, @Param('clientId') clientId: string) {
    const { count } = await this.prisma.consent.deleteMany({ where: { userId: req.user.id, clientId } });
    if (!count) throw new NotFoundException();
    const sessions = await this.prisma.session.findMany({ where: { userId: req.user.id, clientId, revokedAt: null } });
    for (const s of sessions) await this.tokens.revokeFamily(s.id, 'consent_revoked');
    await this.audit.log('consent.revoked', { user: req.user, clientId, req: requestInfo(req) });
  }
}
