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
  Put,
  Query,
  Req,
  UseGuards,
} from '@nestjs/common';
import { Prisma, User } from '@prisma/client';
import { Request } from 'express';
import { randomBytes } from 'node:crypto';
import { AdminGuard } from './access-token.guard';
import { AuditService, requestInfo } from './audit.service';
import { config } from './config';
import { BUILT_IN_CLIENTS } from './demo';
import { PrismaService } from './prisma.service';
import { TokensService } from './tokens.service';
import { UsersService } from './users.service';

type Authed = Request & { user: User };

const userSummary = (u: User & { _count?: { sessions: number } }) => ({
  id: u.id,
  email: u.email,
  name: u.name,
  role: u.role,
  mfa: u.totpEnabled,
  locked: !!u.lockedUntil && u.lockedUntil > new Date(),
  locked_until: u.lockedUntil && u.lockedUntil > new Date() ? u.lockedUntil : null,
  disabled: !!u.disabledAt,
  last_sign_in_at: u.lastSignInAt,
  created_at: u.createdAt,
  active_sessions: u._count?.sessions,
});

const eventOut = (e: Prisma.AuditEventGetPayload<object>) => ({ ...e, id: Number(e.id) });

/** The admin console's API. Every route needs an access token for a user with the admin role. */
@Controller('admin/api')
@UseGuards(AdminGuard)
export class AdminController {
  constructor(
    private readonly prisma: PrismaService,
    private readonly tokens: TokensService,
    private readonly users: UsersService,
    private readonly audit: AuditService,
  ) {}

  @Get('overview')
  async overview() {
    const now = Date.now();
    const day = new Date(now - 86_400_000);
    const [users, admins, mfa, locked, disabled, activeSessions, success24, failure24, recent] = await Promise.all([
      this.prisma.user.count(),
      this.prisma.user.count({ where: { role: 'admin' } }),
      this.prisma.user.count({ where: { totpEnabled: true } }),
      this.prisma.user.count({ where: { lockedUntil: { gt: new Date() } } }),
      this.prisma.user.count({ where: { disabledAt: { not: null } } }),
      this.prisma.session.count({ where: { revokedAt: null } }),
      this.prisma.auditEvent.count({ where: { type: 'sign_in.success', at: { gt: day } } }),
      this.prisma.auditEvent.count({ where: { type: { in: ['sign_in.failure', 'mfa.challenge_failed'] }, at: { gt: day } } }),
      this.prisma.auditEvent.findMany({
        // The chart already counts sign-ins and failures; this list is for events worth a look.
        where: { type: { notIn: ['sign_in.success', 'sign_in.failure', 'mfa.challenge_failed', 'sign_out'] } },
        orderBy: { id: 'desc' },
        take: 8,
      }),
    ]);
    // generate_series gives each day a row, so quiet days show as zero.
    const days = await this.prisma.$queryRaw<{ day: Date; success: number; failure: number }[]>`
      SELECT d.day,
             count(e.id) FILTER (WHERE e.type = 'sign_in.success')::int AS success,
             count(e.id) FILTER (WHERE e.type IN ('sign_in.failure', 'mfa.challenge_failed'))::int AS failure
      FROM generate_series(date_trunc('day', now()) - interval '13 days', date_trunc('day', now()), interval '1 day') AS d(day)
      LEFT JOIN "AuditEvent" e ON e.at >= d.day AND e.at < d.day + interval '1 day'
      GROUP BY d.day ORDER BY d.day`;
    const reasons = await this.prisma.$queryRaw<{ reason: string; n: number }[]>`
      SELECT COALESCE(detail->>'reason', 'mfa_code') AS reason, count(*)::int AS n FROM "AuditEvent"
      WHERE type IN ('sign_in.failure', 'mfa.challenge_failed') AND at > now() - interval '7 days'
      GROUP BY 1 ORDER BY 2 DESC`;
    const apps = await this.prisma.$queryRaw<{ client_id: string; name: string; n: number }[]>`
      SELECT e."clientId" AS client_id, c.name, count(*)::int AS n FROM "AuditEvent" e
      JOIN "Client" c ON c.id = e."clientId"
      WHERE e.type = 'sign_in.success' AND e.at > now() - interval '7 days'
      GROUP BY 1, 2 ORDER BY 3 DESC`;
    return {
      users,
      admins,
      mfa_percent: users ? Math.round((mfa / users) * 100) : 0,
      locked,
      disabled,
      active_sessions: activeSessions,
      sign_ins_24h: success24,
      failures_24h: failure24,
      days,
      failure_reasons_7d: reasons,
      sign_ins_by_app_7d: apps,
      recent: recent.map(eventOut),
    };
  }

  @Get('users')
  async listUsers(@Query('q') q = '', @Query('filter') filter = '') {
    const where: Prisma.UserWhereInput = {};
    if (q.trim()) where.OR = [{ email: { contains: q.trim(), mode: 'insensitive' } }, { name: { contains: q.trim(), mode: 'insensitive' } }];
    if (filter === 'mfa') where.totpEnabled = true;
    if (filter === 'no-mfa') where.totpEnabled = false;
    if (filter === 'admins') where.role = 'admin';
    if (filter === 'locked') where.lockedUntil = { gt: new Date() };
    if (filter === 'disabled') where.disabledAt = { not: null };
    const users = await this.prisma.user.findMany({
      where,
      orderBy: [{ lastSignInAt: { sort: 'desc', nulls: 'last' } }, { email: 'asc' }],
      take: 200,
      include: { _count: { select: { sessions: { where: { revokedAt: null } } } } },
    });
    return { users: users.map(userSummary) };
  }

  @Get('users/:id')
  async getUser(@Param('id') id: string) {
    const user = await this.prisma.user.findUnique({
      where: { id },
      include: { _count: { select: { sessions: { where: { revokedAt: null } } } } },
    });
    if (!user) throw new NotFoundException();
    const [sessions, consents, events, codesLeft] = await Promise.all([
      this.prisma.session.findMany({
        where: { userId: id },
        include: { client: { select: { name: true } } },
        orderBy: [{ revokedAt: { sort: 'desc', nulls: 'first' } }, { lastUsedAt: 'desc' }],
        take: 20,
      }),
      this.prisma.consent.findMany({ where: { userId: id }, include: { client: { select: { name: true } } } }),
      this.prisma.auditEvent.findMany({ where: { userId: id }, orderBy: { id: 'desc' }, take: 30 }),
      this.prisma.recoveryCode.count({ where: { userId: id, usedAt: null } }),
    ]);
    return {
      user: { ...userSummary(user), recovery_codes_left: codesLeft },
      sessions: sessions.map((s) => ({ ...s, app: s.client.name })),
      consents: consents.map((c) => ({ client_id: c.clientId, app: c.client.name, scope: c.scope, granted_at: c.updatedAt })),
      events: events.map(eventOut),
    };
  }

  private async target(req: Authed, id: string) {
    const user = await this.prisma.user.findUnique({ where: { id } });
    if (!user) throw new NotFoundException();
    return user;
  }

  @Post('users/:id/disable')
  @HttpCode(200)
  async disable(@Req() req: Authed, @Param('id') id: string) {
    const user = await this.target(req, id);
    if (user.id === req.user.id) throw new ForbiddenException("You can't disable your own account");
    await this.prisma.user.update({ where: { id }, data: { disabledAt: new Date() } });
    const ended = await this.tokens.revokeAllForUser(id, 'user_disabled');
    await this.audit.log('user.disabled', { user, req: requestInfo(req), detail: { by: req.user.email, sessions_ended: ended } });
    return { ok: true, sessions_ended: ended };
  }

  @Post('users/:id/enable')
  @HttpCode(200)
  async enable(@Req() req: Authed, @Param('id') id: string) {
    const user = await this.target(req, id);
    await this.prisma.user.update({ where: { id }, data: { disabledAt: null } });
    await this.audit.log('user.enabled', { user, req: requestInfo(req), detail: { by: req.user.email } });
    return { ok: true };
  }

  @Post('users/:id/unlock')
  @HttpCode(200)
  async unlock(@Req() req: Authed, @Param('id') id: string) {
    const user = await this.target(req, id);
    await this.prisma.user.update({ where: { id }, data: { lockedUntil: null, failedAttempts: 0 } });
    await this.audit.log('account.unlocked', { user, req: requestInfo(req), detail: { by: req.user.email } });
    return { ok: true };
  }

  @Post('users/:id/reset-mfa')
  @HttpCode(200)
  async resetMfa(@Req() req: Authed, @Param('id') id: string) {
    const user = await this.target(req, id);
    await this.users.disableTotp(user, requestInfo(req), req.user);
    return { ok: true };
  }

  @Post('users/:id/role')
  @HttpCode(200)
  async setRole(@Req() req: Authed, @Param('id') id: string, @Body('role') role?: string) {
    if (role !== 'admin' && role !== 'user') throw new BadRequestException('role must be admin or user');
    const user = await this.target(req, id);
    if (user.id === req.user.id) throw new ForbiddenException("You can't change your own role");
    await this.prisma.user.update({ where: { id }, data: { role } });
    await this.audit.log('user.role_changed', { user, req: requestInfo(req), detail: { by: req.user.email, from: user.role, to: role } });
    return { ok: true };
  }

  @Post('users/:id/revoke-sessions')
  @HttpCode(200)
  async revokeSessions(@Req() req: Authed, @Param('id') id: string) {
    const user = await this.target(req, id);
    const ended = await this.tokens.revokeAllForUser(id, 'revoked_by_admin');
    await this.audit.log('session.revoked', { user, req: requestInfo(req), detail: { by: req.user.email, sessions: ended } });
    return { ok: true, sessions_ended: ended };
  }

  @Get('sessions')
  async sessions(@Query('active') active = '1') {
    const sessions = await this.prisma.session.findMany({
      where: active === '1' ? { revokedAt: null } : {},
      include: { client: { select: { name: true } }, user: { select: { email: true, name: true } } },
      orderBy: { lastUsedAt: 'desc' },
      take: 200,
    });
    return {
      sessions: sessions.map((s) => ({ ...s, app: s.client.name, email: s.user.email, name: s.user.name, client: undefined, user: undefined })),
    };
  }

  @Delete('sessions/:id')
  @HttpCode(204)
  async revokeSession(@Req() req: Authed, @Param('id') id: string) {
    const session = await this.prisma.session.findUnique({ where: { id }, include: { user: true } });
    if (!session) throw new NotFoundException();
    await this.tokens.revokeFamily(id, 'revoked_by_admin');
    await this.audit.log('session.revoked', {
      user: session.user,
      clientId: session.clientId,
      req: requestInfo(req),
      detail: { by: req.user.email },
    });
  }

  @Get('clients')
  async clients() {
    const clients = await this.prisma.client.findMany({
      orderBy: { createdAt: 'asc' },
      include: { _count: { select: { sessions: { where: { revokedAt: null } }, consents: true } } },
    });
    return {
      clients: clients.map((c) => ({
        ...c,
        active_sessions: c._count.sessions,
        consents: c._count.consents,
        built_in: BUILT_IN_CLIENTS.includes(c.id),
        _count: undefined,
      })),
    };
  }

  private clientBody(body: Record<string, unknown>) {
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    if (!name || name.length > 60) throw new BadRequestException('name must be 1 to 60 characters');
    const uris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
    if (!uris.length || uris.length > 5) throw new BadRequestException('give 1 to 5 redirect URIs');
    for (const u of uris) {
      let url: URL;
      try {
        url = new URL(String(u));
      } catch {
        throw new BadRequestException(`not a URL: ${String(u).slice(0, 80)}`);
      }
      // HTTPS only, except for local development. No fragments (RFC 6749 §3.1.2).
      const local = url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname);
      if ((url.protocol !== 'https:' && !local) || url.hash) {
        throw new BadRequestException(`redirect URIs must be https (or http://localhost), without a #fragment: ${url}`);
      }
    }
    const color = typeof body.color === 'string' && /^#[0-9a-fA-F]{6}$/.test(body.color) ? body.color : '#4f46e5';
    const description = typeof body.description === 'string' ? body.description.trim().slice(0, 200) : '';
    return { name, redirectUris: uris.map(String), firstParty: body.first_party === true, color, description };
  }

  @Post('clients')
  async createClient(@Req() req: Authed, @Body() body: Record<string, unknown>) {
    const data = this.clientBody(body);
    const slug = data.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 30) || 'app';
    const id = `${slug}-${randomBytes(3).toString('hex')}`;
    const client = await this.prisma.client.create({ data: { id, ...data } });
    await this.audit.log('client.created', { clientId: id, req: requestInfo(req), user: req.user, detail: { name: data.name } });
    return client;
  }

  @Put('clients/:id')
  async updateClient(@Req() req: Authed, @Param('id') id: string, @Body() body: Record<string, unknown>) {
    if (!(await this.prisma.client.findUnique({ where: { id } }))) throw new NotFoundException();
    const data = this.clientBody(body);
    if (BUILT_IN_CLIENTS.includes(id)) data.redirectUris = (await this.prisma.client.findUniqueOrThrow({ where: { id } })).redirectUris;
    const client = await this.prisma.client.update({ where: { id }, data });
    await this.audit.log('client.updated', { clientId: id, req: requestInfo(req), user: req.user, detail: { name: data.name } });
    return client;
  }

  @Delete('clients/:id')
  @HttpCode(204)
  async deleteClient(@Req() req: Authed, @Param('id') id: string) {
    if (BUILT_IN_CLIENTS.includes(id)) throw new ForbiddenException('The built-in apps can’t be deleted');
    const client = await this.prisma.client.findUnique({ where: { id } });
    if (!client) throw new NotFoundException();
    await this.prisma.$transaction([
      this.prisma.refreshToken.updateMany({ where: { clientId: id, revokedAt: null }, data: { revokedAt: new Date() } }),
      this.prisma.client.delete({ where: { id } }),
    ]);
    await this.audit.log('client.deleted', { req: requestInfo(req), user: req.user, detail: { client: id, name: client.name } });
  }

  @Get('events')
  async events(@Query('type') type = '', @Query('user') userId = '', @Query('before') before = '', @Query('limit') limit = '50') {
    const where: Prisma.AuditEventWhereInput = {};
    if (type) where.type = type.endsWith('.') ? { startsWith: type } : type;
    if (userId) where.userId = userId;
    if (/^\d+$/.test(before)) where.id = { lt: BigInt(before) };
    const take = Math.min(Math.max(Number(limit) || 50, 1), 200);
    const events = await this.prisma.auditEvent.findMany({ where, orderBy: { id: 'desc' }, take });
    return { events: events.map(eventOut), next_before: events.length === take ? Number(events.at(-1)!.id) : null };
  }

  @Get('config')
  config() {
    return { issuer: config.issuer, demo: config.demo };
  }
}
