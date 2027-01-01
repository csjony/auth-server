import { Injectable } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from './prisma.service';

/** The request facts worth keeping with a security event. */
export interface RequestInfo {
  ip?: string;
  userAgent?: string;
}

export function requestInfo(req: { ip?: string; headers: Record<string, string | string[] | undefined> }): RequestInfo {
  const ua = req.headers['user-agent'];
  // IPv4 addresses arrive as IPv6-mapped (::ffff:1.2.3.4) on dual-stack servers.
  return { ip: (req.ip ?? '').replace(/^::ffff:/, ''), userAgent: (Array.isArray(ua) ? ua[0] : ua ?? '').slice(0, 300) };
}

export type AuditType =
  | 'sign_in.success'
  | 'sign_in.failure'
  | 'sign_out'
  | 'mfa.challenge_failed'
  | 'mfa.enabled'
  | 'mfa.disabled'
  | 'mfa.recovery_code_used'
  | 'recovery_codes.regenerated'
  | 'account.locked'
  | 'account.unlocked'
  | 'user.created'
  | 'user.disabled'
  | 'user.enabled'
  | 'user.role_changed'
  | 'user.password_changed'
  | 'consent.granted'
  | 'consent.denied'
  | 'consent.revoked'
  | 'session.revoked'
  | 'token.reuse_detected'
  | 'client.created'
  | 'client.updated'
  | 'client.deleted';

/** Writes the security log. Never throws: a logging failure must not block a sign-in. */
@Injectable()
export class AuditService {
  constructor(private readonly prisma: PrismaService) {}

  async log(
    type: AuditType,
    opts: {
      user?: { id: string; email: string } | null;
      email?: string;
      clientId?: string | null;
      req?: RequestInfo;
      detail?: Prisma.InputJsonObject;
      at?: Date;
    } = {},
  ) {
    try {
      await this.prisma.auditEvent.create({
        data: {
          type,
          at: opts.at,
          userId: opts.user?.id,
          email: opts.user?.email ?? opts.email?.slice(0, 254),
          clientId: opts.clientId ?? undefined,
          ip: opts.req?.ip ?? '',
          userAgent: opts.req?.userAgent ?? '',
          detail: opts.detail ?? {},
        },
      });
    } catch {
      // ignored on purpose
    }
  }
}
