import { Injectable } from '@nestjs/common';
import { Client, User } from '@prisma/client';
import { AuditService, RequestInfo } from './audit.service';
import { config } from './config';
import { randomToken, sha256 } from './crypto.util';
import { KeysService } from './keys.service';
import { PrismaService } from './prisma.service';

export class OAuthError extends Error {
  constructor(
    readonly error: 'invalid_request' | 'invalid_grant' | 'invalid_client' | 'unsupported_grant_type',
    readonly description: string,
  ) {
    super(description);
  }
}

export interface TokenResponse {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  refresh_token: string;
  id_token?: string;
  scope: string;
}

@Injectable()
export class TokensService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly keys: KeysService,
    private readonly audit: AuditService,
  ) {}

  async createAuthorizationCode(params: {
    user: User;
    clientId: string;
    redirectUri: string;
    scope: string;
    nonce?: string;
    codeChallenge: string;
    amr: string[];
  }): Promise<string> {
    const code = randomToken();
    await this.prisma.authorizationCode.create({
      data: {
        codeHash: sha256(code),
        userId: params.user.id,
        clientId: params.clientId,
        redirectUri: params.redirectUri,
        scope: params.scope,
        nonce: params.nonce,
        codeChallenge: params.codeChallenge,
        amr: params.amr,
        expiresAt: new Date(Date.now() + config.authCodeTtlSeconds * 1000),
      },
    });
    return code;
  }

  /** Marks a code used and notes the session it starts. Returns false if it was already used (atomic: one winner). */
  async consumeCode(codeHash: string, sessionId: string): Promise<boolean> {
    const { count } = await this.prisma.authorizationCode.updateMany({
      where: { codeHash, usedAt: null },
      data: { usedAt: new Date(), sessionId },
    });
    return count === 1;
  }

  findCode(codeHash: string) {
    return this.prisma.authorizationCode.findUnique({ where: { codeHash } });
  }

  async issueTokens(params: {
    user: User;
    client: Client;
    scope: string;
    familyId: string;
    // A new sign-in starts a session and gets an ID token; refreshes keep the existing one.
    signIn?: { nonce: string | null; amr: string[]; at: Date; req?: RequestInfo };
  }): Promise<TokenResponse> {
    const { user, scope, familyId, signIn } = params;
    const clientId = params.client.id;
    if (signIn) {
      await this.prisma.session.create({
        data: { id: familyId, userId: user.id, clientId, amr: signIn.amr, ip: signIn.req?.ip ?? '', userAgent: signIn.req?.userAgent ?? '' },
      });
    }
    const accessToken = await this.keys.sign(
      { sub: user.id, scope, client_id: clientId, sid: familyId, token_use: 'access' },
      // Only this company's own apps get a token that is meant for this server's account and admin APIs.
      // Without that line, an outside app an admin signs in to could run the admin API with their token.
      params.client.firstParty ? [clientId, config.issuer] : clientId,
      config.accessTokenTtlSeconds,
    );
    const refreshToken = randomToken();
    await this.prisma.refreshToken.create({
      data: {
        tokenHash: sha256(refreshToken),
        familyId,
        userId: user.id,
        clientId,
        scope,
        expiresAt: new Date(Date.now() + config.refreshTokenTtlDays * 86_400_000),
      },
    });
    const response: TokenResponse = {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: config.accessTokenTtlSeconds,
      refresh_token: refreshToken,
      scope,
    };
    if (signIn) {
      const claims: Record<string, unknown> = {
        sub: user.id,
        auth_time: Math.floor(signIn.at.getTime() / 1000),
        amr: signIn.amr,
        // The session id, so an app can tell which of the user's sessions is its own.
        sid: familyId,
      };
      if (signIn.nonce) claims.nonce = signIn.nonce;
      if (scope.split(' ').includes('email')) claims.email = user.email;
      if (scope.split(' ').includes('profile')) claims.name = user.name;
      response.id_token = await this.keys.sign(claims, clientId, config.idTokenTtlSeconds);
    }
    return response;
  }

  /**
   * Refresh token rotation with reuse detection (OAuth 2.0 Security BCP).
   * Each refresh token works once. If an already-used token comes back, someone
   * may have stolen it, so every token in that sign-in's family is revoked.
   */
  async rotateRefreshToken(token: string, client: Client, req?: RequestInfo): Promise<TokenResponse> {
    const clientId = client.id;
    const tokenHash = sha256(token);
    const stored = await this.prisma.refreshToken.findUnique({ where: { tokenHash }, include: { user: true } });
    if (!stored || stored.clientId !== clientId) {
      throw new OAuthError('invalid_grant', 'Unknown refresh token');
    }
    if (stored.revokedAt) throw new OAuthError('invalid_grant', 'Refresh token revoked');
    if (stored.expiresAt < new Date()) throw new OAuthError('invalid_grant', 'Refresh token expired');
    if (stored.user.disabledAt) {
      await this.revokeFamily(stored.familyId, 'user_disabled');
      throw new OAuthError('invalid_grant', 'This account is disabled');
    }

    const { count } = await this.prisma.refreshToken.updateMany({
      where: { tokenHash, usedAt: null },
      data: { usedAt: new Date() },
    });
    if (count === 0) {
      await this.revokeFamily(stored.familyId, 'refresh_token_reuse');
      await this.audit.log('token.reuse_detected', {
        user: stored.user,
        clientId,
        req,
        detail: { session: stored.familyId },
      });
      throw new OAuthError('invalid_grant', 'Refresh token reuse detected; this sign-in was revoked');
    }
    // The session has the last word: it may have been ended while this request was on its way.
    const oldest = new Date(Date.now() - config.sessionMaxDays * 86_400_000);
    const live = await this.prisma.session.updateMany({
      where: { id: stored.familyId, revokedAt: null, createdAt: { gt: oldest } },
      data: { lastUsedAt: new Date() },
    });
    if (!live.count) {
      await this.revokeFamily(stored.familyId, 'expired');
      throw new OAuthError('invalid_grant', 'This sign-in has ended');
    }
    return this.issueTokens({ user: stored.user, client, scope: stored.scope, familyId: stored.familyId });
  }

  /** Deletes codes and refresh tokens that stopped mattering a day ago, so the tables don't grow for ever. */
  async cleanUp() {
    const old = { expiresAt: { lt: new Date(Date.now() - 86_400_000) } };
    await this.prisma.authorizationCode.deleteMany({ where: old });
    await this.prisma.refreshToken.deleteMany({ where: old });
  }

  /** Ends a session: every refresh token from that sign-in stops working. */
  async revokeFamily(familyId: string, reason = 'revoked') {
    const now = new Date();
    await this.prisma.$transaction([
      this.prisma.refreshToken.updateMany({ where: { familyId, revokedAt: null }, data: { revokedAt: now } }),
      this.prisma.session.updateMany({
        where: { id: familyId, revokedAt: null },
        data: { revokedAt: now, revokedReason: reason },
      }),
    ]);
  }

  /** Ends every session a user has (but one, if given), e.g. after a password change or when they're disabled. */
  async revokeAllForUser(userId: string, reason: string, exceptId?: string) {
    const sessions = await this.prisma.session.findMany({ where: { userId, revokedAt: null, id: { not: exceptId ?? '' } }, select: { id: true } });
    for (const s of sessions) await this.revokeFamily(s.id, reason);
    return sessions.length;
  }

  /** RFC 7009 revocation. Unknown tokens are ignored on purpose. */
  async revoke(token: string, req?: RequestInfo) {
    const stored = await this.prisma.refreshToken.findUnique({ where: { tokenHash: sha256(token) }, include: { user: true } });
    if (!stored || stored.revokedAt) return;
    await this.revokeFamily(stored.familyId, 'signed_out');
    await this.audit.log('sign_out', { user: stored.user, clientId: stored.clientId, req });
  }
}
