import { Body, Controller, Get, Header, HttpCode, Post, Query, Req, Res, UseGuards } from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import { Client, User } from '@prisma/client';
import { Request, Response } from 'express';
import { AccessTokenGuard } from './access-token.guard';
import { config } from './config';
import { pkceMatches, sha256 } from './crypto.util';
import { KeysService } from './keys.service';
import { consentPage, errorPage, loginPage, mfaPage } from './login-page';
import { PrismaService } from './prisma.service';
import { OAuthError, TokensService } from './tokens.service';
import { LOCK_MINUTES, UsersService } from './users.service';
import { AuditService, RequestInfo, requestInfo } from './audit.service';

type AuthorizeParams = Record<string, string | undefined>;

const authLimit = { default: { limit: config.authRateLimit, ttl: 60_000 } };

/** Binds a step ticket to one authorization request. */
const paramsHash = (p: Record<string, string | undefined>) =>
  sha256(['client_id', 'redirect_uri', 'scope', 'state', 'nonce', 'code_challenge'].map((k) => p[k] ?? '').join('\n'));

@Controller()
export class OidcController {
  constructor(
    private readonly prisma: PrismaService,
    private readonly keys: KeysService,
    private readonly tokens: TokensService,
    private readonly users: UsersService,
    private readonly audit: AuditService,
  ) {}

  @Get('.well-known/openid-configuration')
  discovery() {
    const iss = config.issuer;
    return {
      issuer: iss,
      authorization_endpoint: `${iss}/authorize`,
      token_endpoint: `${iss}/token`,
      userinfo_endpoint: `${iss}/userinfo`,
      revocation_endpoint: `${iss}/revoke`,
      jwks_uri: `${iss}/jwks.json`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      scopes_supported: ['openid', 'email', 'profile'],
      token_endpoint_auth_methods_supported: ['none'],
      claims_supported: ['sub', 'email', 'name', 'nonce', 'auth_time', 'amr'],
    };
  }

  @Get('health')
  health() {
    return { status: 'ok' };
  }

  @Get('jwks.json')
  jwks() {
    return this.keys.jwks();
  }

  /**
   * Checks the client and redirect URI first. If either is wrong we show an error
   * page and never redirect: redirecting to an unregistered URI would leak codes.
   */
  private async checkClient(p: AuthorizeParams): Promise<{ client?: Client; error?: string }> {
    const client = p.client_id ? await this.prisma.client.findUnique({ where: { id: p.client_id } }) : null;
    if (!client) return { error: 'Unknown client.' };
    if (!p.redirect_uri || !client.redirectUris.includes(p.redirect_uri)) {
      return { error: 'This redirect URI is not registered for the client.' };
    }
    return { client };
  }

  /** Errors that can safely go back to the (now verified) redirect URI. */
  private requestError(p: AuthorizeParams): string | undefined {
    if (p.response_type !== undefined && p.response_type !== 'code') return 'unsupported_response_type';
    if (!p.scope?.split(' ').includes('openid')) return 'invalid_scope';
    if (!p.code_challenge || p.code_challenge_method !== 'S256') return 'invalid_request';
    return undefined;
  }

  private redirectWith(res: Response, redirectUri: string, params: Record<string, string | undefined>) {
    const url = new URL(redirectUri);
    for (const [k, v] of Object.entries(params)) if (v !== undefined) url.searchParams.set(k, v);
    res.redirect(302, url.toString());
  }

  @Get('authorize')
  @Header('Cache-Control', 'no-store')
  async authorizeForm(@Query() p: AuthorizeParams, @Res() res: Response) {
    const { client, error } = await this.checkClient(p);
    if (!client) return res.status(400).type('html').send(errorPage(error!));
    const requestError = this.requestError(p);
    if (requestError) return this.redirectWith(res, p.redirect_uri!, { error: requestError, state: p.state });
    res.type('html').send(loginPage(p, client));
  }

  /** Step 1: the password, with lockout. MFA and consent follow when they apply. */
  @Post('authorize')
  @HttpCode(200)
  @Throttle(authLimit)
  @Header('Cache-Control', 'no-store')
  async authorizeSubmit(@Body() p: AuthorizeParams, @Req() req: Request, @Res() res: Response) {
    const { client, error } = await this.checkClient(p);
    if (!client) return res.status(400).type('html').send(errorPage(error!));
    const requestError = this.requestError(p);
    if (requestError) return this.redirectWith(res, p.redirect_uri!, { error: requestError, state: p.state });
    const info = requestInfo(req);

    const check = await this.users.checkPassword(p.email ?? '', p.password ?? '', info);
    if (!check.ok) {
      await this.audit.log('sign_in.failure', {
        user: check.user,
        email: p.email,
        clientId: client.id,
        req: info,
        detail: { reason: check.reason },
      });
      const message =
        check.reason === 'locked'
          ? `Too many failed attempts. This account is locked for ${LOCK_MINUTES} minutes.`
          : check.reason === 'disabled'
            ? 'This account has been disabled. Contact your administrator.'
            : // One message for a wrong email or a wrong password, so emails can't be probed.
              'Wrong email or password.';
      return res.status(401).type('html').send(loginPage(p, client, message));
    }
    const user = check.user;
    if (user.totpEnabled) {
      return res.type('html').send(mfaPage(p, client, await this.ticket('mfa', user.id, p, ['pwd'])));
    }
    return this.afterSecondFactor(res, req, p, client, user, ['pwd']);
  }

  /** Step 2: the authenticator code, or a one-time recovery code. */
  @Post('authorize/mfa')
  @HttpCode(200)
  @Throttle(authLimit)
  @Header('Cache-Control', 'no-store')
  async authorizeMfa(@Body() p: AuthorizeParams, @Req() req: Request, @Res() res: Response) {
    const { client, error } = await this.checkClient(p);
    if (!client) return res.status(400).type('html').send(errorPage(error!));
    const user = await this.userFromTicket(p.ticket, 'mfa', p);
    if (!user) return res.status(400).type('html').send(loginPage(p, client, 'That took too long. Please sign in again.'));
    const info = requestInfo(req);
    if (p.recovery_code) {
      if (await this.users.useRecoveryCode(user, p.recovery_code)) {
        await this.audit.log('mfa.recovery_code_used', { user, clientId: client.id, req: info });
        return this.afterSecondFactor(res, req, p, client, user, ['pwd', 'otp']);
      }
    } else if (await this.users.checkTotp(user, p.otp)) {
      return this.afterSecondFactor(res, req, p, client, user, ['pwd', 'otp']);
    }
    await this.audit.log('mfa.challenge_failed', { user, clientId: client.id, req: info });
    res.status(401).type('html').send(mfaPage(p, client, p.ticket!, 'That code is not valid. Try the newest one from your app.'));
  }

  /** Step 3: the consent screen's answer. */
  @Post('authorize/consent')
  @HttpCode(200)
  @Throttle(authLimit)
  @Header('Cache-Control', 'no-store')
  async authorizeConsent(@Body() p: AuthorizeParams, @Req() req: Request, @Res() res: Response) {
    const { client, error } = await this.checkClient(p);
    if (!client) return res.status(400).type('html').send(errorPage(error!));
    const ticket = await this.readTicket(p.ticket, 'consent', p);
    const user = ticket ? await this.users.findById(ticket.sub) : null;
    if (!ticket || !user) return res.status(400).type('html').send(loginPage(p, client, 'That took too long. Please sign in again.'));
    const info = requestInfo(req);
    if (p.decision !== 'allow') {
      await this.audit.log('consent.denied', { user, clientId: client.id, req: info, detail: { scope: p.scope ?? '' } });
      return this.redirectWith(res, p.redirect_uri!, { error: 'access_denied', state: p.state, iss: config.issuer });
    }
    await this.prisma.consent.upsert({
      where: { userId_clientId: { userId: user.id, clientId: client.id } },
      update: { scope: p.scope! },
      create: { userId: user.id, clientId: client.id, scope: p.scope! },
    });
    await this.audit.log('consent.granted', { user, clientId: client.id, req: info, detail: { scope: p.scope ?? '' } });
    return this.finish(res, info, p, client, user, ticket.amr);
  }

  /** Third-party apps need the user's consent for the scopes they ask for, once. */
  private async afterSecondFactor(res: Response, req: Request, p: AuthorizeParams, client: Client, user: User, amr: string[]) {
    if (!client.firstParty) {
      const consent = await this.prisma.consent.findUnique({ where: { userId_clientId: { userId: user.id, clientId: client.id } } });
      const granted = new Set(consent?.scope.split(' ') ?? []);
      if (!p.scope!.split(' ').every((s) => granted.has(s))) {
        return res.type('html').send(consentPage(p, client, await this.ticket('consent', user.id, p, amr), user.email));
      }
    }
    return this.finish(res, requestInfo(req), p, client, user, amr);
  }

  private async finish(res: Response, info: RequestInfo, p: AuthorizeParams, client: Client, user: User, amr: string[]) {
    await this.users.recordSignIn(user);
    await this.audit.log('sign_in.success', { user, clientId: client.id, req: info, detail: { amr } });
    const code = await this.tokens.createAuthorizationCode({
      user,
      clientId: client.id,
      redirectUri: p.redirect_uri!,
      scope: p.scope!,
      nonce: p.nonce,
      codeChallenge: p.code_challenge!,
    });
    this.redirectWith(res, p.redirect_uri!, { code, state: p.state, iss: config.issuer });
  }

  /**
   * A short-lived signed ticket that carries the sign-in between steps, so the password
   * isn't sent again. It's bound to the user, the step and these exact OAuth parameters.
   */
  private ticket(stage: 'mfa' | 'consent', userId: string, p: AuthorizeParams, amr: string[]) {
    return this.keys.sign({ token_use: 'step', stage, sub: userId, p: paramsHash(p), amr }, 'auth-step', 300);
  }

  private async readTicket(ticket: string | undefined, stage: string, p: AuthorizeParams) {
    if (!ticket) return null;
    try {
      const t = await this.keys.verify(ticket);
      if (t.aud !== 'auth-step' || t.token_use !== 'step' || t.stage !== stage || t.p !== paramsHash(p)) return null;
      return { sub: String(t.sub), amr: (t.amr as string[]) ?? ['pwd'] };
    } catch {
      return null;
    }
  }

  private async userFromTicket(ticket: string | undefined, stage: string, p: AuthorizeParams) {
    const t = await this.readTicket(ticket, stage, p);
    const user = t ? await this.users.findById(t.sub) : null;
    return user && !user.disabledAt ? user : null;
  }

  @Post('token')
  @HttpCode(200)
  @Throttle(authLimit)
  async token(@Body() body: Record<string, string | undefined>, @Req() req: Request, @Res() res: Response) {
    // Token responses must never be cached (RFC 6749 §5.1).
    res.setHeader('Cache-Control', 'no-store');
    try {
      const clientId = body.client_id;
      if (!clientId || !(await this.prisma.client.findUnique({ where: { id: clientId } }))) {
        throw new OAuthError('invalid_client', 'Unknown client');
      }
      if (body.grant_type === 'authorization_code') {
        return res.json(await this.exchangeCode(body, clientId, requestInfo(req)));
      }
      if (body.grant_type === 'refresh_token') {
        if (!body.refresh_token) throw new OAuthError('invalid_request', 'refresh_token is required');
        return res.json(await this.tokens.rotateRefreshToken(body.refresh_token, clientId, requestInfo(req)));
      }
      throw new OAuthError('unsupported_grant_type', 'Use authorization_code or refresh_token');
    } catch (err) {
      if (err instanceof OAuthError) {
        return res.status(err.error === 'invalid_client' ? 401 : 400).json({
          error: err.error,
          error_description: err.description,
        });
      }
      throw err;
    }
  }

  private async exchangeCode(body: Record<string, string | undefined>, clientId: string, info: RequestInfo) {
    if (!body.code || !body.code_verifier || !body.redirect_uri) {
      throw new OAuthError('invalid_request', 'code, code_verifier and redirect_uri are required');
    }
    const codeHash = sha256(body.code);
    const stored = await this.tokens.findCode(codeHash);
    const valid =
      stored &&
      stored.clientId === clientId &&
      stored.redirectUri === body.redirect_uri &&
      stored.expiresAt > new Date() &&
      pkceMatches(body.code_verifier, stored.codeChallenge);
    // consumeCode is atomic, so a code can be exchanged once even under parallel requests.
    if (!valid || !(await this.tokens.consumeCode(codeHash))) {
      throw new OAuthError('invalid_grant', 'Invalid, expired or already used code');
    }
    const user = await this.users.findById(stored.userId);
    if (!user || user.disabledAt) throw new OAuthError('invalid_grant', 'User no longer exists or is disabled');
    return this.tokens.issueTokens({
      user,
      clientId,
      scope: stored.scope,
      nonce: stored.nonce,
      withIdToken: true,
      req: info,
    });
  }

  @Get('userinfo')
  @UseGuards(AccessTokenGuard)
  userinfo(@Req() req: Request & { user: User }) {
    return { sub: req.user.id, email: req.user.email, name: req.user.name };
  }

  @Post('revoke')
  @HttpCode(200)
  async revoke(@Body('token') token: string | undefined, @Req() req: Request) {
    if (token) await this.tokens.revoke(token, requestInfo(req));
    return {};
  }
}
