import { Body, Controller, Get, Header, HttpCode, Post, Query, Req, Res, UseGuards } from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import { Client, User } from '@prisma/client';
import { Request, Response } from 'express';
import { AccessTokenGuard } from './access-token.guard';
import { config } from './config';
import { pkceMatches, sha256 } from './crypto.util';
import { KeysService } from './keys.service';
import { errorPage, loginPage } from './login-page';
import { PrismaService } from './prisma.service';
import { OAuthError, TokensService } from './tokens.service';
import { UsersService } from './users.service';

type AuthorizeParams = Record<string, string | undefined>;

const authLimit = { default: { limit: config.authRateLimit, ttl: 60_000 } };

@Controller()
export class OidcController {
  constructor(
    private readonly prisma: PrismaService,
    private readonly keys: KeysService,
    private readonly tokens: TokensService,
    private readonly users: UsersService,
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
      scopes_supported: ['openid', 'email'],
      token_endpoint_auth_methods_supported: ['none'],
      claims_supported: ['sub', 'email', 'nonce', 'auth_time', 'amr'],
    };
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
    res.type('html').send(loginPage(p, client.name));
  }

  @Post('authorize')
  @Throttle(authLimit)
  @Header('Cache-Control', 'no-store')
  async authorizeSubmit(@Body() p: AuthorizeParams, @Res() res: Response) {
    const { client, error } = await this.checkClient(p);
    if (!client) return res.status(400).type('html').send(errorPage(error!));
    const requestError = this.requestError(p);
    if (requestError) return this.redirectWith(res, p.redirect_uri!, { error: requestError, state: p.state });

    const user = await this.users.checkPassword(p.email ?? '', p.password ?? '');
    // One message for a wrong email or a wrong password, so emails can't be probed.
    if (!user) return res.status(401).type('html').send(loginPage(p, client.name, 'Wrong email or password.'));
    if (!(await this.users.checkTotp(user, p.otp))) {
      return res.status(401).type('html').send(loginPage(p, client.name, 'Enter the 6-digit code from your authenticator app.'));
    }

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

  @Post('token')
  @HttpCode(200)
  @Throttle(authLimit)
  async token(@Body() body: Record<string, string | undefined>, @Res() res: Response) {
    // Token responses must never be cached (RFC 6749 §5.1).
    res.setHeader('Cache-Control', 'no-store');
    try {
      const clientId = body.client_id;
      if (!clientId || !(await this.prisma.client.findUnique({ where: { id: clientId } }))) {
        throw new OAuthError('invalid_client', 'Unknown client');
      }
      if (body.grant_type === 'authorization_code') {
        return res.json(await this.exchangeCode(body, clientId));
      }
      if (body.grant_type === 'refresh_token') {
        if (!body.refresh_token) throw new OAuthError('invalid_request', 'refresh_token is required');
        return res.json(await this.tokens.rotateRefreshToken(body.refresh_token, clientId));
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

  private async exchangeCode(body: Record<string, string | undefined>, clientId: string) {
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
    if (!user) throw new OAuthError('invalid_grant', 'User no longer exists');
    return this.tokens.issueTokens({
      user,
      clientId,
      scope: stored.scope,
      nonce: stored.nonce,
      withIdToken: true,
    });
  }

  @Get('userinfo')
  @UseGuards(AccessTokenGuard)
  userinfo(@Req() req: Request & { user: User }) {
    return { sub: req.user.id, email: req.user.email };
  }

  @Post('revoke')
  @HttpCode(200)
  async revoke(@Body('token') token?: string) {
    if (token) await this.tokens.revoke(token);
    return {};
  }
}
