import { CanActivate, ExecutionContext, ForbiddenException, Injectable, UnauthorizedException } from '@nestjs/common';
import type { User } from '@prisma/client';
import { Request } from 'express';
import { config } from './config';
import { keepLockedOut } from './demo';
import { KeysService } from './keys.service';
import { PrismaService } from './prisma.service';
import { UsersService } from './users.service';

export interface AuthedRequest extends Request {
  user: User;
  scopes: string[];
  sid: string;
}

/** Lets a request through only with an access token (not an ID token) of a live session and an active user. */
@Injectable()
export class AccessTokenGuard implements CanActivate {
  constructor(
    private readonly keys: KeysService,
    private readonly users: UsersService,
    private readonly prisma: PrismaService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    await this.check(context);
    return true;
  }

  /** Puts the user on the request and returns who the token was made for. */
  async check(context: ExecutionContext): Promise<string[]> {
    const req = context.switchToHttp().getRequest<AuthedRequest>();
    const [scheme, token] = (req.headers.authorization ?? '').split(' ');
    if (scheme !== 'Bearer' || !token) throw new UnauthorizedException('Missing bearer token');
    try {
      const payload = await this.keys.verify(token);
      if (payload.token_use !== 'access' || typeof payload.sub !== 'string') throw new Error('wrong token type');
      // Looked up each time, so ending a session stops its access token too, not only the next refresh.
      const session = await this.prisma.session.findUnique({ where: { id: String(payload.sid) } });
      if (!session || session.revokedAt) throw new Error('session ended');
      const user = await this.users.findById(payload.sub);
      if (!user || user.disabledAt) throw new Error('user gone or disabled');
      req.user = user;
      req.sid = session.id;
      req.scopes = String(payload.scope ?? '').split(' ');
      return [payload.aud ?? []].flat();
    } catch {
      throw new UnauthorizedException('Invalid or expired token');
    }
  }
}

/**
 * For this server's own account API: the token must also have been made for this server, which only
 * first-party apps get. An outside app's token says who someone is; it doesn't act for them here.
 */
@Injectable()
export class FirstPartyGuard implements CanActivate {
  constructor(private readonly access: AccessTokenGuard) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    if (!(await this.access.check(context)).includes(config.issuer)) throw new ForbiddenException('This token is not for this API');
    return true;
  }
}

/** For the admin API: a valid first-party access token, for a user with the admin role. */
@Injectable()
export class AdminGuard implements CanActivate {
  constructor(
    private readonly firstParty: FirstPartyGuard,
    private readonly prisma: PrismaService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    await this.firstParty.canActivate(context);
    const req = context.switchToHttp().getRequest<AuthedRequest>();
    if (req.user.role !== 'admin') throw new ForbiddenException('Admins only');
    if (config.demo) await keepLockedOut(this.prisma);
    return true;
  }
}
