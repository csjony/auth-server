import { CanActivate, ExecutionContext, ForbiddenException, Injectable, UnauthorizedException } from '@nestjs/common';
import { Request } from 'express';
import { config } from './config';
import { keepLockedOut } from './demo';
import { KeysService } from './keys.service';
import { PrismaService } from './prisma.service';
import { UsersService } from './users.service';

/** Lets a request through only with a valid access token (not an ID token) for an active user. */
@Injectable()
export class AccessTokenGuard implements CanActivate {
  constructor(
    private readonly keys: KeysService,
    private readonly users: UsersService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<Request & { user?: unknown }>();
    const [scheme, token] = (req.headers.authorization ?? '').split(' ');
    if (scheme !== 'Bearer' || !token) throw new UnauthorizedException('Missing bearer token');
    try {
      const payload = await this.keys.verify(token);
      if (payload.token_use !== 'access' || typeof payload.sub !== 'string') throw new Error('wrong token type');
      const user = await this.users.findById(payload.sub);
      if (!user || user.disabledAt) throw new Error('user gone or disabled');
      req.user = user;
      return true;
    } catch {
      throw new UnauthorizedException('Invalid or expired token');
    }
  }
}

/** For the admin API: a valid access token, for a user with the admin role. */
@Injectable()
export class AdminGuard implements CanActivate {
  constructor(
    private readonly access: AccessTokenGuard,
    private readonly prisma: PrismaService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    await this.access.canActivate(context);
    const req = context.switchToHttp().getRequest<Request & { user: { role: string } }>();
    if (req.user.role !== 'admin') throw new ForbiddenException('Admins only');
    if (config.demo) await keepLockedOut(this.prisma);
    return true;
  }
}
