import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from '@nestjs/common';
import { Request } from 'express';
import { KeysService } from './keys.service';
import { UsersService } from './users.service';

/** Lets a request through only with a valid access token (not an ID token) for a real user. */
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
      if (!user) throw new Error('user gone');
      req.user = user;
      return true;
    } catch {
      throw new UnauthorizedException('Invalid or expired token');
    }
  }
}
