import { BadRequestException, Body, Controller, Post, Req, UseGuards } from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import { User } from '@prisma/client';
import { Request } from 'express';
import { AccessTokenGuard } from './access-token.guard';
import { config } from './config';
import { UsersService } from './users.service';

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

@Controller('account')
export class AccountController {
  constructor(private readonly users: UsersService) {}

  @Post('register')
  @Throttle({ default: { limit: config.authRateLimit, ttl: 60_000 } })
  async register(@Body() body: { email?: unknown; password?: unknown }) {
    const { email, password } = body;
    if (typeof email !== 'string' || !EMAIL.test(email) || email.length > 254) {
      throw new BadRequestException('A valid email is required');
    }
    if (typeof password !== 'string' || password.length < 10 || password.length > 128) {
      throw new BadRequestException('Password must be 10 to 128 characters');
    }
    const user = await this.users.register(email, password);
    return { id: user.id, email: user.email };
  }

  /** Step 1 of MFA: returns an otpauth:// link to scan into an authenticator app. */
  @Post('mfa/setup')
  @UseGuards(AccessTokenGuard)
  setupMfa(@Req() req: Request & { user: User }) {
    return this.users.startTotpSetup(req.user);
  }

  /** Step 2: prove the app works by sending a current code. MFA is on from then on. */
  @Post('mfa/enable')
  @UseGuards(AccessTokenGuard)
  async enableMfa(@Req() req: Request & { user: User }, @Body('code') code?: string) {
    if (!code || !(await this.users.enableTotp(req.user, code))) {
      throw new BadRequestException('That code is not valid');
    }
    return { mfa: 'enabled' };
  }
}
