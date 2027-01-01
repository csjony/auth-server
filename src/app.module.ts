import { Module } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { ThrottlerGuard, ThrottlerModule } from '@nestjs/throttler';
import { AccessTokenGuard, AdminGuard, FirstPartyGuard } from './access-token.guard';
import { AdminController } from './admin.controller';
import { AuditService } from './audit.service';
import { AccountController } from './account.controller';
import { KeysService } from './keys.service';
import { OidcController } from './oidc.controller';
import { PrismaService } from './prisma.service';
import { TokensService } from './tokens.service';
import { UsersService } from './users.service';

@Module({
  // A loose global limit; the sign-in, register and token routes have a tighter one.
  imports: [ThrottlerModule.forRoot([{ name: 'default', ttl: 60_000, limit: 300 }])],
  controllers: [OidcController, AccountController, AdminController],
  providers: [
    PrismaService,
    KeysService,
    TokensService,
    UsersService,
    AccessTokenGuard,
    FirstPartyGuard,
    AdminGuard,
    AuditService,
    { provide: APP_GUARD, useClass: ThrottlerGuard },
  ],
})
export class AppModule {}
