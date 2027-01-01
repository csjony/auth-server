import { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { NestExpressApplication } from '@nestjs/platform-express';
import type { NextFunction, Request, Response } from 'express';
import { join } from 'node:path';
import { AppModule } from './app.module';
import { config } from './config';

/** Builds the app with its middleware. Shared by main.ts and the tests. */
export async function createApp(): Promise<INestApplication> {
  const app = await NestFactory.create<NestExpressApplication>(AppModule, { logger: ['error', 'warn', 'log'] });
  app.disable('x-powered-by');
  if (config.trustProxy) app.set('trust proxy', 1);
  app.use((_req: unknown, res: { setHeader: (k: string, v: string) => void }, next: () => void) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY'); // stops the sign-in page being framed (clickjacking)
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });
  // A browser app on another site calls these from its own origin. They carry no cookies, only what is in
  // the request, so any origin may ask. The account and admin APIs stay same-origin.
  app.use(['/token', '/revoke', '/userinfo', '/jwks.json', '/.well-known/openid-configuration'], (req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    if (req.method !== 'OPTIONS') return next();
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST');
    res.setHeader('Access-Control-Allow-Headers', 'authorization, content-type');
    res.setHeader('Access-Control-Max-Age', '86400');
    res.status(204).end();
  });
  // The admin console, the start page and the sample apps: plain pages that sign in
  // through this server like any other client.
  app.useStaticAssets(join(__dirname, '..', '..', 'public'));
  app.enableShutdownHooks();
  return app;
}
