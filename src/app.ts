import { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { NestExpressApplication } from '@nestjs/platform-express';
import { join } from 'node:path';
import { AppModule } from './app.module';
import { config } from './config';
import { DEMO_CLIENT_PATH } from './demo';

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
  if (config.demo) {
    // The public demo's browser client, a plain page that signs in through this server.
    app.useStaticAssets(join(__dirname, '..', '..', 'public'));
    app.use((req: { method: string; path: string }, res: { redirect: (url: string) => void }, next: () => void) =>
      req.method === 'GET' && req.path === '/' ? res.redirect(DEMO_CLIENT_PATH) : next(),
    );
  }
  app.enableShutdownHooks();
  return app;
}
