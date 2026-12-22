import { hash } from '@node-rs/argon2';
import { PrismaClient } from '@prisma/client';
import { config } from '../src/config';
import { DEMO_CLIENT_ID, DEMO_CLIENT_PATH, DEMO_EMAIL, DEMO_PASSWORD } from '../src/demo';

/**
 * Sets up the public demo: the browser client at /demo/ and the demo user, with MFA off.
 * Runs at every start. Visitors' own accounts are removed after a week.
 */
async function main() {
  if (!config.demo) throw new Error('Refusing to load demo data: AUTH_DEMO is not true.');
  const prisma = new PrismaClient();
  const redirectUris = [`${config.issuer}${DEMO_CLIENT_PATH}`];
  await prisma.client.upsert({
    where: { id: DEMO_CLIENT_ID },
    update: { redirectUris },
    create: { id: DEMO_CLIENT_ID, name: 'Demo Web App', redirectUris },
  });
  const weekAgo = new Date(Date.now() - 7 * 24 * 3600 * 1000);
  await prisma.user.deleteMany({ where: { createdAt: { lt: weekAgo }, email: { not: DEMO_EMAIL } } });
  await prisma.user.deleteMany({ where: { email: DEMO_EMAIL } });
  await prisma.user.create({ data: { email: DEMO_EMAIL, passwordHash: await hash(DEMO_PASSWORD) } });
  await prisma.$disconnect();
  console.log(`Demo ready: client ${DEMO_CLIENT_ID} -> ${redirectUris[0]}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
