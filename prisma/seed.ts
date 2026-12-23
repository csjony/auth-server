import { PrismaClient } from '@prisma/client';
import { config } from '../src/config';
import { ADMIN_CLIENT_ID, ADMIN_CLIENT_PATH, DEMO_CLIENT_ID, DEMO_CLIENT_PATH } from '../src/demo';

/**
 * Registers the built-in apps for local use: the admin console, Notebook, and the client
 * used by examples/demo-client.mjs. With ADMIN_EMAIL set, that registered user becomes an admin.
 */
async function main() {
  const prisma = new PrismaClient();
  const clients = [
    { id: 'demo-app', name: 'Demo App', redirectUris: ['http://localhost:4000/callback'], firstParty: true },
    { id: ADMIN_CLIENT_ID, name: 'Admin console', redirectUris: [`${config.issuer}${ADMIN_CLIENT_PATH}`], firstParty: true },
    { id: DEMO_CLIENT_ID, name: 'Notebook', redirectUris: [`${config.issuer}${DEMO_CLIENT_PATH}`], firstParty: true },
  ];
  for (const c of clients) await prisma.client.upsert({ where: { id: c.id }, update: { redirectUris: c.redirectUris }, create: c });
  console.log(`Registered ${clients.map((c) => c.id).join(', ')}`);
  const email = process.env.ADMIN_EMAIL?.trim().toLowerCase();
  if (email) {
    const { count } = await prisma.user.updateMany({ where: { email }, data: { role: 'admin' } });
    console.log(count ? `${email} is now an admin` : `No user ${email}; register first, then run this again`);
  }
  await prisma.$disconnect();
}

void main();
