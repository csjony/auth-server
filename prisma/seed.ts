import { PrismaClient } from '@prisma/client';

// Registers the demo client used by examples/demo-client.mjs.
async function main() {
  const prisma = new PrismaClient();
  await prisma.client.upsert({
    where: { id: 'demo-app' },
    update: {},
    create: { id: 'demo-app', name: 'Demo App', redirectUris: ['http://localhost:4000/callback'] },
  });
  await prisma.$disconnect();
  console.log('Seeded client demo-app');
}

void main();
