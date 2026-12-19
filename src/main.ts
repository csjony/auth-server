import { createApp } from './app';
import { config } from './config';

async function main() {
  const app = await createApp();
  await app.listen(config.port);
  console.log(`auth-server listening on ${config.issuer}`);
}

void main();
