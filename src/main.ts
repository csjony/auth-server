import { createApp } from './app';
import { config } from './config';
import { TokensService } from './tokens.service';

async function main() {
  const app = await createApp();
  const tokens = app.get(TokensService);
  setInterval(() => void tokens.cleanUp().catch((e) => console.error('clean-up failed:', e)), 60 * 60_000).unref();
  if (!config.dataKey) console.warn('DATA_KEY not set: authenticator secrets are stored unencrypted.');
  await app.listen(config.port);
  console.log(`auth-server listening on ${config.issuer}`);
}

void main();
