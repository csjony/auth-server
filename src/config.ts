/** Settings from environment variables, read once at startup. */
const port = Number(process.env.PORT ?? 3000);
// Render sets RENDER_EXTERNAL_HOSTNAME to the service's public host name.
const hosted = process.env.RENDER_EXTERNAL_HOSTNAME ? `https://${process.env.RENDER_EXTERNAL_HOSTNAME}` : undefined;

export const config = {
  port,
  // The public URL of this server. It's the `iss` claim in every token.
  issuer: (process.env.ISSUER ?? hosted ?? `http://localhost:${port}`).replace(/\/$/, ''),
  // The public demo: a demo user, a browser client at /demo/, and a hint on the sign-in page.
  demo: process.env.AUTH_DEMO === 'true',
  // Behind a hosting proxy, rate limits must key on the visitor's address, not the proxy's.
  trustProxy: Boolean(hosted) || process.env.TRUST_PROXY === 'true',
  // PKCS#8 PEM. If unset, a key is generated at startup (fine for local use only).
  signingKeyPem: process.env.SIGNING_KEY_PEM,
  // After a rotation: the key or keys before it, still published and accepted until their last tokens expire.
  previousKeysPem: process.env.SIGNING_KEY_PEM_PREVIOUS,
  // 32 random bytes in base64. Encrypts authenticator secrets in the database.
  dataKey: process.env.DATA_KEY,
  accessTokenTtlSeconds: 10 * 60,
  idTokenTtlSeconds: 10 * 60,
  authCodeTtlSeconds: 60,
  refreshTokenTtlDays: 30,
  // However often it's refreshed, a sign-in ends after this.
  sessionMaxDays: 90,
  // Requests per minute per IP on sign-in, register and token endpoints.
  authRateLimit: Number(process.env.AUTH_RATE_LIMIT ?? 10),
};
