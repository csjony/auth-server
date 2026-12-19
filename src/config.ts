/** Settings from environment variables, read once at startup. */
export const config = {
  port: Number(process.env.PORT ?? 3000),
  // The public URL of this server. It's the `iss` claim in every token.
  issuer: (process.env.ISSUER ?? 'http://localhost:3000').replace(/\/$/, ''),
  // PKCS#8 PEM. If unset, a key is generated at startup (fine for local use only).
  signingKeyPem: process.env.SIGNING_KEY_PEM,
  accessTokenTtlSeconds: 10 * 60,
  idTokenTtlSeconds: 10 * 60,
  authCodeTtlSeconds: 60,
  refreshTokenTtlDays: 30,
  // Requests per minute per IP on sign-in, register and token endpoints.
  authRateLimit: Number(process.env.AUTH_RATE_LIMIT ?? 10),
};
