import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

/** A random, URL-safe token: 32 bytes = 256 bits of entropy. */
export function randomToken(): string {
  return randomBytes(32).toString('base64url');
}

/** Codes and refresh tokens are stored hashed, so a database leak doesn't leak usable tokens. */
export function sha256(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

/** PKCE S256 check: BASE64URL(SHA256(code_verifier)) must equal code_challenge. */
export function pkceMatches(verifier: string, challenge: string): boolean {
  if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(verifier)) return false; // RFC 7636 §4.1
  const computed = Buffer.from(createHash('sha256').update(verifier).digest('base64url'));
  const expected = Buffer.from(challenge);
  return computed.length === expected.length && timingSafeEqual(computed, expected);
}
