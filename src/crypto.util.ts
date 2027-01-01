import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { config } from './config';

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

/**
 * Authenticator secrets have to be read back, so they can't be hashed. With DATA_KEY set they are stored
 * encrypted (AES-256-GCM), bound to their user, so a copy of the database alone doesn't pass anyone's second step.
 */
export function seal(value: string, owner: string): string {
  if (!config.dataKey) return value;
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', dataKey(), iv).setAAD(Buffer.from(owner));
  const body = Buffer.concat([c.update(value, 'utf8'), c.final()]);
  return `v1.${Buffer.concat([iv, c.getAuthTag(), body]).toString('base64url')}`;
}

export function open(stored: string, owner: string): string {
  if (!stored.startsWith('v1.')) return stored; // saved before DATA_KEY was set
  const b = Buffer.from(stored.slice(3), 'base64url');
  const d = createDecipheriv('aes-256-gcm', dataKey(), b.subarray(0, 12)).setAAD(Buffer.from(owner)).setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
}

function dataKey(): Buffer {
  const key = Buffer.from(config.dataKey ?? '', 'base64');
  if (key.length !== 32) throw new Error('DATA_KEY must be 32 bytes in base64: openssl rand -base64 32');
  return key;
}
