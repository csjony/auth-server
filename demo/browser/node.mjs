// The parts of node:crypto the server uses, from the browser's own crypto and noble's SHA-256.
import { sha256 } from '@noble/hashes/sha2.js';
import { Buffer } from 'buffer';

export const randomUUID = () => crypto.randomUUID();
const url = (b) => b.toString('base64').replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
const text = (bytes) => { const b = Buffer.from(bytes); const plain = b.toString.bind(b); b.toString = (enc) => (enc === 'base64url' ? url({ toString: plain }) : plain(enc)); return b; };
export const randomBytes = (n) => text(crypto.getRandomValues(new Uint8Array(n)));
export function createHash() {
  const h = sha256.create();
  return { update(v) { h.update(typeof v === 'string' ? new TextEncoder().encode(v) : v); return this; }, digest: (enc) => text(h.digest()).toString(enc) };
}
export function timingSafeEqual(a, b) { let d = a.length ^ b.length; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }
// Only used with a DATA_KEY or a previous signing key, which the browser's copy has neither of.
const none = () => { throw new Error('not in the browser'); };
export const createCipheriv = none, createDecipheriv = none;
// jose takes a public JWK as it is.
export const createPublicKey = ({ key }) => ({ ...key, alg: 'RS256' });
