import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import {
  calculateJwkThumbprint,
  exportJWK,
  generateKeyPair,
  importPKCS8,
  JWK,
  JWTPayload,
  jwtVerify,
  SignJWT,
} from 'jose';
import { createPublicKey, KeyObject } from 'node:crypto';
import { config } from './config';

const ALG = 'RS256';

/**
 * Holds the token signing key and publishes its public half as a JWKS. To change keys, make the new one
 * SIGNING_KEY_PEM and move the old one to SIGNING_KEY_PEM_PREVIOUS: new tokens use the new key at once,
 * tokens already out keep working, and the old key can go once the longest-lived of them has expired.
 */
@Injectable()
export class KeysService implements OnModuleInit {
  private readonly logger = new Logger(KeysService.name);
  private privateKey!: CryptoKey | KeyObject;
  private publicJwk!: JWK;
  private readonly accepted = new Map<string, { jwk: JWK; key: KeyObject }>();

  async onModuleInit() {
    if (config.signingKeyPem) {
      this.privateKey = await importPKCS8(config.signingKeyPem, ALG, { extractable: true });
    } else {
      this.logger.warn('SIGNING_KEY_PEM not set: using a temporary key. Tokens stop working on restart.');
      this.privateKey = (await generateKeyPair(ALG, { extractable: true })).privateKey;
    }
    this.publicJwk = await this.accept(await exportJWK(this.privateKey));
    for (const pem of config.previousKeysPem?.match(/-----BEGIN [^-]+-----[^-]+-----END [^-]+-----/g) ?? []) {
      await this.accept(createPublicKey(pem).export({ format: 'jwk' }) as JWK); // takes a public or a private key
    }
  }

  private async accept({ n, e }: JWK): Promise<JWK> {
    const bare = { kty: 'RSA', n: n!, e: e! };
    // The key id is the key's own thumbprint, so it changes when the key does.
    const jwk: JWK = { ...bare, kid: await calculateJwkThumbprint(bare), alg: ALG, use: 'sig' };
    this.accepted.set(jwk.kid!, { jwk, key: createPublicKey({ key: bare, format: 'jwk' }) });
    return jwk;
  }

  jwks() {
    return { keys: [...this.accepted.values()].map((k) => k.jwk) };
  }

  sign(payload: JWTPayload, audience: string | string[], ttlSeconds: number): Promise<string> {
    return new SignJWT(payload)
      .setProtectedHeader({ alg: ALG, kid: this.publicJwk.kid, typ: 'JWT' })
      .setIssuer(config.issuer)
      .setAudience(audience)
      .setIssuedAt()
      .setExpirationTime(`${ttlSeconds}s`)
      .sign(this.privateKey);
  }

  /** Verifies signature, issuer, expiry and algorithm (pinned, never taken from the token). */
  async verify(token: string): Promise<JWTPayload> {
    const key = ({ kid }: { kid?: string }) => {
      const found = this.accepted.get(kid ?? '');
      if (!found) throw new Error('unknown signing key');
      return found.key;
    };
    const { payload } = await jwtVerify(token, key, { issuer: config.issuer, algorithms: [ALG] });
    return payload;
  }
}
