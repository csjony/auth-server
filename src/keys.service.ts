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

/** Holds the token signing key and publishes its public half as a JWKS. */
@Injectable()
export class KeysService implements OnModuleInit {
  private readonly logger = new Logger(KeysService.name);
  private privateKey!: CryptoKey | KeyObject;
  private publicKey!: KeyObject;
  private publicJwk!: JWK;

  async onModuleInit() {
    if (config.signingKeyPem) {
      this.privateKey = await importPKCS8(config.signingKeyPem, ALG, { extractable: true });
    } else {
      this.logger.warn('SIGNING_KEY_PEM not set: using a temporary key. Tokens stop working on restart.');
      this.privateKey = (await generateKeyPair(ALG, { extractable: true })).privateKey;
    }
    const jwk = await exportJWK(this.privateKey);
    this.publicKey = createPublicKey({ key: { kty: 'RSA', n: jwk.n!, e: jwk.e! }, format: 'jwk' });
    const publicJwk: JWK = { kty: 'RSA', n: jwk.n, e: jwk.e };
    // The key id is the key's own thumbprint, so it changes when the key does.
    this.publicJwk = { ...publicJwk, kid: await calculateJwkThumbprint(publicJwk), alg: ALG, use: 'sig' };
  }

  jwks() {
    return { keys: [this.publicJwk] };
  }

  sign(payload: JWTPayload, audience: string, ttlSeconds: number): Promise<string> {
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
    const { payload } = await jwtVerify(token, this.publicKey, {
      issuer: config.issuer,
      algorithms: [ALG],
    });
    return payload;
  }
}
