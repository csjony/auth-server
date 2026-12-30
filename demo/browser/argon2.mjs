// Argon2id with the settings @node-rs/argon2 uses by default, so hashes look the same as the server's.
import { argon2id, argon2Verify } from 'hash-wasm';
export const hash = (password) => argon2id({ password, salt: crypto.getRandomValues(new Uint8Array(16)), iterations: 2, memorySize: 19456, parallelism: 1, hashLength: 32, outputType: 'encoded' });
export const verify = (encoded, password) => argon2Verify({ password, hash: encoded });
