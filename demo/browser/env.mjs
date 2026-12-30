// What the server reads from its environment, for this copy. Loaded before any of the server's code.
import { Buffer } from 'buffer';
globalThis.Buffer = Buffer;
globalThis.process = { env: { AUTH_DEMO: 'true', ISSUER: self.registration.scope.replace(/\/$/, '') }, exit: () => {}, cwd: () => '/' };
