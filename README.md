# auth-server

An **OAuth 2.0 and OpenID Connect** sign-in server built with **NestJS**, **Prisma** and **PostgreSQL**. Apps send users here to sign in and get back signed tokens they can verify on their own.

> Portfolio project, built with AI-assisted engineering. I designed it, reviewed every file and can walk through any part of it.

## Demo

**[Open the live app](https://auth-server-demo.onrender.com/demo/)**: runs on a free server that sleeps when idle, so the first visit can take about a minute. The data is made up and resets when it restarts.

**[See it working](https://csjony.github.io/auth-server/)**: screenshots taken by CI from the running server.

![Signed in, with the ID token verified in the browser](https://csjony.github.io/auth-server/shots/signed-in.png)

With `AUTH_DEMO=true` the server also serves **Notebook** at `/demo/`: a plain-JavaScript app that signs in through the server with the authorization code flow and PKCE, verifies the ID token's RS256 signature against the JWKS with Web Crypto, and shows refresh token rotation and reuse detection. The demo user and client are set up at every start (`prisma/demo.ts`), and the sign-in page shows the demo account. For hosting, the container also accepts a Neon connection string (`NEON_URL`) plus a database name (`DEMO_DB`), and uses the host's public URL as the issuer.

## What it shows

- **Authorization code flow with PKCE (S256)**, required for every client, as OAuth 2.1 recommends
- **OpenID Connect:** ID tokens with `nonce`, `auth_time` and `amr`, a discovery document, a JWKS endpoint and `/userinfo`
- **RS256-signed JWTs**, with a key id derived from the key's own thumbprint
- **Refresh token rotation with reuse detection:** each refresh token works once, and if an old one comes back, the whole sign-in is revoked
- **MFA with authenticator apps (TOTP):** set up with an `otpauth://` link, confirmed with a first code, then required at every sign-in
- **Argon2id password hashing**, the same error for a wrong email or a wrong password, and rate limits on sign-in, registration and token requests
- **Token revocation** (RFC 7009)
- **A sample client app** that signs in through the server and verifies the ID token
- End-to-end tests against a real PostgreSQL database, Docker and CI

## Quick start

```bash
npm install                      # also runs prisma generate
cp .env.example .env             # set DATABASE_URL
npx prisma migrate deploy
npm run seed                     # registers the demo client
npm run dev                      # http://localhost:3000
```

Or with Docker: `docker compose up --build`, then `docker compose exec api node dist/prisma/seed.js`.

### Try the full sign-in flow

```bash
# 1. Create a user
curl -X POST localhost:3000/account/register -H 'content-type: application/json' \
  -d '{"email":"demo@example.com","password":"a long demo password"}'

# 2. Start the demo client, then open http://localhost:4000 in a browser
node examples/demo-client.mjs
```

The demo client sends you to the sign-in page. After you sign in, it exchanges the code for tokens, verifies the ID token against the JWKS and shows its claims.

## Endpoints

| Method | Path | What it does |
| --- | --- | --- |
| GET | `/.well-known/openid-configuration` | Discovery document |
| GET | `/jwks.json` | Public signing key |
| GET | `/authorize` | Checks the client and redirect URI, then shows the sign-in form |
| POST | `/authorize` | Checks password (and MFA code), then redirects back with a code |
| POST | `/token` | `authorization_code` (with `code_verifier`) or `refresh_token` grant |
| GET | `/userinfo` | The signed-in user, with a bearer access token |
| POST | `/revoke` | Revokes a refresh token and the rest of its sign-in |
| POST | `/account/register` | Creates a user |
| POST | `/account/mfa/setup` | Returns an authenticator link (needs an access token) |
| POST | `/account/mfa/enable` | Turns MFA on with a first valid code |

## How it works

```
src/
  oidc.controller.ts      discovery, JWKS, authorize, token, userinfo, revoke
  account.controller.ts   registration and MFA setup
  tokens.service.ts       codes, JWTs, refresh rotation and reuse detection
  users.service.ts        Argon2id passwords and TOTP
  keys.service.ts         signing key, JWKS, JWT sign and verify (jose)
  access-token.guard.ts   bearer token check for protected routes
  login-page.ts           the sign-in form, with every value HTML-escaped
prisma/schema.prisma      users, clients, authorization codes, refresh tokens
test/oidc.test.ts         end-to-end tests (node:test + supertest)
examples/demo-client.mjs  a client app that signs in through the server
public/demo/              Notebook, the browser client for the public demo
prisma/demo.ts            sets up the demo user and client
```

**A sign-in, step by step:**

1. The app sends the user to `/authorize` with a `code_challenge`, the SHA-256 of a random `code_verifier` it keeps to itself.
2. The server checks the client and the redirect URI **before anything else**. If either is wrong, it shows an error page and never redirects, so codes can't leak to an attacker's URL.
3. The user signs in. The server stores a hash of a single-use code that expires in 60 seconds, and redirects back with the code and the app's `state`.
4. The app calls `/token` with the code and the original `code_verifier`. The server checks the client, the redirect URI, the expiry and the PKCE hash, and marks the code used in one atomic update, so a code works once even under parallel requests.
5. The app gets a 10-minute access token, an ID token and a refresh token.

**Refresh rotation:** all refresh tokens from one sign-in share a family id. Using a token marks it used and issues a new one. If an already-used token comes back, it was probably stolen, so the whole family is revoked: the attacker and the real user both have to sign in again.

### Security decisions

- Codes and refresh tokens are stored as SHA-256 hashes, so a database leak gives no usable tokens.
- Token verification pins the algorithm and checks issuer and expiry. Access tokens carry `token_use: access`, so an ID token can't be used in its place.
- Unknown emails are checked against a dummy Argon2 hash, so response time doesn't reveal which emails exist.
- Token responses are sent with `Cache-Control: no-store`, the sign-in page can't be framed (`X-Frame-Options: DENY`), and Express's `X-Powered-By` header is off.
- The signing key comes from `SIGNING_KEY_PEM`. Without it, a temporary key is generated and a warning is logged.

## Tests

```bash
createdb auth_test
DATABASE_URL=postgresql://postgres@localhost:5432/auth_test npx prisma migrate deploy
DATABASE_URL=postgresql://postgres@localhost:5432/auth_test npm test
```

The tests cover: discovery and JWKS (no private key published), the full PKCE flow with ID token verification, refusing unregistered redirect URIs, requiring S256, wrong verifiers, single-use codes, equal answers for wrong password and unknown email, refusing an ID token as an access token, refresh rotation and reuse detection, revocation, and MFA setup and enforcement. CI runs them against a PostgreSQL service container and builds the Docker image.

## What I'd add next

- Confidential clients with `client_secret_basic` or `private_key_jwt`
- Consent screen and per-client scopes
- CSRF token on the sign-in form, and account lockout after repeated failures
- Signing key rotation with two keys published during the overlap
- Passkeys (WebAuthn) as a second factor
- Email verification and password reset
