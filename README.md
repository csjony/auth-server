<div align="center">

# Auth server

**An OAuth 2.1 and OpenID Connect server in NestJS: PKCE, MFA with recovery codes, consent, token reuse detection, sessions and an admin console.**

<p><a href="https://csjony.github.io/auth-server/"><img alt="Demo: opens now" src="https://img.shields.io/badge/Demo-opens%20now-0f766e?style=for-the-badge"></a>
<a href="https://auth-server-demo.onrender.com/"><img alt="Live console: may take a minute to wake" src="https://img.shields.io/badge/Live%20console-may%20take%20a%20minute%20to%20wake-1e293b?style=for-the-badge"></a></p>

<p><a href="https://github.com/csjony/auth-server/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/csjony/auth-server/actions/workflows/ci.yml/badge.svg"></a>
<a href="https://github.com/csjony/auth-server/actions/workflows/pages.yml"><img alt="Demo site build" src="https://github.com/csjony/auth-server/actions/workflows/pages.yml/badge.svg"></a><br>
<img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-3178C6?style=flat-square&logo=typescript&logoColor=white">
<img alt="NestJS" src="https://img.shields.io/badge/NestJS-E0234E?style=flat-square&logo=nestjs&logoColor=white">
<img alt="Prisma" src="https://img.shields.io/badge/Prisma-2D3748?style=flat-square&logo=prisma&logoColor=white">
<img alt="PostgreSQL" src="https://img.shields.io/badge/PostgreSQL-4169E1?style=flat-square&logo=postgresql&logoColor=white">
<img alt="Docker" src="https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white">
<img alt="license MIT" src="https://img.shields.io/badge/license%20MIT-64748b?style=flat-square"></p>

</div>

> Portfolio project, built with AI-assisted engineering.

![Auth server walkthrough: the console, an account with two-step sign-in, a stolen token caught and the consent screen, each with its steps beside it](docs/walkthrough.gif)

The demo opens at once: the server's own code answers inside your browser, and a list beside the app says what each click did. The company in it is made up.

## For reviewers

**What it shows, in 30 seconds**

- Standards work: authorization code flow with PKCE (S256 only), RS256 ID tokens, discovery and a published JWKS.
- Refresh token rotation with reuse detection, as the OAuth Security BCP recommends: reusing a token revokes its whole sign-in.
- Account protection: a lockout that holds when thirty guesses arrive at once, TOTP codes that work only once, one-time recovery codes, and a security log.
- Tokens that fit their reader: an outside app's token says who someone is and can't touch the account or admin API, even when that someone is an admin.
- End-to-end tests that drive the real flows against PostgreSQL.

**Code worth reading**

| File | Why |
| --- | --- |
| [`src/tokens.service.ts`](src/tokens.service.ts) | Refresh token rotation and reuse detection |
| [`src/oidc.controller.ts`](src/oidc.controller.ts) | Authorize, token, userinfo and discovery endpoints |
| [`src/crypto.util.ts`](src/crypto.util.ts) | PKCE check, hashing and constant-time comparisons |
| [`src/keys.service.ts`](src/keys.service.ts) | The signing key and the JWKS it publishes |
| [`src/users.service.ts`](src/users.service.ts) | Lockout that counts a guess before checking it, and codes that work once |
| [`src/access-token.guard.ts`](src/access-token.guard.ts) | Who a token was made for, and whether its session is still alive |
| [`test/oidc.test.ts`](test/oidc.test.ts) | End-to-end tests of the OAuth and OIDC flows |

## Demo

**[Open the demo](https://csjony.github.io/auth-server/)**: it signs in to the admin console and shows each step of the sign-in as it happens. Then make an account in Notebook, turn on two-step codes (a phone on the page plays the authenticator), replay a stolen token, or connect Acme and see the consent screen.

There is no server behind that page. [`demo/build.mjs`](demo/build.mjs) bundles the controllers and services from `src/` into a service worker, which answers `/authorize`, `/token` and the admin API with real redirects, Argon2id hashes and RS256 tokens. PostgreSQL is replaced by [a small in-memory database](demo/memory.cjs), and CI runs the same end-to-end tests against both. [Another check](.github/scripts/walk.mjs) goes down every path on the page, on a desktop and a phone.

**[Open the hosted server](https://auth-server-demo.onrender.com/)**: the same thing with PostgreSQL; sign in as `demo@auth.example`, password `demo password 2026`. It sleeps when idle, so the first visit can take about a minute, and the data resets when it restarts.

[![The admin console, with the steps of the sign-in beside it](https://csjony.github.io/auth-server/shots/console.png)](https://csjony.github.io/auth-server/)

The demo has three apps, each a plain page that signs in through the server like any outside app would:

| App | Path | What to try |
| --- | --- | --- |
| **Admin console** | `/admin/` | Unlock Ben Carter's account, end someone's session, filter the security log for stolen tokens, register an app |
| **Notebook** (first-party) | `/demo/` | Create an account, turn on MFA with the QR code, save the recovery codes, sign in again with a code |
| **Acme Analytics** (third-party) | `/acme/` | See the consent screen, then take Acme's access back from Notebook's Account page |

## What it does

**Standards**
- **Authorization code flow with PKCE (S256)**, required for every client, as OAuth 2.1 says
- **OpenID Connect:** ID tokens with `nonce`, `auth_time`, `amr` and `sid`, discovery, JWKS and `/userinfo`
- **RS256-signed JWTs**, with the key id from the key's own thumbprint, and key rotation: the previous key stays published until its last tokens expire
- **Refresh token rotation with reuse detection:** each refresh token works once; an old one coming back ends the whole sign-in, and so does an authorization code that comes back with its verifier
- **Token revocation** (RFC 7009)

**Sign-in**
- A multi-step sign-in: password, then a TOTP code when MFA is on, then consent for third-party apps. Each step hands over a **signed 5-minute ticket bound to that exact request**, so the password is never sent twice and a ticket can't be reused for another app or redirect
- **MFA:** set up with a QR code, confirmed with a first code, plus **8 one-time recovery codes** stored only as SHA-256 hashes
- **Lockout:** five wrong passwords or codes in a row lock the account for 15 minutes, on top of per-IP rate limits
- The same message for a wrong email or a wrong password, and a dummy Argon2 check for unknown emails so timing doesn't tell
- **Consent:** first-party apps skip it; third-party apps ask once for their scopes. Denying sends the app `access_denied`

**Accounts and sessions**
- One **session** per sign-in per device (the refresh token family), with app, device, IP and MFA use
- People can see and end their own sessions, and take an app's access back, which also signs that app out. An ended session's access token stops at once
- A new password needs the old one and ends every other session; any sign-in ends after 90 days
- Disabled accounts can't sign in, and their access tokens stop working at once

**Admin console and API** (`/admin/api/*`, admin role required)
- Overview: sign-ins and failures per day, failure reasons, sign-ins by app, MFA adoption, locked and disabled accounts
- Users: search and filters; unlock, reset MFA, end all sessions, change role, disable or enable (never yourself)
- Sessions across everyone, with an End button
- Apps: register and edit clients; redirect URIs must be HTTPS (or `http://localhost`) without fragments
- **Security log** of 23 event types, from `sign_in.failure` with its reason to `token.reuse_detected` and every admin action, with IP and device

## Architecture

```mermaid
flowchart LR
  subgraph Apps["Apps (plain pages, PKCE)"]
    A[Admin console]
    N[Notebook]
    X[Acme Analytics]
  end
  subgraph Server["auth-server (NestJS)"]
    O[OIDC controller<br/>authorize · token · userinfo · revoke]
    AC[Account API]
    AD[Admin API<br/>AdminGuard]
    T[Tokens service<br/>codes · JWT · rotation · sessions]
    U[Users service<br/>Argon2id · TOTP · lockout]
    L[Audit service]
  end
  DB[(PostgreSQL<br/>Prisma)]
  A & N & X -- "1. /authorize" --> O
  O -- "2. code" --> A & N & X
  A & N & X -- "3. /token + verifier" --> O
  A --> AD
  N --> AC
  O --> T & U & L
  AC --> U & T
  AD --> T & U & L
  T & U & L --> DB
```

**A sign-in, step by step**

1. The app sends the person to `/authorize` with a `code_challenge`: the SHA-256 of a random `code_verifier` it keeps.
2. The server checks the client and redirect URI **before anything else**. If either is wrong it shows an error page and never redirects, so codes can't leak to an attacker's URL.
3. The password is checked (with lockout). With MFA on, the next page asks for a code; for a third-party app without consent, the next page asks for it. Each step carries a signed ticket bound to the request.
4. The server stores the hash of a single-use code that expires in 60 seconds, and redirects back with it.
5. The app calls `/token` with the code and its `code_verifier`. The code is marked used in one atomic update, so it works once even under parallel requests. A session starts, and the app gets a 10-minute access token, an ID token and a refresh token.

```
src/
  oidc.controller.ts      discovery, JWKS, the sign-in steps, token, userinfo, revoke
  account.controller.ts   register, profile, MFA, recovery codes, sessions, app access
  admin.controller.ts     the admin API
  tokens.service.ts       codes, JWTs, sessions, refresh rotation and reuse detection
  users.service.ts        Argon2id, lockout, TOTP, QR codes, recovery codes
  audit.service.ts        the security log (never blocks a sign-in if it fails)
  access-token.guard.ts   bearer token check, and the admin guard
  login-page.ts           sign-in, MFA, consent and error pages, every value escaped
prisma/schema.prisma      users, clients, codes, refresh tokens, sessions, consents, recovery codes, audit events
prisma/demo.ts            the made-up company for the public demo
public/                   start page, admin console, Notebook, Acme, and a shared OIDC client (shared/oidc.js)
test/oidc.test.ts         end-to-end tests
demo/                     the copy that runs in the browser: service worker, in-memory database, page
```

## Quick start

```bash
npm install                      # also runs prisma generate
cp .env.example .env             # set DATABASE_URL
npx prisma migrate deploy
npm run seed                     # registers the admin console, Notebook and the example client
npm run dev                      # http://localhost:3000
```

Create an account in Notebook at `http://localhost:3000/demo/`, then make it an admin and open `/admin/`:

```bash
ADMIN_EMAIL=you@example.com npm run seed
```

Or run the whole demo with Docker: `docker compose up --build`, then open `http://localhost:3000/`.

## Endpoints

| Method | Path | What it does |
| --- | --- | --- |
| GET | `/.well-known/openid-configuration` | Discovery document |
| GET | `/jwks.json` | Public signing key |
| GET | `/authorize` | Checks the client and redirect URI, then shows the sign-in page |
| POST | `/authorize`, `/authorize/mfa`, `/authorize/consent` | The sign-in steps; the last one redirects back with a code |
| POST | `/token` | `authorization_code` (with `code_verifier`) or `refresh_token` |
| GET | `/userinfo` | The signed-in person, with a bearer access token: the email and name only if those scopes were agreed to |
| POST | `/revoke` | Signs out: revokes the refresh token's whole session |
| POST | `/account/register` | Creates an account |
| POST | `/account/password` | A new password; needs the current one |
| GET | `/account/me` | Profile, MFA state, sessions and app access |
| POST | `/account/mfa/setup`, `/mfa/enable`, `/mfa/disable` | MFA with a QR code; enabling returns recovery codes |
| POST | `/account/recovery-codes` | New recovery codes (needs a current code) |
| DELETE | `/account/sessions/:id`, `/account/consents/:clientId` | End a session, take an app's access back |
| GET | `/admin/api/overview`, `users`, `sessions`, `clients`, `events` | The admin API (admins only) |
| GET | `/health` | Health check |

## Security decisions

- Codes, refresh tokens and recovery codes are stored as SHA-256 hashes, so a database leak gives no usable tokens.
- Token checks pin the algorithm and check issuer, expiry and session. Access tokens carry `token_use: access`, so an ID token can't be used in its place, and step tickets carry their own audience.
- Only first-party apps get a token whose audience includes this server, and the account and admin APIs accept no other. Without that, an outside app an admin signs in to could run the admin API.
- A guess is counted before it's checked, so parallel guesses can't slip past the lockout, and a right password doesn't clear the count until the second step is done too.
- Authenticator secrets are encrypted in the database (AES-256-GCM, bound to their user) when `DATA_KEY` is set.
- `/token`, `/userinfo`, `/revoke` and the discovery documents allow any origin, because browser apps on other sites need them and they use no cookies. The account and admin APIs don't.
- Lockout counts failures per account, rate limits count requests per IP, and both show up in the security log. The public demo's shared admin account is exempt from lockout and can't turn on MFA, so one visitor can't lock out the rest.
- Disabling an account ends its sessions at once, and every API call checks the account is still active.
- An admin can't disable themselves or change their own role; built-in apps can't be deleted.
- Pages are sent with `Cache-Control: no-store`, can't be framed (`X-Frame-Options: DENY`), and send no referrer.
- Demo data uses `.example` domains and IP addresses from the ranges reserved for documentation.

## Tests

```bash
createdb auth_test
DATABASE_URL=postgresql://postgres@localhost:5432/auth_test npx prisma migrate deploy
DATABASE_URL=postgresql://postgres@localhost:5432/auth_test npm test
npm run test:memory              # the same tests, no database needed
```

33 end-to-end tests: discovery and JWKS (no private key published), the PKCE flow with ID token checks, unregistered redirect URIs, S256 only, wrong verifiers, single-use codes, equal answers for wrong password and unknown email, ID tokens refused as access tokens, refresh rotation and reuse detection, revocation, MFA with a code, one-time recovery codes, tickets refused for another request, lockout after five wrong passwords or codes and under thirty parallel guesses, codes that work once, an outside app's token refused by the admin API, key rotation, a used code ending its session, password change, consent asked once and `access_denied` on cancel, taking access back, ending a session from another device, admin-only API, disabling an account, and safe redirect URIs for new apps. CI runs them against PostgreSQL and against the demo's in-memory database, and builds the Docker image; the Demo site workflow goes through the published page and takes the pictures.

## What I'd add next

- Confidential clients with `client_secret_basic` or `private_key_jwt`
- Passkeys (WebAuthn) as a second factor
- Email verification and password reset. Until then, registering tells whether an email has an account
- A single sign-on cookie, so the second app skips the password
