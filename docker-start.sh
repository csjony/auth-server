#!/bin/sh
# Container start: database URL, migrations, the optional demo, then the server.
set -e
# Hosted demo: build DATABASE_URL from a Neon connection string and a database name.
if [ -z "$DATABASE_URL" ] && [ -n "$NEON_URL" ]; then
  DATABASE_URL=$(node -e 'const u = new URL(process.env.NEON_URL); u.pathname = "/" + (process.env.DEMO_DB || "auth"); u.searchParams.delete("channel_binding"); console.log(u.toString())')
  export DATABASE_URL
fi
npx prisma migrate deploy
if [ "$AUTH_DEMO" = "true" ]; then node dist/prisma/demo.js; fi
exec node dist/src/main.js
