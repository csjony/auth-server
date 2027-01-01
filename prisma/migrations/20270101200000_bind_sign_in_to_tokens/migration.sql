-- The time step of the last authenticator code used, so a code that was watched can't be used again.
ALTER TABLE "User" ADD COLUMN "totpLastStep" INTEGER;

-- How and when the person signed in travels with the code, and the session the code started is noted,
-- so a code that comes back can end it.
ALTER TABLE "AuthorizationCode" ADD COLUMN "amr" TEXT[] NOT NULL DEFAULT ARRAY['pwd']::TEXT[],
ADD COLUMN "authTime" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
ADD COLUMN "sessionId" TEXT;

-- Expired codes and tokens are deleted on a timer.
CREATE INDEX "AuthorizationCode_expiresAt_idx" ON "AuthorizationCode"("expiresAt");
CREATE INDEX "RefreshToken_expiresAt_idx" ON "RefreshToken"("expiresAt");
