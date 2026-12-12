-- AlterTable
ALTER TABLE "mfa_factor" ADD COLUMN     "credential_id" TEXT,
ADD COLUMN     "public_key" TEXT,
ADD COLUMN     "sign_count" BIGINT,
ADD COLUMN     "transports" TEXT[];

-- AlterTable
ALTER TABLE "otp_challenge" ADD COLUMN     "factor_id" UUID;

-- AlterTable
ALTER TABLE "oauth_interaction" ADD COLUMN     "mfa_attempts" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "mfa_challenge" TEXT,
ADD COLUMN     "mfa_challenge_expires_at" TIMESTAMPTZ(3),
ADD COLUMN     "pending_amr" TEXT[],
ADD COLUMN     "pending_step_up" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "pending_user_id" UUID;

-- CreateIndex
CREATE UNIQUE INDEX "mfa_factor_credential_id_key" ON "mfa_factor"("credential_id");

