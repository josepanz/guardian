-- CreateEnum
CREATE TYPE "user_token_purpose" AS ENUM ('email_verification', 'password_reset');

-- AlterTable
-- public_id: el valor por defecto (nanoid) lo genera Prisma en el cliente; para filas existentes se
-- rellena en la base y recién después se exige NOT NULL (expand y contract).
ALTER TABLE "identity_source_rule" ADD COLUMN     "public_id" TEXT;
UPDATE "identity_source_rule" SET "public_id" = substr(md5(random()::text || "id"::text), 1, 21) WHERE "public_id" IS NULL;
ALTER TABLE "identity_source_rule" ALTER COLUMN "public_id" SET NOT NULL;

-- AlterTable
ALTER TABLE "role" ADD COLUMN     "privileged" BOOLEAN NOT NULL DEFAULT false;

-- AlterTable
ALTER TABLE "trusted_issuer" ADD COLUMN     "claim_mapping" JSONB NOT NULL DEFAULT '{}',
ADD COLUMN     "identity_source_id" UUID,
ADD COLUMN     "required_claims" JSONB NOT NULL DEFAULT '{}';

-- CreateTable
CREATE TABLE "user_token" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "purpose" "user_token_purpose" NOT NULL,
    "token_hash" TEXT NOT NULL,
    "master_key_version" INTEGER NOT NULL,
    "used_at" TIMESTAMPTZ(3),
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "user_token_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "login_ip_lock" (
    "key_hash" TEXT NOT NULL,
    "failures" INTEGER NOT NULL DEFAULT 0,
    "last_failure_at" TIMESTAMPTZ(3) NOT NULL,
    "locked_until" TIMESTAMPTZ(3),
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "login_ip_lock_pkey" PRIMARY KEY ("key_hash")
);

-- CreateTable
CREATE TABLE "sso_session" (
    "id" UUID NOT NULL,
    "public_id" TEXT NOT NULL,
    "tenant_id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "token_hash" TEXT NOT NULL,
    "master_key_version" INTEGER NOT NULL,
    "amr" TEXT[],
    "auth_time" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "last_seen_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "revoked_at" TIMESTAMPTZ(3),
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "sso_session_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "federation_transaction" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "identity_source_id" UUID NOT NULL,
    "state_hash" TEXT NOT NULL,
    "master_key_version" INTEGER NOT NULL,
    "secret_ciphertext" TEXT NOT NULL,
    "used_at" TIMESTAMPTZ(3),
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "federation_transaction_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "user_token_token_hash_key" ON "user_token"("token_hash");

-- CreateIndex
CREATE INDEX "user_token_tenant_id_idx" ON "user_token"("tenant_id");

-- CreateIndex
CREATE INDEX "user_token_user_id_purpose_idx" ON "user_token"("user_id", "purpose");

-- CreateIndex
CREATE INDEX "user_token_expires_at_idx" ON "user_token"("expires_at");

-- CreateIndex
CREATE INDEX "login_ip_lock_updated_at_idx" ON "login_ip_lock"("updated_at");

-- CreateIndex
CREATE UNIQUE INDEX "sso_session_public_id_key" ON "sso_session"("public_id");

-- CreateIndex
CREATE UNIQUE INDEX "sso_session_token_hash_key" ON "sso_session"("token_hash");

-- CreateIndex
CREATE INDEX "sso_session_tenant_id_idx" ON "sso_session"("tenant_id");

-- CreateIndex
CREATE INDEX "sso_session_user_id_idx" ON "sso_session"("user_id");

-- CreateIndex
CREATE INDEX "sso_session_expires_at_idx" ON "sso_session"("expires_at");

-- CreateIndex
CREATE UNIQUE INDEX "federation_transaction_state_hash_key" ON "federation_transaction"("state_hash");

-- CreateIndex
CREATE INDEX "federation_transaction_tenant_id_idx" ON "federation_transaction"("tenant_id");

-- CreateIndex
CREATE INDEX "federation_transaction_expires_at_idx" ON "federation_transaction"("expires_at");

-- CreateIndex
CREATE UNIQUE INDEX "identity_source_rule_public_id_key" ON "identity_source_rule"("public_id");

-- AddForeignKey
ALTER TABLE "user_token" ADD CONSTRAINT "user_token_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "sso_session" ADD CONSTRAINT "sso_session_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "federation_transaction" ADD CONSTRAINT "federation_transaction_identity_source_id_fkey" FOREIGN KEY ("identity_source_id") REFERENCES "identity_source"("id") ON DELETE CASCADE ON UPDATE CASCADE;

