-- CreateEnum
CREATE TYPE "interaction_status" AS ENUM ('pending', 'authenticated', 'completed');

-- AlterTable
ALTER TABLE "client" ADD COLUMN     "cookie_session" BOOLEAN NOT NULL DEFAULT false;

-- AlterTable
ALTER TABLE "refresh_token" ADD COLUMN     "audience" TEXT,
ADD COLUMN     "dpop_jkt" TEXT,
ADD COLUMN     "scope" TEXT NOT NULL DEFAULT '';

-- AlterTable
ALTER TABLE "authorization_code" ADD COLUMN     "audience" TEXT,
ADD COLUMN     "dpop_jkt" TEXT;

-- CreateTable
CREATE TABLE "oauth_interaction" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "client_id" UUID NOT NULL,
    "id_hash" TEXT NOT NULL,
    "params" JSONB NOT NULL,
    "status" "interaction_status" NOT NULL DEFAULT 'pending',
    "user_id" UUID,
    "session_id" UUID,
    "consented" BOOLEAN NOT NULL DEFAULT false,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "oauth_interaction_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "par_request" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "client_id" UUID NOT NULL,
    "request_uri_hash" TEXT NOT NULL,
    "params" JSONB NOT NULL,
    "used_at" TIMESTAMPTZ(3),
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "par_request_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "jti_record" (
    "scope" TEXT NOT NULL,
    "jti" TEXT NOT NULL,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "jti_record_pkey" PRIMARY KEY ("scope","jti")
);

-- CreateTable
CREATE TABLE "revoked_token" (
    "jti" TEXT NOT NULL,
    "tenant_id" UUID NOT NULL,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "revoked_token_pkey" PRIMARY KEY ("jti")
);

-- CreateTable
CREATE TABLE "trusted_issuer" (
    "id" UUID NOT NULL,
    "public_id" TEXT NOT NULL,
    "tenant_id" UUID NOT NULL,
    "issuer" TEXT NOT NULL,
    "jwks" JSONB NOT NULL,
    "allowed_algs" TEXT[],
    "allowed_audiences" TEXT[],
    "allowed_client_ids" TEXT[],
    "subject_claim" TEXT NOT NULL DEFAULT 'sub',
    "status" "credential_status" NOT NULL DEFAULT 'active',
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "trusted_issuer_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "oauth_interaction_id_hash_key" ON "oauth_interaction"("id_hash");

-- CreateIndex
CREATE INDEX "oauth_interaction_tenant_id_idx" ON "oauth_interaction"("tenant_id");

-- CreateIndex
CREATE INDEX "oauth_interaction_expires_at_idx" ON "oauth_interaction"("expires_at");

-- CreateIndex
CREATE UNIQUE INDEX "par_request_request_uri_hash_key" ON "par_request"("request_uri_hash");

-- CreateIndex
CREATE INDEX "par_request_tenant_id_idx" ON "par_request"("tenant_id");

-- CreateIndex
CREATE INDEX "par_request_expires_at_idx" ON "par_request"("expires_at");

-- CreateIndex
CREATE INDEX "jti_record_expires_at_idx" ON "jti_record"("expires_at");

-- CreateIndex
CREATE INDEX "revoked_token_expires_at_idx" ON "revoked_token"("expires_at");

-- CreateIndex
CREATE UNIQUE INDEX "trusted_issuer_public_id_key" ON "trusted_issuer"("public_id");

-- CreateIndex
CREATE INDEX "trusted_issuer_tenant_id_idx" ON "trusted_issuer"("tenant_id");

-- CreateIndex
CREATE UNIQUE INDEX "trusted_issuer_tenant_id_issuer_key" ON "trusted_issuer"("tenant_id", "issuer");

-- AddForeignKey
ALTER TABLE "oauth_interaction" ADD CONSTRAINT "oauth_interaction_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "client"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "par_request" ADD CONSTRAINT "par_request_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "client"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "trusted_issuer" ADD CONSTRAINT "trusted_issuer_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenant"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

