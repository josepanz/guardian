-- AlterTable
ALTER TABLE "api_client" ADD COLUMN     "secret_generation" INTEGER NOT NULL DEFAULT 0;

-- CreateTable
CREATE TABLE "credential_event" (
    "id" UUID NOT NULL,
    "seq" BIGSERIAL NOT NULL,
    "tenant_id" UUID NOT NULL,
    "type" TEXT NOT NULL,
    "client_id" TEXT NOT NULL,
    "kid" TEXT,
    "reason" TEXT NOT NULL DEFAULT '',
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "credential_event_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "credential_event_seq_key" ON "credential_event"("seq");

-- CreateIndex
CREATE INDEX "credential_event_tenant_id_seq_idx" ON "credential_event"("tenant_id", "seq");

-- CreateIndex
CREATE INDEX "credential_event_created_at_idx" ON "credential_event"("created_at");

