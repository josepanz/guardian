-- CreateEnum
CREATE TYPE "webhook_endpoint_status" AS ENUM ('active', 'paused', 'disabled');

-- CreateTable
CREATE TABLE "webhook_endpoint" (
    "id" UUID NOT NULL,
    "public_id" TEXT NOT NULL,
    "tenant_id" UUID NOT NULL,
    "endpoint_id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "url" TEXT NOT NULL,
    "events" TEXT[],
    "status" "webhook_endpoint_status" NOT NULL DEFAULT 'active',
    "max_retries" INTEGER NOT NULL DEFAULT 5,
    "backoff_base_ms" INTEGER NOT NULL DEFAULT 500,
    "backoff_max_ms" INTEGER NOT NULL DEFAULT 30000,
    "last_status" INTEGER,
    "last_delivery_at" TIMESTAMPTZ(3),
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "webhook_endpoint_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "webhook_endpoint_public_id_key" ON "webhook_endpoint"("public_id");

-- CreateIndex
CREATE INDEX "webhook_endpoint_tenant_id_idx" ON "webhook_endpoint"("tenant_id");

-- CreateIndex
CREATE UNIQUE INDEX "webhook_endpoint_tenant_id_endpoint_id_key" ON "webhook_endpoint"("tenant_id", "endpoint_id");

-- AddForeignKey
ALTER TABLE "webhook_endpoint" ADD CONSTRAINT "webhook_endpoint_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenant"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

