-- AlterTable
ALTER TABLE "captcha_site" ADD COLUMN     "gateway_secret" TEXT,
ADD COLUMN     "previous_site_key" TEXT,
ADD COLUMN     "site_key_grace_until" TIMESTAMPTZ(3);

-- CreateIndex
CREATE UNIQUE INDEX "captcha_site_previous_site_key_key" ON "captcha_site"("previous_site_key");

