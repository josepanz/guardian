-- 1.13.0: observabilidad del captcha. Todo aditivo (columnas NULL o con default, índices nuevos).
ALTER TABLE "captcha_event" ADD COLUMN "cid" TEXT;
ALTER TABLE "captcha_event" ADD COLUMN "provider" TEXT;

CREATE INDEX "captcha_event_site_id_cid_idx" ON "captcha_event" ("site_id", "cid");
CREATE INDEX "captcha_event_site_id_outcome_ts_idx" ON "captcha_event" ("site_id", "outcome", "ts" DESC);

ALTER TABLE "captcha_metric_hourly" ADD COLUMN "verified" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "captcha_metric_hourly" ADD COLUMN "invalid" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "captcha_metric_hourly" ADD COLUMN "duplicate" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "captcha_metric_hourly" ADD COLUMN "expired" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "captcha_metric_hourly" ADD COLUMN "bypass" INTEGER NOT NULL DEFAULT 0;
