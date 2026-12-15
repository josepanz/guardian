-- Oleada 15b: log de eventos del captcha y dimensiones (navegador, SO, acción, hostname) en las
-- métricas horarias. Revisado a mano. Compatible hacia atrás: tabla nueva y columnas con default.

CREATE TABLE "captcha_event" (
  "id"          UUID           NOT NULL,
  "site_id"     UUID           NOT NULL,
  "ts"          TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "outcome"     TEXT           NOT NULL,
  "kind"        TEXT,
  "level"       INTEGER,
  "action"      TEXT           NOT NULL,
  "hostname"    TEXT           NOT NULL,
  "ip_h"        TEXT           NOT NULL,
  "browser"     TEXT           NOT NULL DEFAULT 'other',
  "os"          TEXT           NOT NULL DEFAULT 'other',
  "interaction" TEXT,
  "interacted"  BOOLEAN,
  "solve_ms"    INTEGER,
  "score"       INTEGER,
  "error_code"  TEXT,
  CONSTRAINT "captcha_event_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "captcha_event_site_id_fkey" FOREIGN KEY ("site_id") REFERENCES "captcha_site" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "captcha_event_site_id_ts_idx" ON "captcha_event" ("site_id", "ts" DESC);
CREATE INDEX "captcha_event_site_id_ip_h_idx" ON "captcha_event" ("site_id", "ip_h");
CREATE INDEX "captcha_event_ts_idx" ON "captcha_event" ("ts");

ALTER TABLE "captcha_metric_hourly"
  ADD COLUMN "browser"   TEXT    NOT NULL DEFAULT 'other',
  ADD COLUMN "os"        TEXT    NOT NULL DEFAULT 'other',
  ADD COLUMN "action"    TEXT    NOT NULL DEFAULT 'default',
  ADD COLUMN "hostname"  TEXT    NOT NULL DEFAULT '',
  ADD COLUMN "escalated" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "captcha_metric_hourly" DROP CONSTRAINT "captcha_metric_hourly_pkey";
ALTER TABLE "captcha_metric_hourly"
  ADD CONSTRAINT "captcha_metric_hourly_pkey" PRIMARY KEY ("site_id", "bucket", "browser", "os", "action", "hostname");
