-- Oleada 16b: métricas del captcha por proveedor que actuó y por nivel, e IP/User-Agent en claro
-- OPCIONALES en los eventos. Revisado a mano. Compatible hacia atrás: columnas con default o nulas
-- (las filas existentes quedan en `other` / NULL) y la clave primaria se amplía con las dos
-- dimensiones nuevas (cardinalidad acotada: 4 proveedores x 7 niveles + `other`).

ALTER TABLE "captcha_metric_hourly"
  ADD COLUMN "provider" TEXT NOT NULL DEFAULT 'other',
  ADD COLUMN "level"    TEXT NOT NULL DEFAULT 'other';
ALTER TABLE "captcha_metric_hourly" DROP CONSTRAINT "captcha_metric_hourly_pkey";
ALTER TABLE "captcha_metric_hourly"
  ADD CONSTRAINT "captcha_metric_hourly_pkey"
  PRIMARY KEY ("site_id", "bucket", "browser", "os", "action", "hostname", "provider", "level");

ALTER TABLE "captcha_event"
  ADD COLUMN "ip"         TEXT,
  ADD COLUMN "user_agent" TEXT;
CREATE INDEX "captcha_event_site_id_ip_idx" ON "captcha_event" ("site_id", "ip");
