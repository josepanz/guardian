-- Oleada 14b: ajustes de plataforma (revisado a mano; no lo genera `migrate diff`).
-- Compatible hacia atrás: tabla nueva. Lleva las columnas estándar de auditoría de datos y el
-- trigger `fn_guardian_data_audit` (la migración termina con la re-sincronización).

CREATE TABLE "platform_setting" (
  "id"               UUID           NOT NULL,
  "key"              TEXT           NOT NULL,
  "value"            JSONB          NOT NULL,
  "created_at"       TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at"       TIMESTAMPTZ(3) NOT NULL,
  "created_by"       TEXT,
  "last_changed_at"  TIMESTAMPTZ(3),
  "last_changed_by"  TEXT,
  "changed_reason"   TEXT,
  "aud_version"      INTEGER        NOT NULL DEFAULT 1,
  "checksum"         TEXT,
  "change_signature" TEXT,
  CONSTRAINT "platform_setting_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "platform_setting_key_key" ON "platform_setting" ("key");

SELECT fn_guardian_data_audit_sync();
