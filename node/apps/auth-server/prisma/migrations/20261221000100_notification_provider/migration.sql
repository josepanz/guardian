-- Oleada 14b: proveedores de notificación en base (revisado a mano; no lo genera `migrate diff`).
-- Compatible hacia atrás: tabla nueva, sin tocar el comportamiento por variables de entorno.
-- `secret_block` es un bloque GKB-1: el trigger de auditoría de datos lo excluye por la convención
-- `*_block`, así que nunca llega a old_data/new_data.

CREATE TABLE "notification_provider" (
  "id"               UUID                  NOT NULL,
  "public_id"        TEXT                  NOT NULL,
  "channel"          "notification_channel" NOT NULL,
  "type"             TEXT                  NOT NULL,
  "name"             TEXT                  NOT NULL,
  "priority"         INTEGER               NOT NULL DEFAULT 100,
  "status"           "config_status"       NOT NULL DEFAULT 'active',
  "settings"         JSONB                 NOT NULL DEFAULT '{}',
  "secret_block"     TEXT,
  "deleted_at"       TIMESTAMPTZ(3),
  "created_at"       TIMESTAMPTZ(3)        NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at"       TIMESTAMPTZ(3)        NOT NULL,
  "created_by"       TEXT,
  "last_changed_at"  TIMESTAMPTZ(3),
  "last_changed_by"  TEXT,
  "changed_reason"   TEXT,
  "aud_version"      INTEGER               NOT NULL DEFAULT 1,
  "checksum"         TEXT,
  "change_signature" TEXT,
  CONSTRAINT "notification_provider_pkey" PRIMARY KEY ("id"),
  -- Cada tipo pertenece a un canal.
  CONSTRAINT "notification_provider_type_check" CHECK (
    ("channel" = 'sms' AND "type" IN ('twilio', 'infobip', 'aws-sns'))
    OR ("channel" = 'email' AND "type" IN ('smtp', 'ses', 'sendgrid'))
  )
);
CREATE UNIQUE INDEX "notification_provider_public_id_key" ON "notification_provider" ("public_id");
CREATE INDEX "notification_provider_channel_status_priority_idx" ON "notification_provider" ("channel", "status", "priority");
-- Único parcial: lo borrado no bloquea reutilizar el nombre.
CREATE UNIQUE INDEX "notification_provider_name_live_key" ON "notification_provider" ("name") WHERE "deleted_at" IS NULL;

SELECT fn_guardian_data_audit_sync();
