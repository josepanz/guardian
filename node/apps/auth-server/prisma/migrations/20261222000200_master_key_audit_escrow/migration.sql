-- Oleada 14c: escrow de la clave de verificación de auditoría de las master keys retiradas (revisado
-- a mano; no lo genera `migrate diff`). Tabla nueva: compatible hacia atrás.
-- `wrapped_key` es la clave K("audit-chain", v) cifrada con la KEK; se redacta del log de datos por
-- la convención `wrapped*` y por la tabla explícita.
CREATE TABLE "master_key_audit_escrow" (
  "id"               UUID           NOT NULL,
  "version"          INTEGER        NOT NULL,
  "purpose"          TEXT           NOT NULL,
  "wrapped_key"      BYTEA          NOT NULL,
  "kek_version"      INTEGER        NOT NULL,
  "kcv"              TEXT           NOT NULL,
  "created_at"       TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at"       TIMESTAMPTZ(3) NOT NULL,
  "created_by"       TEXT,
  "last_changed_at"  TIMESTAMPTZ(3),
  "last_changed_by"  TEXT,
  "changed_reason"   TEXT,
  "aud_version"      INTEGER        NOT NULL DEFAULT 1,
  "checksum"         TEXT,
  "change_signature" TEXT,
  CONSTRAINT "master_key_audit_escrow_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "master_key_audit_escrow_version_purpose_key" ON "master_key_audit_escrow" ("version", "purpose");

INSERT INTO "data_audit_redaction" ("table_name", "column_name") VALUES
  ('master_key_audit_escrow', 'wrapped_key')
ON CONFLICT DO NOTHING;

SELECT fn_guardian_data_audit_sync();
