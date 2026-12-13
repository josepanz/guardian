-- Oleada 14f: administración restante y mapeo de atributos (revisado a mano; no lo genera `migrate diff`).
-- Compatible hacia atrás: columnas con default o nulables, tabla nueva y únicos que pasan a parciales.

-- Emisores de confianza y webhooks ganan borrado lógico; sus únicos pasan a parciales para poder
-- reutilizar el emisor o el id de endpoint de lo borrado.
ALTER TABLE "trusted_issuer" ADD COLUMN "deleted_at" TIMESTAMPTZ(3);
DROP INDEX "trusted_issuer_tenant_id_issuer_key";
CREATE UNIQUE INDEX "trusted_issuer_tenant_id_issuer_live_key" ON "trusted_issuer" ("tenant_id", "issuer") WHERE "deleted_at" IS NULL;

ALTER TABLE "webhook_endpoint" ADD COLUMN "deleted_at" TIMESTAMPTZ(3), ADD COLUMN "secret_generation" INTEGER NOT NULL DEFAULT 1;
DROP INDEX "webhook_endpoint_tenant_id_endpoint_id_key";
CREATE UNIQUE INDEX "webhook_endpoint_tenant_id_endpoint_id_live_key" ON "webhook_endpoint" ("tenant_id", "endpoint_id") WHERE "deleted_at" IS NULL;

-- Claims que las reglas `map` de la fuente le agregan al usuario (se resincronizan en cada login).
ALTER TABLE "user" ADD COLUMN "mapped_claims" JSONB NOT NULL DEFAULT '{}';

-- Reglas `map` de las fuentes de identidad.
CREATE TYPE "map_action" AS ENUM ('assign_role', 'add_claim');

CREATE TABLE "identity_source_map_rule" (
  "id"                 UUID           NOT NULL,
  "public_id"          TEXT           NOT NULL,
  "tenant_id"          UUID           NOT NULL,
  "identity_source_id" UUID           NOT NULL,
  "attribute"          TEXT           NOT NULL,
  "operator"           "rule_operator" NOT NULL,
  "pattern"            TEXT           NOT NULL,
  "action"             "map_action"   NOT NULL,
  "target"             TEXT           NOT NULL,
  "claim_value"        TEXT,
  "priority"           INTEGER        NOT NULL DEFAULT 100,
  "enabled"            BOOLEAN        NOT NULL DEFAULT true,
  "deleted_at"         TIMESTAMPTZ(3),
  "created_at"         TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at"         TIMESTAMPTZ(3) NOT NULL,
  "created_by"         TEXT,
  "last_changed_at"    TIMESTAMPTZ(3),
  "last_changed_by"    TEXT,
  "changed_reason"     TEXT,
  "aud_version"        INTEGER        NOT NULL DEFAULT 1,
  "checksum"           TEXT,
  "change_signature"   TEXT,
  CONSTRAINT "identity_source_map_rule_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "identity_source_map_rule_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenant" ("id") ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT "identity_source_map_rule_identity_source_id_fkey" FOREIGN KEY ("identity_source_id") REFERENCES "identity_source" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  -- `assign_role` no lleva valor de claim; `add_claim` sí.
  CONSTRAINT "identity_source_map_rule_value_check" CHECK (
    ("action" = 'assign_role' AND "claim_value" IS NULL)
    OR ("action" = 'add_claim' AND "claim_value" IS NOT NULL)
  )
);
CREATE UNIQUE INDEX "identity_source_map_rule_public_id_key" ON "identity_source_map_rule" ("public_id");
CREATE INDEX "identity_source_map_rule_tenant_id_idx" ON "identity_source_map_rule" ("tenant_id");
CREATE INDEX "identity_source_map_rule_identity_source_id_priority_idx" ON "identity_source_map_rule" ("identity_source_id", "priority");

-- `signing-keys:*` era un permiso reservado del catálogo de TENANT; las claves de firma son globales y
-- ahora tienen permisos de plataforma (`signing-keys:read|rotate|retire`). El comodín se da de baja
-- para que ningún administrador de tenant herede el control de las claves de todos.
UPDATE "permission" SET "status" = 'deleted', "deleted_at" = CURRENT_TIMESTAMP WHERE "key" = 'signing-keys:*' AND "deleted_at" IS NULL;

SELECT fn_guardian_data_audit_sync();
