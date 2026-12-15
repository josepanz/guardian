-- Oleada 15a: reglas de email como servicio (revisado a mano; no lo genera `migrate diff`).
-- Compatible hacia atrás: solo tipos y tablas nuevas, y permisos nuevos para los `admin` existentes.

CREATE TYPE "email_ruleset_mode" AS ENUM ('allowlist', 'denylist');
CREATE TYPE "email_ruleset_status" AS ENUM ('active', 'suspended');
CREATE TYPE "email_rule_target" AS ENUM ('domain', 'email');
CREATE TYPE "email_rule_operator" AS ENUM ('equals', 'not_equals', 'suffix', 'glob', 'regex');
CREATE TYPE "email_rule_effect" AS ENUM ('allow', 'deny');

CREATE TABLE "email_ruleset" (
  "id"               UUID                   NOT NULL,
  "public_id"        TEXT                   NOT NULL,
  "tenant_id"        UUID                   NOT NULL,
  "code"             TEXT                   NOT NULL,
  "name"             TEXT                   NOT NULL,
  "description"      TEXT,
  "mode"             "email_ruleset_mode"   NOT NULL DEFAULT 'allowlist',
  "status"           "email_ruleset_status" NOT NULL DEFAULT 'active',
  "version"          INTEGER                NOT NULL DEFAULT 1,
  "deleted_at"       TIMESTAMPTZ(3),
  "created_at"       TIMESTAMPTZ(3)         NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at"       TIMESTAMPTZ(3)         NOT NULL,
  "created_by"       TEXT,
  "last_changed_at"  TIMESTAMPTZ(3),
  "last_changed_by"  TEXT,
  "changed_reason"   TEXT,
  "aud_version"      INTEGER                NOT NULL DEFAULT 1,
  "checksum"         TEXT,
  "change_signature" TEXT,
  CONSTRAINT "email_ruleset_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "email_ruleset_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenant" ("id") ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT "email_ruleset_code_check" CHECK ("code" ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND char_length("code") <= 64),
  CONSTRAINT "email_ruleset_name_check" CHECK (char_length("name") BETWEEN 1 AND 120),
  CONSTRAINT "email_ruleset_description_check" CHECK ("description" IS NULL OR char_length("description") <= 500)
);
CREATE UNIQUE INDEX "email_ruleset_public_id_key" ON "email_ruleset" ("public_id");
CREATE INDEX "email_ruleset_tenant_id_idx" ON "email_ruleset" ("tenant_id");
-- El code se puede reutilizar después de borrar el ruleset.
CREATE UNIQUE INDEX "email_ruleset_tenant_id_code_live_key" ON "email_ruleset" ("tenant_id", "code") WHERE "deleted_at" IS NULL;

CREATE TABLE "email_rule" (
  "id"               UUID                  NOT NULL,
  "public_id"        TEXT                  NOT NULL,
  "tenant_id"        UUID                  NOT NULL,
  "ruleset_id"       UUID                  NOT NULL,
  "target"           "email_rule_target"   NOT NULL,
  "operator"         "email_rule_operator" NOT NULL,
  "pattern"          TEXT                  NOT NULL,
  "case_sensitive"   BOOLEAN               NOT NULL DEFAULT false,
  "match_subdomains" BOOLEAN               NOT NULL DEFAULT false,
  "effect"           "email_rule_effect"   NOT NULL,
  "priority"         INTEGER               NOT NULL DEFAULT 100,
  "valid_from"       TIMESTAMPTZ(3),
  "valid_until"      TIMESTAMPTZ(3),
  "active"           BOOLEAN               NOT NULL DEFAULT true,
  "description"      TEXT,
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
  CONSTRAINT "email_rule_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "email_rule_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenant" ("id") ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT "email_rule_ruleset_id_fkey" FOREIGN KEY ("ruleset_id") REFERENCES "email_ruleset" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "email_rule_pattern_check" CHECK (char_length("pattern") BETWEEN 1 AND 256),
  CONSTRAINT "email_rule_priority_check" CHECK ("priority" BETWEEN 0 AND 100000),
  CONSTRAINT "email_rule_description_check" CHECK ("description" IS NULL OR char_length("description") <= 500),
  -- `match_subdomains` solo tiene sentido en domain + equals/not_equals.
  CONSTRAINT "email_rule_subdomains_check" CHECK (NOT "match_subdomains" OR ("target" = 'domain' AND "operator" IN ('equals', 'not_equals'))),
  CONSTRAINT "email_rule_validity_check" CHECK ("valid_from" IS NULL OR "valid_until" IS NULL OR "valid_until" > "valid_from")
);
CREATE UNIQUE INDEX "email_rule_public_id_key" ON "email_rule" ("public_id");
CREATE INDEX "email_rule_tenant_id_idx" ON "email_rule" ("tenant_id");
CREATE INDEX "email_rule_ruleset_id_priority_idx" ON "email_rule" ("ruleset_id", "priority");
-- Sin duplicados vivos (insensible a mayúsculas en el patrón).
CREATE UNIQUE INDEX "email_rule_ruleset_target_operator_pattern_live_key"
  ON "email_rule" ("ruleset_id", "target", "operator", lower("pattern")) WHERE "deleted_at" IS NULL;

-- Permisos: los roles `admin` de sistema que ya existen reciben `email-rules:*` (sin re-seed).
SELECT set_config('guardian.actor', 'system:migration', true), set_config('guardian.reason', 'reglas de email (15a)', true);

INSERT INTO "permission" ("id", "key", "updated_at")
SELECT gen_random_uuid(), 'email-rules:*', CURRENT_TIMESTAMP
WHERE NOT EXISTS (SELECT 1 FROM "permission" p WHERE p."key" = 'email-rules:*' AND p."deleted_at" IS NULL);

INSERT INTO "role_permission" ("role_id", "permission_id")
SELECT r."id", p."id"
FROM "role" r
JOIN "permission" p ON p."key" = 'email-rules:*' AND p."deleted_at" IS NULL
WHERE r."system" = TRUE AND r."name" = 'admin' AND r."deleted_at" IS NULL
ON CONFLICT DO NOTHING;

SELECT fn_guardian_data_audit_sync();
