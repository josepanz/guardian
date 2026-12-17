-- Oleada 16a: política de alias, dueños opcionales del ruleset y motivo por regla de email
-- (revisado a mano). Compatible hacia atrás: solo columnas con default o nulas; los rulesets
-- existentes quedan en `allow` (sin cambio de comportamiento) y sin dueños (como hasta hoy).

CREATE TYPE "email_alias_policy" AS ENUM ('deny', 'allow');

ALTER TABLE "email_ruleset"
  ADD COLUMN "alias_policy"  "email_alias_policy" NOT NULL DEFAULT 'allow',
  ADD COLUMN "owner_clients" TEXT[]               NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD CONSTRAINT "email_ruleset_owner_clients_check" CHECK (cardinality("owner_clients") <= 20);

ALTER TABLE "email_rule"
  ADD COLUMN "reason" TEXT,
  ADD CONSTRAINT "email_rule_reason_check" CHECK ("reason" IS NULL OR char_length("reason") <= 255);

SELECT fn_guardian_data_audit_sync();
