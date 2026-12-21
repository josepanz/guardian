-- Oleada 18a: política MFA por cliente OAuth (revisado a mano). Compatible hacia atrás: columna
-- nula (= el cliente no aporta política, rigen tenant y roles); no cambia el comportamiento existente.

ALTER TABLE "client"
  ADD COLUMN "mfa" JSONB,
  ADD CONSTRAINT "client_mfa_object_check" CHECK ("mfa" IS NULL OR jsonb_typeof("mfa") = 'object');

SELECT fn_guardian_data_audit_sync();
