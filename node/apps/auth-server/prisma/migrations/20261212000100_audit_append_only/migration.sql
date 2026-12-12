-- Endurecimiento de la oleada 4 (revisado a mano; no lo genera `migrate diff`).
-- Es compatible hacia atrás: solo agrega un índice parcial y un trigger.

-- 1) A lo sumo UNA clave de firma activa (la rotación retira la anterior en la misma transacción).
CREATE UNIQUE INDEX "signing_key_single_active" ON "signing_key" ("state") WHERE "state" = 'active';

-- 2) audit_event es append-only: se prohíben UPDATE, DELETE y TRUNCATE (spec/AUDIT-CHAIN.md §5).
CREATE OR REPLACE FUNCTION "audit_event_append_only"() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_event es append-only' USING ERRCODE = 'restrict_violation';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER "audit_event_no_update_delete"
  BEFORE UPDATE OR DELETE ON "audit_event"
  FOR EACH ROW EXECUTE FUNCTION "audit_event_append_only"();

CREATE TRIGGER "audit_event_no_truncate"
  BEFORE TRUNCATE ON "audit_event"
  FOR EACH STATEMENT EXECUTE FUNCTION "audit_event_append_only"();
