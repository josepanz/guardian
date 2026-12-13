-- Oleada 14b: eventos de seguridad con catálogo (canonicalización `ac2`). Revisado a mano.
-- Compatible hacia atrás: columnas nulables o con default; los eventos existentes quedan como `ac1`
-- (canon_version = 1) y se verifican exactamente igual. audit_event es append-only: solo se
-- agregan columnas e índices, nunca se reescribe una fila.

ALTER TABLE "audit_event"
  ADD COLUMN "code" TEXT,
  ADD COLUMN "detail" JSONB,
  ADD COLUMN "canon_version" SMALLINT NOT NULL DEFAULT 1;

CREATE INDEX "audit_event_scope_code_seq_idx" ON "audit_event" ("scope", "code", "seq");
CREATE INDEX "audit_event_scope_actor_seq_idx" ON "audit_event" ("scope", "actor", "seq");
CREATE INDEX "audit_event_trace_id_idx" ON "audit_event" ("trace_id");
