-- Oleada 18c: outbox de eventos de negocio y sus entregas (revisado a mano). Solo tablas nuevas:
-- compatible hacia atrás. Son tablas operativas (inmutables o de alto volumen, como `credential_event`):
-- sin columnas estándar ni trigger de auditoría de datos; el payload no lleva secretos ni hashes.

CREATE TABLE "webhook_event" (
  "id"          UUID           NOT NULL,
  "seq"         BIGSERIAL      NOT NULL,
  "tenant_id"   UUID           NOT NULL,
  "type"        TEXT           NOT NULL,
  "version"     INTEGER        NOT NULL DEFAULT 1,
  "subject"     TEXT,
  "payload"     JSONB          NOT NULL,
  "occurred_at" TIMESTAMPTZ(3) NOT NULL,
  "created_at"  TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "webhook_event_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "webhook_event_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenant" ("id") ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT "webhook_event_type_check" CHECK ("type" ~ '^[a-z][a-z0-9_]*\.[a-z][a-z0-9_.]{0,62}$'),
  CONSTRAINT "webhook_event_payload_check" CHECK (jsonb_typeof("payload") = 'object')
);
CREATE UNIQUE INDEX "webhook_event_seq_key" ON "webhook_event" ("seq");
CREATE INDEX "webhook_event_tenant_id_seq_idx" ON "webhook_event" ("tenant_id", "seq");
CREATE INDEX "webhook_event_created_at_idx" ON "webhook_event" ("created_at");

CREATE TABLE "webhook_delivery" (
  "id"              UUID           NOT NULL,
  "public_id"       TEXT           NOT NULL,
  "tenant_id"       UUID           NOT NULL,
  "event_id"        UUID           NOT NULL,
  "event_type"      TEXT           NOT NULL,
  "endpoint_id"     UUID           NOT NULL,
  "status"          TEXT           NOT NULL DEFAULT 'pending',
  "attempts"        INTEGER        NOT NULL DEFAULT 0,
  "next_attempt_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "locked_until"    TIMESTAMPTZ(3),
  "last_attempt_at" TIMESTAMPTZ(3),
  "delivered_at"    TIMESTAMPTZ(3),
  "last_status"     INTEGER,
  "last_error"      TEXT,
  "manual"          BOOLEAN        NOT NULL DEFAULT FALSE,
  "created_at"      TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at"      TIMESTAMPTZ(3) NOT NULL,
  CONSTRAINT "webhook_delivery_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "webhook_delivery_event_id_fkey" FOREIGN KEY ("event_id") REFERENCES "webhook_event" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "webhook_delivery_endpoint_id_fkey" FOREIGN KEY ("endpoint_id") REFERENCES "webhook_endpoint" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "webhook_delivery_status_check" CHECK ("status" IN ('pending', 'delivered', 'failed', 'discarded')),
  CONSTRAINT "webhook_delivery_attempts_check" CHECK ("attempts" >= 0)
);
CREATE UNIQUE INDEX "webhook_delivery_public_id_key" ON "webhook_delivery" ("public_id");
CREATE INDEX "webhook_delivery_status_next_attempt_at_idx" ON "webhook_delivery" ("status", "next_attempt_at");
CREATE INDEX "webhook_delivery_endpoint_id_created_at_idx" ON "webhook_delivery" ("endpoint_id", "created_at");
CREATE INDEX "webhook_delivery_endpoint_id_event_type_idx" ON "webhook_delivery" ("endpoint_id", "event_type");
CREATE INDEX "webhook_delivery_tenant_id_idx" ON "webhook_delivery" ("tenant_id");
CREATE INDEX "webhook_delivery_event_id_idx" ON "webhook_delivery" ("event_id");
