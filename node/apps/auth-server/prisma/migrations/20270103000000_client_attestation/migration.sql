-- Oleada 20c: atestación de app (Play Integrity / App Attest) para el login nativo (revisado a mano).
-- Compatible hacia atrás: columna nula (= atestación apagada, el login nativo queda igual) y una tabla
-- nueva. `app_attest_key` es operativa (el contador cambia en cada aserción): sin columnas estándar ni
-- trigger de auditoría de datos, como las tablas del outbox. Solo guarda claves PÚBLICAS.

ALTER TABLE "client"
  ADD COLUMN "attestation" JSONB,
  ADD CONSTRAINT "client_attestation_object_check" CHECK ("attestation" IS NULL OR jsonb_typeof("attestation") = 'object');

CREATE TABLE "app_attest_key" (
  "id"           UUID           NOT NULL,
  "client_id"    UUID           NOT NULL,
  "key_id"       TEXT           NOT NULL,
  "public_key"   TEXT           NOT NULL,
  "counter"      INTEGER        NOT NULL DEFAULT 0,
  "environment"  TEXT           NOT NULL,
  "last_used_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "created_at"   TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at"   TIMESTAMPTZ(3) NOT NULL,
  CONSTRAINT "app_attest_key_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "app_attest_key_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "client" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "app_attest_key_counter_check" CHECK ("counter" >= 0),
  CONSTRAINT "app_attest_key_environment_check" CHECK ("environment" IN ('production', 'development'))
);
CREATE UNIQUE INDEX "app_attest_key_client_id_key_id_key" ON "app_attest_key" ("client_id", "key_id");

SELECT fn_guardian_data_audit_sync();
