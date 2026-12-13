-- Oleada 14a: borrado lógico uniforme (revisado a mano; no lo genera `migrate diff`).
-- Compatible hacia atrás: columnas con default o nulables; los índices únicos pasan a parciales
-- (`WHERE deleted_at IS NULL`) para poder reutilizar nombres de lo borrado.

CREATE TYPE "config_status" AS ENUM ('active', 'disabled', 'deleted');

-- Role y permission ganan estado y borrado lógico.
ALTER TABLE "role" ADD COLUMN "status" "config_status" NOT NULL DEFAULT 'active', ADD COLUMN "deleted_at" TIMESTAMPTZ(3);
ALTER TABLE "permission" ADD COLUMN "status" "config_status" NOT NULL DEFAULT 'active', ADD COLUMN "deleted_at" TIMESTAMPTZ(3);

-- Fuentes de identidad, sus reglas y perfiles de cliente: `enabled` sigue siendo el interruptor; el borrado
-- agrega `deleted_at` y deja `enabled = false`.
ALTER TABLE "identity_source" ADD COLUMN "deleted_at" TIMESTAMPTZ(3);
ALTER TABLE "identity_source_rule" ADD COLUMN "deleted_at" TIMESTAMPTZ(3);
ALTER TABLE "client_profile" ADD COLUMN "deleted_at" TIMESTAMPTZ(3);

-- Únicos parciales: lo borrado no bloquea reutilizar el nombre o la clave.
DROP INDEX "role_tenant_id_name_key";
CREATE UNIQUE INDEX "role_tenant_id_name_live_key" ON "role" ("tenant_id", "name") WHERE "deleted_at" IS NULL;
DROP INDEX "permission_key_key";
CREATE UNIQUE INDEX "permission_key_live_key" ON "permission" ("key") WHERE "deleted_at" IS NULL;
DROP INDEX "identity_source_tenant_id_name_key";
CREATE UNIQUE INDEX "identity_source_tenant_id_name_live_key" ON "identity_source" ("tenant_id", "name") WHERE "deleted_at" IS NULL;
DROP INDEX "client_profile_tenant_id_name_key";
CREATE UNIQUE INDEX "client_profile_tenant_id_name_live_key" ON "client_profile" ("tenant_id", "name") WHERE "deleted_at" IS NULL;
DROP INDEX "consumer_tenant_id_name_key";
CREATE UNIQUE INDEX "consumer_tenant_id_name_live_key" ON "consumer" ("tenant_id", "name") WHERE "deleted_at" IS NULL;

-- Los triggers de auditoría ya cubren estas tablas; se re-sincroniza por si hubo tablas nuevas.
SELECT fn_guardian_data_audit_sync();
