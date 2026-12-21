-- Oleada 20e: permisos de recursos asignados a un cliente M2M (revisado a mano). Un cliente con
-- `client_credentials` lleva en `permissions` solo lo asignado acá (y solo de recursos en su allowlist
-- `audiences`); no hay permisos directos a usuarios (se usa un rol). Compatible hacia atrás: tabla nueva
-- y vacía (los tokens M2M de un recurso registrado dejan de derivar permisos de los scopes: hay que
-- asignarlos). Borrado físico (como `role_resource_permission`): el trigger de auditoría de datos
-- conserva el historial.

CREATE TABLE "client_resource_permission" (
  "id"                     UUID           NOT NULL,
  "tenant_id"              UUID           NOT NULL,
  "client_id"              UUID           NOT NULL,
  "resource_permission_id" UUID           NOT NULL,
  "created_at"             TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at"             TIMESTAMPTZ(3) NOT NULL,
  "created_by"             TEXT,
  "last_changed_at"        TIMESTAMPTZ(3),
  "last_changed_by"        TEXT,
  "changed_reason"         TEXT,
  "aud_version"            INTEGER        NOT NULL DEFAULT 1,
  "checksum"               TEXT,
  "change_signature"       TEXT,
  CONSTRAINT "client_resource_permission_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "client_resource_permission_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "client" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "client_resource_permission_resource_permission_id_fkey" FOREIGN KEY ("resource_permission_id") REFERENCES "resource_permission" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE UNIQUE INDEX "client_resource_permission_client_id_resource_permission_id_key" ON "client_resource_permission" ("client_id", "resource_permission_id");
CREATE INDEX "client_resource_permission_tenant_id_idx" ON "client_resource_permission" ("tenant_id");
CREATE INDEX "client_resource_permission_resource_permission_id_idx" ON "client_resource_permission" ("resource_permission_id");

SELECT fn_guardian_data_audit_sync();
