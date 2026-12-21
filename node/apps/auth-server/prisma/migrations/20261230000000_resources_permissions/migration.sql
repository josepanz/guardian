-- Oleada 18b: recursos (APIs) del integrador con su catálogo de permisos y la asignación a roles
-- (revisado a mano). Compatible hacia atrás: solo tablas nuevas y permisos nuevos para los `admin`
-- existentes; los tokens no cambian hasta que un tenant registra un recurso.

CREATE TABLE "resource_server" (
  "id"               UUID           NOT NULL,
  "public_id"        TEXT           NOT NULL,
  "tenant_id"        UUID           NOT NULL,
  "identifier"       TEXT           NOT NULL,
  "name"             TEXT           NOT NULL,
  "description"      TEXT,
  "status"           "config_status" NOT NULL DEFAULT 'active',
  "deleted_at"       TIMESTAMPTZ(3),
  "created_at"       TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at"       TIMESTAMPTZ(3) NOT NULL,
  "created_by"       TEXT,
  "last_changed_at"  TIMESTAMPTZ(3),
  "last_changed_by"  TEXT,
  "changed_reason"   TEXT,
  "aud_version"      INTEGER        NOT NULL DEFAULT 1,
  "checksum"         TEXT,
  "change_signature" TEXT,
  CONSTRAINT "resource_server_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "resource_server_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenant" ("id") ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT "resource_server_identifier_check" CHECK (char_length("identifier") BETWEEN 1 AND 2048 AND "identifier" !~ '[\s*]'),
  CONSTRAINT "resource_server_name_check" CHECK (char_length("name") BETWEEN 1 AND 120),
  CONSTRAINT "resource_server_description_check" CHECK ("description" IS NULL OR char_length("description") <= 500)
);
CREATE UNIQUE INDEX "resource_server_public_id_key" ON "resource_server" ("public_id");
CREATE INDEX "resource_server_tenant_id_idx" ON "resource_server" ("tenant_id");
-- El identificador se puede reutilizar después de borrar el recurso.
CREATE UNIQUE INDEX "resource_server_tenant_id_identifier_live_key" ON "resource_server" ("tenant_id", "identifier") WHERE "deleted_at" IS NULL;

CREATE TABLE "resource_permission" (
  "id"               UUID           NOT NULL,
  "public_id"        TEXT           NOT NULL,
  "tenant_id"        UUID           NOT NULL,
  "resource_id"      UUID           NOT NULL,
  "key"              TEXT           NOT NULL,
  "description"      JSONB,
  "deleted_at"       TIMESTAMPTZ(3),
  "created_at"       TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at"       TIMESTAMPTZ(3) NOT NULL,
  "created_by"       TEXT,
  "last_changed_at"  TIMESTAMPTZ(3),
  "last_changed_by"  TEXT,
  "changed_reason"   TEXT,
  "aud_version"      INTEGER        NOT NULL DEFAULT 1,
  "checksum"         TEXT,
  "change_signature" TEXT,
  CONSTRAINT "resource_permission_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "resource_permission_resource_id_fkey" FOREIGN KEY ("resource_id") REFERENCES "resource_server" ("id") ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT "resource_permission_key_check" CHECK ("key" ~ '^[a-z][a-z0-9_-]{0,40}(:[a-z0-9_*-]{1,40}){0,3}$'),
  CONSTRAINT "resource_permission_description_check" CHECK ("description" IS NULL OR jsonb_typeof("description") = 'object')
);
CREATE UNIQUE INDEX "resource_permission_public_id_key" ON "resource_permission" ("public_id");
CREATE INDEX "resource_permission_tenant_id_idx" ON "resource_permission" ("tenant_id");
CREATE INDEX "resource_permission_resource_id_idx" ON "resource_permission" ("resource_id");
CREATE UNIQUE INDEX "resource_permission_resource_id_key_live_key" ON "resource_permission" ("resource_id", "key") WHERE "deleted_at" IS NULL;

CREATE TABLE "role_resource_permission" (
  "id"                     UUID           NOT NULL,
  "tenant_id"              UUID           NOT NULL,
  "role_id"                UUID           NOT NULL,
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
  CONSTRAINT "role_resource_permission_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "role_resource_permission_role_id_fkey" FOREIGN KEY ("role_id") REFERENCES "role" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "role_resource_permission_resource_permission_id_fkey" FOREIGN KEY ("resource_permission_id") REFERENCES "resource_permission" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE UNIQUE INDEX "role_resource_permission_role_id_resource_permission_id_key" ON "role_resource_permission" ("role_id", "resource_permission_id");
CREATE INDEX "role_resource_permission_tenant_id_idx" ON "role_resource_permission" ("tenant_id");
CREATE INDEX "role_resource_permission_resource_permission_id_idx" ON "role_resource_permission" ("resource_permission_id");

-- Permisos de administración: los roles `admin` de sistema que ya existen reciben `resources:*`.
SELECT set_config('guardian.actor', 'system:migration', true), set_config('guardian.reason', 'recursos y permisos de aplicación (18b)', true);

INSERT INTO "permission" ("id", "key", "updated_at")
SELECT gen_random_uuid(), 'resources:*', CURRENT_TIMESTAMP
WHERE NOT EXISTS (SELECT 1 FROM "permission" p WHERE p."key" = 'resources:*' AND p."deleted_at" IS NULL);

INSERT INTO "role_permission" ("role_id", "permission_id")
SELECT r."id", p."id"
FROM "role" r
JOIN "permission" p ON p."key" = 'resources:*' AND p."deleted_at" IS NULL
WHERE r."system" = TRUE AND r."name" = 'admin' AND r."deleted_at" IS NULL
ON CONFLICT DO NOTHING;

SELECT fn_guardian_data_audit_sync();
