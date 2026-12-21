-- Oleada 19d: documentos legales versionados por tenant (términos y privacidad) y aceptaciones
-- (revisado a mano). Compatible hacia atrás: solo tablas y permisos nuevos; mientras un tenant no
-- publique un documento `required`, el login no cambia en nada. La aceptación es inmutable (un
-- trigger rechaza el UPDATE) y no guarda IP ni User-Agent.

CREATE TABLE "legal_document" (
  "id"               UUID           NOT NULL,
  "public_id"        TEXT           NOT NULL,
  "tenant_id"        UUID           NOT NULL,
  "type"             TEXT           NOT NULL,
  "version"          INTEGER        NOT NULL,
  "content"          JSONB          NOT NULL,
  "required"         BOOLEAN        NOT NULL DEFAULT true,
  "effective_from"   TIMESTAMPTZ(3) NOT NULL,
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
  CONSTRAINT "legal_document_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "legal_document_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenant" ("id") ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT "legal_document_type_check" CHECK ("type" IN ('terms', 'privacy')),
  CONSTRAINT "legal_document_version_check" CHECK ("version" >= 1),
  CONSTRAINT "legal_document_content_check" CHECK (jsonb_typeof("content") = 'object')
);
CREATE UNIQUE INDEX "legal_document_public_id_key" ON "legal_document" ("public_id");
CREATE INDEX "legal_document_tenant_id_type_idx" ON "legal_document" ("tenant_id", "type");
-- Un número de versión no se reutiliza mientras la versión siga viva.
CREATE UNIQUE INDEX "legal_document_tenant_id_type_version_live_key" ON "legal_document" ("tenant_id", "type", "version") WHERE "deleted_at" IS NULL;

CREATE TABLE "legal_acceptance" (
  "id"          UUID           NOT NULL,
  "tenant_id"   UUID           NOT NULL,
  "user_id"     UUID           NOT NULL,
  "document_id" UUID           NOT NULL,
  "doc_type"    TEXT           NOT NULL,
  "doc_version" INTEGER        NOT NULL,
  "via"         TEXT           NOT NULL,
  "accepted_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "legal_acceptance_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "legal_acceptance_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "legal_acceptance_document_id_fkey" FOREIGN KEY ("document_id") REFERENCES "legal_document" ("id") ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT "legal_acceptance_via_check" CHECK ("via" IN ('login', 'register'))
);
CREATE UNIQUE INDEX "legal_acceptance_user_id_document_id_key" ON "legal_acceptance" ("user_id", "document_id");
CREATE INDEX "legal_acceptance_tenant_id_document_id_idx" ON "legal_acceptance" ("tenant_id", "document_id");

-- La aceptación es evidencia: solo se inserta (se borra únicamente en cascada con el usuario).
CREATE FUNCTION "fn_legal_acceptance_immutable"() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'legal_acceptance es inmutable' USING ERRCODE = 'integrity_constraint_violation';
END;
$$;
CREATE TRIGGER "legal_acceptance_immutable" BEFORE UPDATE ON "legal_acceptance"
  FOR EACH ROW EXECUTE FUNCTION "fn_legal_acceptance_immutable"();

-- Permisos de administración: los roles `admin` de sistema que ya existen reciben `legal:*`.
SELECT set_config('guardian.actor', 'system:migration', true), set_config('guardian.reason', 'documentos legales (19d)', true);

INSERT INTO "permission" ("id", "key", "updated_at")
SELECT gen_random_uuid(), 'legal:*', CURRENT_TIMESTAMP
WHERE NOT EXISTS (SELECT 1 FROM "permission" p WHERE p."key" = 'legal:*' AND p."deleted_at" IS NULL);

INSERT INTO "role_permission" ("role_id", "permission_id")
SELECT r."id", p."id"
FROM "role" r
JOIN "permission" p ON p."key" = 'legal:*' AND p."deleted_at" IS NULL
WHERE r."system" = TRUE AND r."name" = 'admin' AND r."deleted_at" IS NULL
ON CONFLICT DO NOTHING;

SELECT fn_guardian_data_audit_sync();
