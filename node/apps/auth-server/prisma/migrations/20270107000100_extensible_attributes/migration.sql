-- Oleada 22a: atributos extensibles con esquema por tenant (revisado a mano). Compatible hacia atrás:
-- columnas con default `{}`, una tabla nueva y un permiso nuevo. Sin definiciones, nada cambia.
--  * `attributes` JSONB en user, tenant, tenant_membership, client, role y resource_server. El trigger
--    de auditoría de datos (`to_jsonb(row)`) ya incluye la columna: el diff muestra los cambios.
--  * El CHECK es la última defensa (objeto JSON y tope de tamaño); la validación fina vive en la API.
--    El tope de la API es 4 KiB compactos; aquí 8 KiB porque `jsonb::text` agrega espacios.
--  * `attribute_definition`: esquema por tenant y entidad, con borrado lógico y columnas estándar.

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['user', 'tenant', 'tenant_membership', 'client', 'role', 'resource_server']
  LOOP
    EXECUTE format('ALTER TABLE %I ADD COLUMN "attributes" JSONB NOT NULL DEFAULT ''{}''::jsonb', t);
    EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I CHECK (jsonb_typeof("attributes") = ''object'' '
      'AND octet_length("attributes"::text) <= 8192)', t, t || '_attributes_check');
  END LOOP;
END;
$$;

CREATE TABLE "attribute_definition" (
  "id"               UUID           NOT NULL,
  "public_id"        TEXT           NOT NULL,
  "tenant_id"        UUID           NOT NULL,
  "entity"           TEXT           NOT NULL,
  "key"              TEXT           NOT NULL,
  "label"            JSONB          NOT NULL,
  "type"             TEXT           NOT NULL,
  "required"         BOOLEAN        NOT NULL DEFAULT false,
  "default_value"    JSONB,
  "max_length"       INTEGER,
  "min_value"        DOUBLE PRECISION,
  "max_value"        DOUBLE PRECISION,
  "pattern"          TEXT,
  "options"          TEXT[]         NOT NULL,
  "editable_by"      TEXT           NOT NULL DEFAULT 'admin',
  "pii"              BOOLEAN        NOT NULL DEFAULT false,
  "claim"            JSONB,
  "position"         INTEGER        NOT NULL DEFAULT 100,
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
  CONSTRAINT "attribute_definition_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "attribute_definition_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenant" ("id") ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT "attribute_definition_entity_check" CHECK ("entity" IN ('user', 'tenant', 'membership', 'client', 'role', 'resource')),
  CONSTRAINT "attribute_definition_key_check" CHECK ("key" ~ '^[a-z][a-z0-9_]{0,39}$'),
  CONSTRAINT "attribute_definition_type_check" CHECK ("type" IN ('string', 'number', 'integer', 'boolean', 'date', 'enum', 'string_list')),
  CONSTRAINT "attribute_definition_editable_by_check" CHECK ("editable_by" IN ('admin', 'self')),
  -- `self` solo tiene sentido para la persona usuaria.
  CONSTRAINT "attribute_definition_self_user_check" CHECK ("editable_by" = 'admin' OR "entity" = 'user'),
  CONSTRAINT "attribute_definition_label_check" CHECK (jsonb_typeof("label") = 'object')
);
CREATE UNIQUE INDEX "attribute_definition_public_id_key" ON "attribute_definition" ("public_id");
CREATE INDEX "attribute_definition_tenant_id_entity_idx" ON "attribute_definition" ("tenant_id", "entity");
-- Una clave no se reutiliza mientras la definición siga viva (la baja lógica la libera).
CREATE UNIQUE INDEX "attribute_definition_tenant_entity_key_live_key"
  ON "attribute_definition" ("tenant_id", "entity", "key") WHERE "deleted_at" IS NULL;

-- Auditoría de datos (conserva las reglas por nombre de la migración 20261222000000): el valor de un atributo marcado `pii` NUNCA queda en old_data/new_data (se guarda
-- `***`). Se enmascara toda clave que tenga alguna definición `pii` del tenant, viva o borrada.
CREATE OR REPLACE FUNCTION "fn_guardian_data_audit_redact"(p_table TEXT, p_row JSONB) RETURNS JSONB
LANGUAGE sql STABLE AS $$
  WITH cleaned AS (
    SELECT coalesce(jsonb_object_agg(e.key, e.value), '{}'::jsonb) AS j
    FROM jsonb_each(p_row) AS e
    WHERE e.key !~ '(_hash|_block|_encrypted)$'
      AND e.key !~ '^(secret|wrapped)'
      AND NOT EXISTS (
        SELECT 1 FROM "data_audit_redaction" r WHERE r.table_name = p_table AND r.column_name = e.key
      )
  )
  SELECT CASE
    WHEN jsonb_typeof(c.j -> 'attributes') = 'object' THEN
      jsonb_set(c.j, '{attributes}', coalesce((
        SELECT jsonb_object_agg(a.key, CASE WHEN EXISTS (
            SELECT 1 FROM "attribute_definition" d
            WHERE d."pii" AND d."key" = a.key
              AND d."tenant_id" = (CASE WHEN p_table = 'tenant' THEN p_row->>'id' ELSE p_row->>'tenant_id' END)::uuid
              AND d."entity" = CASE p_table WHEN 'tenant_membership' THEN 'membership'
                WHEN 'resource_server' THEN 'resource' ELSE p_table END
          ) THEN to_jsonb('***'::text) ELSE a.value END)
        FROM jsonb_each(c.j -> 'attributes') AS a
      ), '{}'::jsonb))
    ELSE c.j
  END
  FROM cleaned c
$$;

-- Las reglas `map` pueden escribir un atributo del usuario: `target` = clave, `claim_value` = valor.
ALTER TABLE "identity_source_map_rule" DROP CONSTRAINT "identity_source_map_rule_value_check";
ALTER TABLE "identity_source_map_rule" ADD CONSTRAINT "identity_source_map_rule_value_check" CHECK (
  ("action" = 'assign_role' AND "claim_value" IS NULL)
  OR ("action" IN ('add_claim', 'set_attribute') AND "claim_value" IS NOT NULL)
);

-- Permiso de administración: los roles `admin` de sistema que ya existen reciben `attributes:*`.
SELECT set_config('guardian.actor', 'system:migration', true), set_config('guardian.reason', 'atributos extensibles (22a)', true);

INSERT INTO "permission" ("id", "key", "updated_at")
SELECT gen_random_uuid(), 'attributes:*', CURRENT_TIMESTAMP
WHERE NOT EXISTS (SELECT 1 FROM "permission" p WHERE p."key" = 'attributes:*' AND p."deleted_at" IS NULL);

INSERT INTO "role_permission" ("role_id", "permission_id")
SELECT r."id", p."id"
FROM "role" r
JOIN "permission" p ON p."key" = 'attributes:*' AND p."deleted_at" IS NULL
WHERE r."system" = TRUE AND r."name" = 'admin' AND r."deleted_at" IS NULL
ON CONFLICT DO NOTHING;

SELECT fn_guardian_data_audit_sync();
