-- Oleada 14c: master key versionada en base (revisado a mano; no lo genera `migrate diff`).
-- Compatible hacia atrás: columnas nulables o con default; los providers env/file siguen igual.
-- El valor nuevo del enum no puede usarse en esta misma transacción: el índice que lo referencia
-- va en la migración siguiente.
ALTER TYPE "key_state" ADD VALUE IF NOT EXISTS 'pending';

-- ROOT envuelta con la KEK (que NUNCA está en la base) y su versión; pedido de maker-checker.
ALTER TABLE "master_key_version"
  ADD COLUMN "wrapped_root"       BYTEA,
  ADD COLUMN "kek_version"        INTEGER,
  ADD COLUMN "pending_request_id" TEXT,
  ADD COLUMN "created_by"         TEXT,
  ADD COLUMN "last_changed_at"    TIMESTAMPTZ(3),
  ADD COLUMN "last_changed_by"    TEXT,
  ADD COLUMN "changed_reason"     TEXT,
  ADD COLUMN "aud_version"        INTEGER NOT NULL DEFAULT 1,
  ADD COLUMN "checksum"           TEXT,
  ADD COLUMN "change_signature"   TEXT;

-- `wrapped_root` no termina en `_hash`/`_block`/`_encrypted`: jamás debe llegar a old_data/new_data
-- de data_audit_log (ni cifrada). Se redacta por DOS vías: la convención por nombre (ahora también
-- las columnas que empiezan con `wrapped`, que no depende de datos sembrados) y la tabla explícita.
INSERT INTO "data_audit_redaction" ("table_name", "column_name") VALUES
  ('master_key_version', 'wrapped_root')
ON CONFLICT DO NOTHING;

CREATE OR REPLACE FUNCTION "fn_guardian_data_audit_redact"(p_table TEXT, p_row JSONB) RETURNS JSONB
LANGUAGE sql STABLE AS $$
  SELECT coalesce(jsonb_object_agg(e.key, e.value), '{}'::jsonb)
  FROM jsonb_each(p_row) AS e
  WHERE e.key !~ '(_hash|_block|_encrypted)$'
    AND e.key !~ '^(secret|wrapped)'
    AND NOT EXISTS (
      SELECT 1 FROM "data_audit_redaction" r WHERE r.table_name = p_table AND r.column_name = e.key
    )
$$;

SELECT fn_guardian_data_audit_sync();
