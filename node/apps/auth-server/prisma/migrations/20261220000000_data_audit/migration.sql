-- Oleada 14a: auditoría de datos genérica por trigger (revisado a mano; no lo genera `migrate diff`).
-- Es compatible hacia atrás: agrega columnas con default o nulables, tablas y triggers.
-- Sin secretos en SQL: la integridad por registro es una cadena de SHA-256 verificable sin clave;
-- el anclaje con HMAC vive en la aplicación (cadena `audit_event`).

-- ---------------------------------------------------------------- 1) tablas de soporte

CREATE SEQUENCE "data_audit_log_seq_seq";

CREATE TABLE "data_audit_log" (
  "seq"              BIGINT       NOT NULL DEFAULT nextval('data_audit_log_seq_seq'),
  "table_name"       TEXT         NOT NULL,
  "record_id"        TEXT         NOT NULL,
  "record_public_id" TEXT,
  "tenant_id"        UUID,
  "operation"        CHAR(1)      NOT NULL,
  "aud_version"      INTEGER,
  "changed_columns"  TEXT[]       NOT NULL,
  "old_data"         JSONB,
  "new_data"         JSONB,
  "checksum"         TEXT,
  "prev_signature"   TEXT,
  "change_signature" TEXT,
  "actor"            TEXT         NOT NULL,
  "reason"           TEXT,
  "trace_id"         TEXT,
  "ip"               TEXT,
  "user_agent"       TEXT,
  "occurred_at"      TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "prev_row_hash"    TEXT         NOT NULL,
  "row_hash"         TEXT         NOT NULL,
  CONSTRAINT "data_audit_log_pkey" PRIMARY KEY ("seq"),
  CONSTRAINT "data_audit_log_operation_check" CHECK ("operation" IN ('I', 'U', 'D'))
);
ALTER SEQUENCE "data_audit_log_seq_seq" OWNED BY "data_audit_log"."seq";

CREATE INDEX "data_audit_log_table_name_record_id_seq_idx" ON "data_audit_log" ("table_name", "record_id", "seq");
CREATE INDEX "data_audit_log_tenant_id_seq_idx" ON "data_audit_log" ("tenant_id", "seq");
CREATE INDEX "data_audit_log_actor_seq_idx" ON "data_audit_log" ("actor", "seq");
CREATE INDEX "data_audit_log_occurred_at_idx" ON "data_audit_log" ("occurred_at");

CREATE TABLE "data_audit_redaction" (
  "table_name"  TEXT NOT NULL,
  "column_name" TEXT NOT NULL,
  CONSTRAINT "data_audit_redaction_pkey" PRIMARY KEY ("table_name", "column_name")
);

-- Columnas que NUNCA van a old_data/new_data, además de la convención por nombre (`*_hash`,
-- `*_block`, `*_encrypted` y las que empiezan con `secret`).
INSERT INTO "data_audit_redaction" ("table_name", "column_name") VALUES
  ('identity_source', 'secret_ciphertext'),
  ('api_credential', 'lookup_hash'),
  ('api_credential', 'hint'),
  ('api_credential', 'cert_thumbprint'),
  ('captcha_site', 'secret_ciphertext');

-- ---------------------------------------------------------------- 2) funciones auxiliares

-- Hash de la fila del log (cadena global): commitea al hash previo, al orden y al contenido.
CREATE FUNCTION "fn_guardian_data_audit_row_hash"(
  p_prev TEXT, p_seq BIGINT, p_table TEXT, p_record TEXT, p_op TEXT, p_signature TEXT,
  p_old JSONB, p_new JSONB
) RETURNS TEXT LANGUAGE sql IMMUTABLE AS $$
  SELECT encode(sha256(convert_to(
    'DAL1|' || p_prev || '|' || p_seq::text || '|' || p_table || '|' || p_record || '|' || p_op
    || '|' || coalesce(p_signature, '') || '|' || coalesce(p_old::text, '') || '|' || coalesce(p_new::text, ''),
    'UTF8')), 'hex')
$$;

-- Quita del JSON las columnas con secretos o derivados de secretos.
CREATE FUNCTION "fn_guardian_data_audit_redact"(p_table TEXT, p_row JSONB) RETURNS JSONB
LANGUAGE sql STABLE AS $$
  SELECT coalesce(jsonb_object_agg(e.key, e.value), '{}'::jsonb)
  FROM jsonb_each(p_row) AS e
  WHERE e.key !~ '(_hash|_block|_encrypted)$'
    AND e.key !~ '^secret'
    AND NOT EXISTS (
      SELECT 1 FROM "data_audit_redaction" r WHERE r.table_name = p_table AND r.column_name = e.key
    )
$$;

-- Clave del registro: `id` o la clave compuesta de las tablas de vínculo.
CREATE FUNCTION "fn_guardian_data_audit_record_id"(p_table TEXT, p_row JSONB) RETURNS TEXT
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE p_table
    WHEN 'role_permission' THEN (p_row->>'role_id') || ':' || (p_row->>'permission_id')
    WHEN 'user_role' THEN (p_row->>'user_id') || ':' || (p_row->>'role_id')
    WHEN 'user_permission' THEN (p_row->>'user_id') || ':' || (p_row->>'permission_id')
    WHEN 'tenant_membership' THEN (p_row->>'tenant_id') || ':' || (p_row->>'user_id')
    ELSE p_row->>'id'
  END
$$;

-- ---------------------------------------------------------------- 3) append-only del log

CREATE FUNCTION "fn_guardian_data_audit_log_guard"() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  -- Única excepción: la purga por retención, con rol de sesión explícito dentro de la transacción.
  IF TG_OP = 'DELETE' AND current_setting('guardian.purge', true) = 'on' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'data_audit_log es append-only' USING ERRCODE = 'restrict_violation';
END;
$$;

CREATE TRIGGER "data_audit_log_no_update_delete"
  BEFORE UPDATE OR DELETE ON "data_audit_log"
  FOR EACH ROW EXECUTE FUNCTION "fn_guardian_data_audit_log_guard"();
CREATE TRIGGER "data_audit_log_no_truncate"
  BEFORE TRUNCATE ON "data_audit_log"
  FOR EACH STATEMENT EXECUTE FUNCTION "fn_guardian_data_audit_log_guard"();

-- ---------------------------------------------------------------- 4) función de auditoría

CREATE FUNCTION "fn_guardian_data_audit"() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  -- Columnas de control: no cuentan como cambio ni entran en el checksum.
  c_control  CONSTANT TEXT[] := ARRAY['created_by', 'last_changed_at', 'last_changed_by',
    'changed_reason', 'aud_version', 'checksum', 'change_signature', 'updated_at'];
  -- Columnas de alta frecuencia: un cambio solo en ellas, sin actor explícito, no se audita.
  c_volatile CONSTANT TEXT[] := ARRAY['failed_login_count', 'locked_until', 'last_login_at',
    'last_used_at', 'last_status', 'last_delivery_at'];
  v_old       JSONB;
  v_new       JSONB;
  v_row       JSONB;
  v_chain     BOOLEAN;
  v_actor     TEXT := nullif(current_setting('guardian.actor', true), '');
  v_explicit  BOOLEAN;
  v_reason    TEXT := nullif(current_setting('guardian.reason', true), '');
  v_record    TEXT;
  v_changed   TEXT[];
  v_version   INTEGER;
  v_checksum  TEXT;
  v_prev_sig  TEXT;
  v_sig       TEXT;
  v_seq       BIGINT;
  v_prev_hash TEXT;
  v_old_data  JSONB;
  v_new_data  JSONB;
  v_now       TIMESTAMPTZ := clock_timestamp();
BEGIN
  v_explicit := v_actor IS NOT NULL;
  IF v_actor IS NULL THEN
    v_actor := 'system:' || coalesce(nullif(current_setting('application_name', true), ''), 'unknown');
  END IF;
  IF TG_OP <> 'INSERT' THEN v_old := to_jsonb(OLD); END IF;
  IF TG_OP <> 'DELETE' THEN v_new := to_jsonb(NEW); END IF;
  v_row := coalesce(v_new, v_old);
  v_chain := v_row ? 'change_signature';
  v_record := fn_guardian_data_audit_record_id(TG_TABLE_NAME, v_row);

  IF TG_OP = 'UPDATE' THEN
    SELECT coalesce(array_agg(k ORDER BY k), ARRAY[]::TEXT[]) INTO v_changed
    FROM jsonb_object_keys(v_new) AS k
    WHERE k <> ALL (c_control) AND (v_new->k) IS DISTINCT FROM (v_old->k);
    -- Sin cambios reales, o solo ruido operativo: no hay versión nueva ni fila de log.
    IF cardinality(v_changed) = 0 OR (NOT v_explicit AND v_changed <@ c_volatile) THEN
      IF v_chain THEN
        NEW := jsonb_populate_record(NEW, jsonb_build_object(
          'created_by', v_old->'created_by', 'last_changed_at', v_old->'last_changed_at',
          'last_changed_by', v_old->'last_changed_by', 'changed_reason', v_old->'changed_reason',
          'aud_version', v_old->'aud_version', 'checksum', v_old->'checksum',
          'change_signature', v_old->'change_signature'));
      END IF;
      RETURN NEW;
    END IF;
  ELSIF TG_OP = 'INSERT' THEN
    SELECT coalesce(array_agg(k ORDER BY k), ARRAY[]::TEXT[]) INTO v_changed
    FROM jsonb_object_keys(v_new) AS k WHERE k <> ALL (c_control);
  ELSE
    v_changed := ARRAY[]::TEXT[];
  END IF;

  IF v_chain THEN
    v_prev_sig := CASE WHEN TG_OP = 'INSERT' THEN '' ELSE coalesce(v_old->>'change_signature', '') END;
    v_version := CASE WHEN TG_OP = 'INSERT' THEN 1 ELSE coalesce((v_old->>'aud_version')::INTEGER, 0) + 1 END;
    v_checksum := encode(sha256(convert_to(
      ((v_row - c_control) - c_volatile)::text, 'UTF8')), 'hex');
    v_sig := encode(sha256(convert_to(
      v_prev_sig || '|' || v_record || '|' || v_checksum || '|' || v_version::text, 'UTF8')), 'hex');
    IF TG_OP <> 'DELETE' THEN
      NEW := jsonb_populate_record(NEW, jsonb_build_object(
        'created_by', CASE WHEN TG_OP = 'INSERT' THEN v_actor ELSE v_old->>'created_by' END,
        'last_changed_at', v_now, 'last_changed_by', v_actor, 'changed_reason', v_reason,
        'aud_version', v_version, 'checksum', v_checksum, 'change_signature', v_sig));
    END IF;
  END IF;

  v_old_data := CASE WHEN v_old IS NULL THEN NULL
    ELSE fn_guardian_data_audit_redact(TG_TABLE_NAME, v_old - c_control) END;
  v_new_data := CASE WHEN v_new IS NULL THEN NULL
    ELSE fn_guardian_data_audit_redact(TG_TABLE_NAME, v_new - c_control) END;

  -- Cadena global del log: el lock se mantiene hasta el commit, así el orden de `seq` es el de commit.
  PERFORM pg_advisory_xact_lock(hashtext('guardian.data_audit_log'));
  SELECT l.row_hash INTO v_prev_hash FROM "data_audit_log" l ORDER BY l.seq DESC LIMIT 1;
  v_prev_hash := coalesce(v_prev_hash, repeat('0', 64));
  v_seq := nextval('data_audit_log_seq_seq');

  INSERT INTO "data_audit_log" (
    "seq", "table_name", "record_id", "record_public_id", "tenant_id", "operation", "aud_version",
    "changed_columns", "old_data", "new_data", "checksum", "prev_signature", "change_signature",
    "actor", "reason", "trace_id", "ip", "user_agent", "occurred_at", "prev_row_hash", "row_hash")
  VALUES (
    v_seq, TG_TABLE_NAME, v_record, v_row->>'public_id',
    CASE WHEN TG_TABLE_NAME = 'tenant' THEN (v_row->>'id')::UUID ELSE (v_row->>'tenant_id')::UUID END,
    substr(TG_OP, 1, 1), v_version, v_changed, v_old_data, v_new_data, v_checksum, v_prev_sig, v_sig,
    v_actor, v_reason,
    nullif(current_setting('guardian.trace_id', true), ''),
    nullif(current_setting('guardian.ip', true), ''),
    nullif(current_setting('guardian.user_agent', true), ''),
    v_now, v_prev_hash,
    fn_guardian_data_audit_row_hash(v_prev_hash, v_seq, TG_TABLE_NAME, v_record, substr(TG_OP, 1, 1),
      v_sig, v_old_data, v_new_data));

  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END;
$$;

-- ---------------------------------------------------------------- 5) columnas estándar

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['tenant', 'user', 'role', 'permission', 'identity_source',
    'identity_source_rule', 'client', 'client_profile', 'source', 'consumer', 'api_client',
    'api_credential', 'captcha_site', 'webhook_endpoint', 'trusted_issuer']
  LOOP
    EXECUTE format('ALTER TABLE %I ADD COLUMN "created_by" TEXT, ADD COLUMN "last_changed_at" TIMESTAMPTZ(3), '
      'ADD COLUMN "last_changed_by" TEXT, ADD COLUMN "changed_reason" TEXT, '
      'ADD COLUMN "aud_version" INTEGER NOT NULL DEFAULT 1, ADD COLUMN "checksum" TEXT, '
      'ADD COLUMN "change_signature" TEXT', t);
    -- Línea base de las filas existentes (no genera filas de log: el trigger aún no existe).
    EXECUTE format('UPDATE %I x SET "last_changed_at" = x."created_at", "created_by" = ''system:migration'', '
      '"last_changed_by" = ''system:migration'', '
      '"checksum" = encode(sha256(convert_to(((to_jsonb(x) - ARRAY[''created_by'', ''last_changed_at'', '
      '''last_changed_by'', ''changed_reason'', ''aud_version'', ''checksum'', ''change_signature'', '
      '''updated_at'']) - ARRAY[''failed_login_count'', ''locked_until'', ''last_login_at'', '
      '''last_used_at'', ''last_status'', ''last_delivery_at''])::text, ''UTF8'')), ''hex'')', t);
    EXECUTE format('UPDATE %I x SET "change_signature" = encode(sha256(convert_to('
      '''|'' || fn_guardian_data_audit_record_id(%L, to_jsonb(x)) || ''|'' || x."checksum" || ''|1'', ''UTF8'')), ''hex'')', t, t);
  END LOOP;
END;
$$;

-- ---------------------------------------------------------------- 6) sincronización de triggers

-- Idempotente: aplica el trigger a toda tabla con `change_signature` y a las tablas de vínculo.
-- Las migraciones que agreguen tablas auditadas terminan con `SELECT fn_guardian_data_audit_sync();`.
CREATE FUNCTION "fn_guardian_data_audit_sync"() RETURNS void LANGUAGE plpgsql AS $$
DECLARE r RECORD;
BEGIN
  FOR r IN
    SELECT c.relname AS name
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = current_schema() AND c.relkind = 'r' AND c.relname <> 'data_audit_log'
      AND (c.relname IN ('role_permission', 'user_role', 'user_permission', 'tenant_membership')
        OR EXISTS (SELECT 1 FROM pg_attribute a
                   WHERE a.attrelid = c.oid AND a.attname = 'change_signature' AND NOT a.attisdropped))
  LOOP
    EXECUTE format('DROP TRIGGER IF EXISTS "guardian_data_audit" ON %I', r.name);
    EXECUTE format('CREATE TRIGGER "guardian_data_audit" BEFORE INSERT OR UPDATE OR DELETE ON %I '
      'FOR EACH ROW EXECUTE FUNCTION fn_guardian_data_audit()', r.name);
  END LOOP;
END;
$$;

SELECT fn_guardian_data_audit_sync();
