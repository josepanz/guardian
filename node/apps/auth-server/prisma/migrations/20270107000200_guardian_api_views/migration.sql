-- Oleada 22b: contrato de lectura estable para quien comparte la base (revisado a mano). Crea un
-- esquema de solo lectura con vistas VERSIONADAS (`*_v1`) y el rol `guardian_reader` (NOLOGIN) con
-- permiso únicamente sobre ellas. Compatible hacia atrás: solo objetos nuevos.
--  * Solo columnas estables y NO sensibles: nunca hashes, secretos, TOTP, tokens ni claves.
--  * Las vistas se ejecutan con los permisos de su dueño (el usuario de migración): el rol lector no
--    necesita —ni recibe— ningún permiso sobre las tablas internas.
--  * Nombre del esquema: `guardian_api`. Si esa base ya tiene otra instalación de guardian en otro
--    esquema (solo pasa en pruebas), esta usa `guardian_api_<esquema>`; el esquema lleva un comentario
--    `guardian-api-contract:<esquema>` que dice a qué instalación pertenece.
--  * Idempotente. Si el usuario de migración no puede crear roles, el paso se omite con un AVISO y
--    hay que hacerlo a mano (docs/guide/12-operacion.md, "Contrato de lectura").

DO $migration$
DECLARE
  v_src    TEXT := current_schema();
  v_api    TEXT := 'guardian_api';
  v_owner  TEXT;
  v_role   BOOLEAN;
BEGIN
  v_owner := obj_description(to_regnamespace('guardian_api'), 'pg_namespace');
  IF v_owner IS NOT NULL AND v_owner LIKE 'guardian-api-contract:%'
     AND v_owner <> 'guardian-api-contract:' || v_src THEN
    v_api := 'guardian_api_' || v_src;
  END IF;

  EXECUTE format('CREATE SCHEMA IF NOT EXISTS %I', v_api);
  EXECUTE format('COMMENT ON SCHEMA %I IS %L', v_api, 'guardian-api-contract:' || v_src);

  EXECUTE format($v$CREATE OR REPLACE VIEW %1$I.users_v1 WITH (security_barrier = true) AS
    SELECT u.id, u.public_id, u.tenant_id, t.public_id AS tenant_public_id, u.email, u.email_verified,
           u.display_name, u.status::text AS status, u.attributes, u.created_at, u.updated_at, u.deleted_at
    FROM %2$I."user" u JOIN %2$I.tenant t ON t.id = u.tenant_id$v$, v_api, v_src);

  EXECUTE format($v$CREATE OR REPLACE VIEW %1$I.tenants_v1 WITH (security_barrier = true) AS
    SELECT t.id, t.public_id, t.slug, t.name, t.status::text AS status, t.attributes,
           t.created_at, t.updated_at, t.deleted_at
    FROM %2$I.tenant t$v$, v_api, v_src);

  EXECUTE format($v$CREATE OR REPLACE VIEW %1$I.memberships_v1 WITH (security_barrier = true) AS
    SELECT m.tenant_id, t.public_id AS tenant_public_id, m.user_id, u.public_id AS user_public_id,
           m.attributes, m.created_at
    FROM %2$I.tenant_membership m
    JOIN %2$I.tenant t ON t.id = m.tenant_id
    JOIN %2$I."user" u ON u.id = m.user_id$v$, v_api, v_src);

  EXECUTE format($v$CREATE OR REPLACE VIEW %1$I.roles_v1 WITH (security_barrier = true) AS
    SELECT r.id, r.public_id, r.tenant_id, t.public_id AS tenant_public_id, r.name, r.description,
           r.status::text AS status, r."system" AS is_system, r.attributes,
           r.created_at, r.updated_at, r.deleted_at
    FROM %2$I.role r JOIN %2$I.tenant t ON t.id = r.tenant_id$v$, v_api, v_src);

  EXECUTE format($v$CREATE OR REPLACE VIEW %1$I.user_roles_v1 WITH (security_barrier = true) AS
    SELECT ur.user_id, u.public_id AS user_public_id, ur.role_id, r.public_id AS role_public_id,
           ur.tenant_id, ur.expires_at, ur.created_at
    FROM %2$I.user_role ur
    JOIN %2$I."user" u ON u.id = ur.user_id
    JOIN %2$I.role r ON r.id = ur.role_id$v$, v_api, v_src);

  EXECUTE format($v$CREATE OR REPLACE VIEW %1$I.clients_v1 WITH (security_barrier = true) AS
    SELECT c.id, c.public_id, c.tenant_id, t.public_id AS tenant_public_id, c.client_id, c.name,
           c.type::text AS type, c.application_type::text AS application_type, c.status::text AS status,
           c.attributes, c.created_at, c.updated_at, c.deleted_at
    FROM %2$I.client c JOIN %2$I.tenant t ON t.id = c.tenant_id$v$, v_api, v_src);

  EXECUTE format($v$CREATE OR REPLACE VIEW %1$I.resources_v1 WITH (security_barrier = true) AS
    SELECT rs.id, rs.public_id, rs.tenant_id, t.public_id AS tenant_public_id, rs.identifier, rs.name,
           rs.description, rs.status::text AS status, rs.attributes, rs.created_at, rs.updated_at, rs.deleted_at
    FROM %2$I.resource_server rs JOIN %2$I.tenant t ON t.id = rs.tenant_id$v$, v_api, v_src);

  -- Rol lector: sin login (el integrador le da login o se lo otorga a su usuario). Tolerante: si no
  -- se puede crear, se avisa y se sigue.
  SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardian_reader') INTO v_role;
  IF NOT v_role THEN
    BEGIN
      CREATE ROLE guardian_reader NOLOGIN NOINHERIT;
      v_role := true;
    EXCEPTION WHEN insufficient_privilege OR duplicate_object THEN
      v_role := EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardian_reader');
      IF NOT v_role THEN
        RAISE WARNING 'guardian_reader no se creó (permisos insuficientes): créalo a mano, ver docs/guide/12-operacion.md';
      END IF;
    END;
  END IF;

  IF v_role THEN
    BEGIN
      EXECUTE format('REVOKE ALL ON SCHEMA %I FROM PUBLIC', v_api);
      EXECUTE format('GRANT USAGE ON SCHEMA %I TO guardian_reader', v_api);
      EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM PUBLIC', v_api);
      EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO guardian_reader', v_api);
    EXCEPTION WHEN insufficient_privilege THEN
      RAISE WARNING 'no se otorgaron los permisos de guardian_reader (permisos insuficientes): ver docs/guide/12-operacion.md';
    END;
  END IF;
END;
$migration$;
