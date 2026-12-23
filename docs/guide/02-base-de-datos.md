# 2. Base de datos

guardian usa PostgreSQL con Prisma. Este capítulo cubre cómo ubicarlo respecto de tu sistema (tres topologías), el usuario de base, la cadena de conexión y cómo migrar y verificar. Cómo se despliega todo lo demás está en [1. Instalación](01-instalacion.md).

## Qué crea guardian

Las migraciones (carpeta `node/apps/auth-server/prisma/migrations`) crean, dentro del esquema configurado:

- 51 tablas con nombres en `snake_case` singular (`tenant`, `user`, `client`, `session`, `role`, `permission`, `api_client`, `signing_key`, `audit_event`, `data_audit_log`, `master_key_version`, `notification_provider`, `platform_setting`, `webhook_endpoint`, `webhook_event`, `webhook_delivery`...), más la tabla `_prisma_migrations` de Prisma.
- 24 tipos `ENUM` (`tenant_status`, `user_status`, `client_type`, `mfa_type`, `signing_alg`, `key_state`, `config_status`, etcétera).
- Funciones PL/pgSQL: `audit_event_append_only`, `fn_guardian_data_audit`, `fn_guardian_data_audit_log_guard`, `fn_guardian_data_audit_record_id`, `fn_guardian_data_audit_redact`, `fn_guardian_data_audit_row_hash` y `fn_guardian_data_audit_sync`.
- Triggers: `audit_event_no_update_delete`, `audit_event_no_truncate`, `data_audit_log_no_update_delete` y `data_audit_log_no_truncate` (ambas bitácoras son append-only), y un trigger `guardian_data_audit` por cada tabla de configuración con la columna `change_signature`.
- No usa extensiones (`CREATE EXTENSION`): los hashes salen de `sha256()` nativo de PostgreSQL 11 o superior.

Los identificadores se crean sin calificar el esquema y el bloque de sincronización de triggers filtra por `current_schema()`. Por eso guardian funciona en cualquier esquema, siempre que la conexión lo fije (parámetro `?schema=`).

## Elegir topología

```mermaid
flowchart TD
  q1{"Podés crear una base dedicada?"}
  q1 -->|"Si"| a["Base propia, esquema public"]
  q1 -->|"No, la base es de otro sistema"| b["Mismo servidor y base con schema=guardian (recomendada)"]
  b -.->|"Ultimo recurso"| c["Mismo esquema que el otro sistema (desaconsejado)"]
```

| Topología                                                   | Cadena                        | Cuándo                                                                         | Aislamiento                |
| ----------------------------------------------------------- | ----------------------------- | ------------------------------------------------------------------------------ | -------------------------- |
| Base propia                                                 | `.../guardian?schema=public`  | Podés pedir una base. Es lo más simple y aísla backups, permisos y extensiones | Total                      |
| Mismo servidor, esquema propio (recomendada para compartir) | `.../tu_base?schema=guardian` | La base ya existe y es de otro sistema                                         | Por esquema y por permisos |
| Mismo esquema (desaconsejado)                               | `.../tu_base?schema=public`   | Solo si no hay alternativa                                                     | Ninguno                    |

**Por qué se desaconseja compartir el esquema.** guardian crea tablas con nombres genéricos (`user`, `role`, `permission`, `session`, `client`, `tenant`...) y tipos como `user_status` o `client_type`, además de funciones `fn_guardian_*`. En un esquema compartido pueden chocar con tablas propias o de otro producto, un `DROP`/`ALTER` del otro sistema puede romper los triggers, y `prisma migrate` no distingue lo ajeno (si hay objetos que no conoce, pide un reset: nunca lo aceptes). Un esquema propio evita todo eso y deja un solo `DROP SCHEMA guardian CASCADE` para desinstalar.

### Mismo servidor con `?schema=guardian`

```sql
-- Como superusuario o dueño de la base
CREATE SCHEMA IF NOT EXISTS guardian AUTHORIZATION guardian_migrator;
```

Si no lo creás, `prisma migrate deploy` lo crea con el rol de migración (necesita `CREATE` sobre la base). La cadena queda:

```text
GUARDIAN_DATABASE_URL=postgresql://guardian_app:CAMBIAR@db.example.internal:5432/miapp?schema=guardian
```

Un test de integración (`node/apps/auth-server/test/integration/schema-guardian.int-spec.ts`) corre todas las migraciones y una suite representativa contra `?schema=guardian` en CI, para que esta topología siga soportada.

## Usuario dedicado con mínimo privilegio

Conviene separar dos roles: uno que migra (dueño del esquema) y otro que solo opera.

```sql
-- 1) Roles (contraseñas desde tu gestor de secretos)
CREATE ROLE guardian_migrator LOGIN PASSWORD 'CAMBIAR-1';
CREATE ROLE guardian_app      LOGIN PASSWORD 'CAMBIAR-2';

-- 2) Esquema propio, dueño del migrador
CREATE SCHEMA guardian AUTHORIZATION guardian_migrator;
REVOKE ALL ON SCHEMA guardian FROM PUBLIC;

-- 3) El migrador necesita conectarse y crear su esquema si no existe
GRANT CONNECT ON DATABASE miapp TO guardian_migrator, guardian_app;
GRANT CREATE ON DATABASE miapp TO guardian_migrator;   -- solo si migrate debe crear el esquema

-- 4) El rol de runtime: uso del esquema y DML sobre lo que cree el migrador
GRANT USAGE ON SCHEMA guardian TO guardian_app;
ALTER DEFAULT PRIVILEGES FOR ROLE guardian_migrator IN SCHEMA guardian
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO guardian_app;
ALTER DEFAULT PRIVILEGES FOR ROLE guardian_migrator IN SCHEMA guardian
  GRANT USAGE, SELECT ON SEQUENCES TO guardian_app;
ALTER DEFAULT PRIVILEGES FOR ROLE guardian_migrator IN SCHEMA guardian
  GRANT EXECUTE ON FUNCTIONS TO guardian_app;

-- 5) Para que search_path resuelva sin calificar en las sesiones del runtime
ALTER ROLE guardian_app SET search_path = guardian;
```

Qué necesita cada rol, según lo que hacen las migraciones:

| Rol      | Debe poder                                                                                                                                                                  |
| -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Migrador | `CREATE`/`ALTER`/`DROP` tablas, tipos, funciones y triggers en el esquema (es su dueño), leer y escribir `_prisma_migrations`, y crear triggers sobre tablas propias        |
| Runtime  | `SELECT`, `INSERT`, `UPDATE` y `DELETE` sobre las tablas, `USAGE` sobre las secuencias y `EXECUTE` sobre las funciones. No necesita `CREATE`, ni ser dueño, ni superusuario |

Los triggers de auditoría se ejecutan con los permisos del rol que escribe; por eso el runtime necesita insertar en `data_audit_log` (cubierto por el `GRANT` de tablas). Las tablas `audit_event` y `data_audit_log` rechazan `UPDATE`/`DELETE`/`TRUNCATE` por trigger aun para el dueño: la purga por retención usa una sesión explícita (`guardian.purge`) y no requiere más privilegios. Si no querés dos roles, usá uno solo dueño del esquema, pero perdés esa separación.

Con el mismo esquema `public` en Postgres 15 o superior, `public` ya no otorga `CREATE` a todos: tendrías que dar `GRANT CREATE ON SCHEMA public` al migrador, otra razón más para no usarlo.

## Cadena `GUARDIAN_DATABASE_URL`

```text
postgresql://USUARIO:CLAVE@HOST:5432/BASE?schema=guardian
```

- Esquemas válidos: `postgres://` y `postgresql://`. Los caracteres especiales de la clave van codificados en URL.
- `?schema=` fija el esquema en el que se crean y se consultan las tablas (por defecto `public`).
- Parámetros útiles de Prisma: `sslmode=require` o `sslmode=verify-full` para TLS, `connection_limit=<n>` y `pool_timeout=<s>`. Dimensioná `connection_limit` por pod contra el máximo de conexiones del servidor (réplicas del HPA por el límite).
- `DATABASE_URL` sigue aceptándose como fallback con warning, pero la propia gana siempre.
- El mismo valor lo usan el server, los CronJobs, el Job de migración y el seed. Para migrar usá una conexión directa (puerto 5432), no el pooler.

### Pooler (PgBouncer)

- Los advisory locks de guardian son transaccionales (`pg_try_advisory_xact_lock`) y el contexto de auditoría usa `set_config(..., true)` dentro de la transacción: ambos son compatibles con PgBouncer en modo `transaction`.
- Con PgBouncer en modo `transaction` agregá `pgbouncer=true` a la URL para que Prisma no use sentencias preparadas con nombre.
- `prisma migrate deploy` no funciona bien detrás de un pooler en modo transacción (usa advisory locks de sesión): corré las migraciones por la conexión directa.
- Cuando usás `?schema=` con un pooler, comprobá que el `search_path` llegue a la sesión; si no, fijalo por rol con `ALTER ROLE guardian_app SET search_path = guardian` como arriba.

## Comandos de migración

| Caso                            | Comando                                                                                                                                                         |
| ------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Imagen `migrate` (Docker o Job) | `docker run --rm -e GUARDIAN_DATABASE_URL=... ghcr.io/josepanz/guardian-auth-server-migrate` (equivale a `prisma migrate deploy --schema prisma/schema.prisma`) |
| Desde el repo                   | `cd node && pnpm --filter @josepanz/guardian-auth-server exec prisma migrate deploy`                                                                            |
| Estado                          | `pnpm --filter @josepanz/guardian-auth-server exec prisma migrate status`                                                                                       |

`pnpm --filter @josepanz/guardian-auth-server prisma:validate` y `prisma:generate` usan `scripts/prisma-placeholder-env.mjs`: si no hay `GUARDIAN_DATABASE_URL` ni `DATABASE_URL` inyectan una URL de ejemplo, porque solo validan o generan el cliente. No sirven para `migrate` ni `db seed`, que exigen la URL real.

Nunca ejecutes `prisma migrate dev` ni `migrate reset` contra una base compartida. Si `migrate deploy` reporta drift o un checksum distinto, parate: no resetees, revisá qué cambió.

## Verificar

```sql
-- Migraciones terminadas, ninguna fallida ni revertida
SELECT migration_name, finished_at, rolled_back_at
FROM guardian._prisma_migrations ORDER BY migration_name;

-- Tablas del esquema
SELECT tablename FROM pg_tables WHERE schemaname = 'guardian' ORDER BY 1;

-- Triggers append-only presentes
SELECT tgname FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'guardian' AND tgname LIKE '%no_update_delete';
```

Y desde la aplicación: `GET /health/ready` responde 200 solo si la base contesta. La verificación de las cadenas de auditoría está en [12. Operación](12-operacion.md).

## Compartir la base con tu propio sistema

Si otro sistema usa el mismo servidor y la misma base, **no leas las tablas de guardian**: la migración de la oleada 22 publica el esquema `guardian_api` con vistas de solo lectura y el rol `guardian_reader` (sin login). Tus tablas van en **tu** esquema, correlacionadas por el `public_id` de la persona. Contrato y reglas: [15.3](15-extender-guardian.md); operación y alta del rol: [12.13](12-operacion.md).
