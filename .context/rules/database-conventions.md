# Regla: base de datos (Prisma y PostgreSQL)

Aplica al `auth-server` (`node/apps/auth-server/prisma`).

## Esquema

- Tablas en `snake_case` plural (`signing_key`, `refresh_token`, `captcha_redemption`) mapeadas con `@@map`; modelos Prisma en `PascalCase` singular.
- Clave primaria `id` UUID v7 (ordenable por tiempo) salvo tablas de unión. Todas las tablas llevan `created_at`, `updated_at` y, si aplica, `tenant_id` con índice.
- **Multi-tenant:** toda consulta de negocio filtra por `tenant_id`; las claves únicas de negocio son compuestas con `tenant_id`.
- Enums para estados cerrados (`active`, `verify-only`, `retired`; `status` de credenciales) y `text` con restricción para lo que crece.
- **Secretos en reposo:** columnas cifradas con GEE-1, contexto `<tabla>.<columna>` y `recordId` en el AAD. Nunca texto plano; nunca el secreto de una API key en modo derivado.
- Tokens opacos se guardan como `HMAC(SK(...), token)`, no el valor ni un SHA-256 pelado.
- Fechas `timestamptz` en UTC (ver `datetime.md`).
- Auditoría `audit_event` append-only con hash encadenado; sin `UPDATE` ni `DELETE` (revocar permisos a nivel de rol de DB cuando sea posible).

## Migraciones

- Siempre con `prisma migrate dev` y migraciones SQL revisadas; nunca `db push` fuera de pruebas descartables.
- Migraciones **compatibles hacia atrás** (expand y contract): agregar, migrar datos, y recién después quitar. Despliegue con Job de migraciones separado, nunca en el arranque de la app.
- Una migración con checksum modificado se corrige en `_prisma_migrations`; no se resetea una base compartida.
- Índices nuevos en tablas grandes con `CREATE INDEX CONCURRENTLY` (migración manual).

## Auditoría de datos

- Toda tabla de configuración lleva las columnas estándar (`created_by`, `last_changed_at`, `last_changed_by`, `changed_reason`, `aud_version`, `checksum`, `change_signature`) y el trigger `fn_guardian_data_audit` (la migración termina con `SELECT fn_guardian_data_audit_sync();`). El código de la aplicación no escribe esas columnas.
- Las mutaciones de administración corren dentro de un contexto de auditoría (`runWithAuditContext`, lo abre el interceptor global; en jobs y CLI, `withAuditContext`). Un `await` de Prisma debe ocurrir dentro del contexto: sus promesas son perezosas.
- Una columna con secretos o derivados de secretos termina en `_hash`, `_block` o `_encrypted`, empieza con `secret` o se agrega a `data_audit_redaction`.

## Consultas y transacciones

- **Transacción obligatoria** para escrituras en más de una tabla (`prisma.$transaction`).
- Detección de reuso del refresh token y canje de captcha: sentencia **condicional atómica** (`updateMany where usedAt is null`, o `INSERT` con restricción única); si `count = 0`, es reuso. Prohibido leer y luego escribir.
- Sin SQL crudo salvo necesidad demostrada (y siempre parametrizado con `Prisma.sql`); nunca interpolar strings.
- Evitar N+1: `include`/`select` explícitos o consultas por lote; ante sospecha, `EXPLAIN (ANALYZE, BUFFERS)` y sugerir índices en el PR.
- Paginación por cursor en listados; límites máximos por defecto.
- Purga de datos expirados y retiro de master keys por CronJob idempotente.

## Datos y privacidad

- Minimizar PII; enmascarar al registrar (`ledger` de notificaciones guarda destinatario enmascarado).
- Los fixtures y seeds no contienen datos reales ni dominios reales (`example.com`).
