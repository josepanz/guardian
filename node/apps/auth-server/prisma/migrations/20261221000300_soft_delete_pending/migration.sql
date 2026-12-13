-- Oleada 14b: borrado lógico de sources M2M y sitios de captcha (completa la 14a). Revisado a mano.
-- Compatible hacia atrás: columna nulable. Lo que ya estaba `revoked` por un DELETE de la API pasa a
-- tener `deleted_at` (el listado por defecto deja de mostrarlo; `includeDeleted` lo muestra).
-- Los cambios los registra el trigger de auditoría de datos con el actor `system:migration`.

SELECT set_config('guardian.actor', 'system:migration', true), set_config('guardian.reason', 'borrado lógico de lo ya revocado', true);

ALTER TABLE "source" ADD COLUMN "deleted_at" TIMESTAMPTZ(3);
ALTER TABLE "captcha_site" ADD COLUMN "deleted_at" TIMESTAMPTZ(3);

UPDATE "source" SET "deleted_at" = "updated_at" WHERE "status" = 'revoked';
UPDATE "captcha_site" SET "deleted_at" = "updated_at" WHERE "status" = 'revoked';

-- Permisos de tenant nuevos de la oleada 14b para los roles `admin` de sistema que ya existen (los
-- tenants nuevos los reciben del catálogo al aprovisionarse). Los permisos de plataforma no se
-- otorgan por migración: los asigna quien opera la plataforma.
INSERT INTO "permission" ("id", "key", "updated_at")
SELECT gen_random_uuid(), k, CURRENT_TIMESTAMP
FROM (VALUES ('login-policy:*'), ('branding:*')) AS v(k)
WHERE NOT EXISTS (SELECT 1 FROM "permission" p WHERE p."key" = v.k AND p."deleted_at" IS NULL);

INSERT INTO "role_permission" ("role_id", "permission_id")
SELECT r."id", p."id"
FROM "role" r
JOIN "permission" p ON p."key" IN ('login-policy:*', 'branding:*') AND p."deleted_at" IS NULL
WHERE r."system" = TRUE AND r."name" = 'admin' AND r."deleted_at" IS NULL
ON CONFLICT DO NOTHING;

SELECT fn_guardian_data_audit_sync();
