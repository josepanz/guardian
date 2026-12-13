-- Oleada 14f: permisos nuevos para los administradores que ya existen (revisado a mano).
-- Una actualización 1.0 -> 1.1 no debe exigir un re-seed: los roles `admin` de sistema ya creados reciben
-- los permisos que la administración completa agregó; los tenants nuevos los reciben del catálogo.
-- Los cambios los registra el trigger de auditoría de datos con el actor `system:migration`.

SELECT set_config('guardian.actor', 'system:migration', true), set_config('guardian.reason', 'permisos de la administración completa (14f)', true);

-- 1. Permisos de TENANT: los reciben todos los roles `admin` de sistema.
INSERT INTO "permission" ("id", "key", "updated_at")
SELECT gen_random_uuid(), k, CURRENT_TIMESTAMP
FROM (VALUES ('trusted-issuers:*'), ('webhooks:*'), ('maker-checker:*'), ('clients:*')) AS v(k)
WHERE NOT EXISTS (SELECT 1 FROM "permission" p WHERE p."key" = v.k AND p."deleted_at" IS NULL);

INSERT INTO "role_permission" ("role_id", "permission_id")
SELECT r."id", p."id"
FROM "role" r
JOIN "permission" p ON p."key" IN ('trusted-issuers:*', 'webhooks:*', 'maker-checker:*', 'clients:*') AND p."deleted_at" IS NULL
WHERE r."system" = TRUE AND r."name" = 'admin' AND r."deleted_at" IS NULL
ON CONFLICT DO NOTHING;

-- 2. Permisos de PLATAFORMA (claves de firma globales y purga): NO se reparten a cada admin de tenant
-- (verían las claves de todos). Los reciben solo los `admin` de sistema que YA operan la plataforma, es
-- decir, los que ya tienen un permiso de plataforma (`platform-settings:read` o `master-keys:read`).
INSERT INTO "permission" ("id", "key", "updated_at")
SELECT gen_random_uuid(), k, CURRENT_TIMESTAMP
FROM (VALUES ('signing-keys:read'), ('signing-keys:rotate'), ('signing-keys:retire'), ('maintenance:purge')) AS v(k)
WHERE NOT EXISTS (SELECT 1 FROM "permission" p WHERE p."key" = v.k AND p."deleted_at" IS NULL);

INSERT INTO "role_permission" ("role_id", "permission_id")
SELECT r."id", p."id"
FROM "role" r
JOIN "permission" p ON p."key" IN ('signing-keys:read', 'signing-keys:rotate', 'signing-keys:retire', 'maintenance:purge') AND p."deleted_at" IS NULL
WHERE r."system" = TRUE AND r."name" = 'admin' AND r."deleted_at" IS NULL
  AND EXISTS (
    SELECT 1
    FROM "role_permission" rp
    JOIN "permission" held ON held."id" = rp."permission_id" AND held."deleted_at" IS NULL
    WHERE rp."role_id" = r."id" AND held."key" IN ('platform-settings:read', 'master-keys:read')
  )
ON CONFLICT DO NOTHING;

SELECT fn_guardian_data_audit_sync();
