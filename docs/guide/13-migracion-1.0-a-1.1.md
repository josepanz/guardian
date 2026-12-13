# 13. Migración 1.0 a 1.1

La 1.1 es compatible hacia atrás: lo que en 1.0 salía de variables de entorno sigue funcionando como valor por defecto. Este capítulo lista qué cambia, el orden de upgrade, los cambios de comportamiento a revisar, el rollback y la verificación. Los procedimientos operativos están en [12-operacion](12-operacion.md); las variables, en [03-configuracion](03-configuracion.md); el esquema de base de datos, en [02-base-de-datos](02-base-de-datos.md).

## 13.1 Qué cambia

| Área                        | En 1.0                                                                                            | En 1.1                                                                                                                                                                                                                                                                                                                                                        | Acción                                                                             |
| --------------------------- | ------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| Variables de conexión       | `DATABASE_URL`, `REDIS_URL`                                                                       | `GUARDIAN_DATABASE_URL`, `GUARDIAN_REDIS_URL`. Las viejas se aceptan como fallback con warning de deprecación; la propia gana si ambas existen                                                                                                                                                                                                                | Renombrar en compose, k8s, CI y scripts de migración                               |
| Auditoría de datos          | Solo `audit_event`                                                                                | Tabla `data_audit_log` y función `fn_guardian_data_audit()` por trigger en toda tabla con `change_signature`; columnas estándar (`created_by`, `last_changed_at`, `last_changed_by`, `changed_reason`, `aud_version`, `checksum`, `change_signature`); anclaje periódico en `audit_event`; `GET .../data-audit` y `POST /v1/admin/platform/data-audit/verify` | Aplicar migraciones; definir retención y anclaje                                   |
| Borrado                     | Mezcla de físico y lógico                                                                         | Borrado lógico uniforme (`status` y `deleted_at`), índices únicos parciales, `?includeDeleted=true`, `PATCH status` y `POST .../:id/restore`                                                                                                                                                                                                                  | Revisar integraciones que esperaban un 404 tras un `DELETE` o reutilizaban nombres |
| Política de login           | Solo variables `LOGIN_*`                                                                          | Por tenant (`GET/PUT /v1/admin/tenants/:tenantId/login-policy`) y de plataforma (`/v1/admin/platform/login-policy`); la base manda y, si no hay, la variable                                                                                                                                                                                                  | Opcional                                                                           |
| Proveedores de notificación | Solo `NOTIFY_*`                                                                                   | Tabla `notification_provider` con CRUD, prueba de envío y secretos de solo escritura; sin ninguno activo se usa el entorno                                                                                                                                                                                                                                    | Opcional                                                                           |
| Branding                    | Tokens básicos                                                                                    | Tokens ampliados, overrides por pantalla (`screens.<screenId>`), textos de notificación, branding de plataforma (`PUT /v1/admin/platform/branding`, `GET /v1/platform/branding`)                                                                                                                                                                              | Opcional. Ver [THEMING.md](../THEMING.md)                                          |
| Eventos de seguridad        | Texto libre por acción                                                                            | Catálogo cerrado de códigos, `name`/`description` es/en, `detail` tipado, `trace_id`, canonicalización `v2` (columnas `code`, `detail`, `canon_version`)                                                                                                                                                                                                      | Los eventos viejos verifican igual                                                 |
| Administración              | Clientes OAuth, emisores de confianza, webhooks, claves de firma y purga solo por SQL, seed o CLI | API y pantallas con permisos propios, borrado lógico y restore (`/clients`, `/trusted-issuers`, `/webhooks`, `/v1/admin/signing-keys`, `/v1/admin/maintenance/purge`), política de doble control por tenant, reglas `map` de atributos a roles y claims y seed ejecutable `guardian-seed`                                                                     | Migración `20261223000000_admin_gaps`; ver 13.2                                    |
| Master key                  | `env`, `file`, `pkcs11`                                                                           | Se suma `db` (ROOT cifradas en `master_key_version.wrapped_root` con una KEK externa), rotación por API con maker-checker y CLI `guardian-kek-rewrap`                                                                                                                                                                                                         | Opcional. Ver [MIGRATION-MASTER-KEY-DB.md](../MIGRATION-MASTER-KEY-DB.md)          |
| admin-console y login-ui    | Estilos fijos                                                                                     | Pantallas nuevas (política de login, proveedores, master keys, branding, auditoría de datos), branding por CSSOM, modo oscuro                                                                                                                                                                                                                                 | Actualizar imágenes                                                                |
| Tema y CSP                  | CSP fija en la imagen                                                                             | `/theme/custom.css` montable, y CSP armada al arrancar con `GUARDIAN_CSP_FONT_ORIGINS`, `GUARDIAN_CSP_STYLE_ORIGINS` y `GUARDIAN_CSP_IMG_ORIGINS`                                                                                                                                                                                                             | Ver cambios de comportamiento                                                      |

Migraciones nuevas (en orden): `20261220000000_data_audit`, `20261220000100_soft_delete`, `20261221000000_login_policy`, `20261221000100_notification_provider`, `20261221000200_audit_event_v2`, `20261221000300_soft_delete_pending`, `20261222000000_master_key_db`, `20261222000100_master_key_single_pending` y `20261222000200_master_key_audit_escrow`.

## 13.2 Cambios de comportamiento a revisar

1. **`img-src` ya no acepta cualquier `https:`.** Si el logo o el favicon de tu branding viven en otro origen, agregalo a `GUARDIAN_CSP_IMG_ORIGINS` en los contenedores de login-ui y admin-console; si no, el navegador lo bloquea.
2. **Fuentes y estilos externos** requieren el origen en `GUARDIAN_CSP_FONT_ORIGINS` / `GUARDIAN_CSP_STYLE_ORIGINS` (CSP de la UI) y, para `fontCssUrl`, también en `GUARDIAN_BRANDING_FONT_ORIGINS` (auth-server, solo https).
3. **`DELETE` es lógico.** El registro sigue existiendo con `deleted_at`; los listados lo excluyen salvo `includeDeleted=true` (con permiso de auditoría). Borrar un permiso asignado devuelve 409.
4. **Branding más estricto.** Los `PUT` validan contraste AA (4.5:1 de `text` sobre `bg` y `surface`) y devuelven 422 si no cumple; un branding de 1.0 con colores de bajo contraste deberá corregirse al volver a guardarlo.
5. **Nuevos permisos** (`data-audit:read`, `data-audit:verify`, `master-keys:*`, `notification-providers:*` y los de login policy y branding de plataforma). Los operadores de plataforma deben recibirlos explícitamente: los tenants nuevos no los reciben.
6. **Escrituras sensibles con maker-checker** (secretos de proveedores, master keys) si `MAKER_CHECKER_ENABLED=true`.
7. **Permisos de administración nuevos** (`clients:*` ya existía; se suman `trusted-issuers:*` y `webhooks:*` en el catálogo de tenant, y `signing-keys:read|rotate|retire` y `maintenance:purge` en el de plataforma). Los roles `admin` ya existentes **no** los reciben solos: reejecutá `guardian-seed` en el tenant de plataforma o asignalos por la API de roles. La migración da de baja el comodín viejo `signing-keys:*`, que era de tenant: sin eso, cualquier administrador de tenant habría heredado el control de las claves de firma globales. Si lo habías asignado a mano a un rol, ahora rige el permiso de plataforma nuevo.
8. **Reglas `map` y claims en tokens.** Son opcionales y están apagadas por defecto: sin `GUARDIAN_MAPPED_CLAIMS_ALLOWED` ninguna regla puede agregar claims y los tokens no cambian.
9. **Webhooks y emisores con borrado lógico.** Sus únicos pasan a parciales (`WHERE deleted_at IS NULL`); una `secret_generation` nueva (por defecto 1) hace que los webhooks existentes sigan firmando con la misma clave.
10. **`MASTER_KEY_PROVIDER=pkcs11` falla el arranque con un mensaje claro** en vez de cargar y fallar tarde; no cambia nada para quien no lo usa (nunca estuvo implementado).
11. **Triggers en la base.** Toda escritura directa por SQL a tablas de configuración queda registrada con actor `system:<application_name>`; las migraciones que agreguen tablas auditadas deben terminar con `SELECT fn_guardian_data_audit_sync();`. Con un usuario de base dedicado, asegurate de que pueda ejecutar las funciones de las migraciones ([02-base-de-datos](02-base-de-datos.md)).

## 13.3 Orden de upgrade

```mermaid
flowchart TD
  A[1. Backup de la base y custodia de la master key] --> B[2. Renombrar variables GUARDIAN_DATABASE_URL y GUARDIAN_REDIS_URL]
  B --> C[3. Job de migraciones con la imagen 1.1: prisma migrate deploy]
  C --> D[4. Rolling del auth-server, maxUnavailable 0]
  D --> E[5. UIs: login-ui y admin-console 1.1 + variables CSP]
  E --> F[6. CronJobs: purga y master-keys-sync]
  F --> G[7. Verificación posterior]
  G --> H{Opcional: migrar master key a db}
```

Las migraciones son aditivas (expand): durante el rolling conviven pods 1.0 y 1.1 sin romperse. Las migraciones nunca corren en el arranque del server.

```bash
# 1. backup (la master key se custodia aparte, nunca con el dump)
pg_dump --format=custom --file=guardian-pre-1.1.dump "$GUARDIAN_DATABASE_URL"

# 3. migraciones con la conexión directa (no el pooler)
kubectl -n guardian-prod delete job guardian-migrate --ignore-not-found   # los Jobs son inmutables
kubectl apply -k deploy/k8s/overlays/prod
kubectl -n guardian-prod logs job/guardian-migrate
kubectl -n guardian-prod rollout status deploy/guardian-auth-server
```

Con Docker Compose: actualizar el tag, `docker compose --profile full up -d --build` (el servicio `migrate` corre antes que el server).

Variables a renombrar en el ConfigMap y los Secrets:

```yaml
# antes
DATABASE_URL: postgresql://guardian:change-me@db.example.com:5432/guardian
REDIS_URL: redis://redis.example.com:6379
# después
GUARDIAN_DATABASE_URL: postgresql://guardian:change-me@db.example.com:5432/guardian
GUARDIAN_REDIS_URL: redis://redis.example.com:6379
```

## 13.4 Verificación posterior

```bash
curl -fsS https://auth.example.com/health/ready
curl -s  https://auth.example.com/.well-known/jwks.json
psql "$GUARDIAN_DATABASE_URL" -c "SELECT migration_name, finished_at FROM _prisma_migrations ORDER BY 1 DESC LIMIT 9;"
psql "$GUARDIAN_DATABASE_URL" -c "SELECT count(*) FROM data_audit_log;"
curl -fsS -X POST https://auth.example.com/v1/admin/platform/data-audit/verify -H "Authorization: Bearer $ADMIN_TOKEN"
```

Checklist:

- [ ] Sin warnings de deprecación (`DATABASE_URL`/`REDIS_URL`) en el log del arranque.
- [ ] `/health/ready` en 200 con `database`, `signingKey` (y `redis`) en `up`.
- [ ] Las 9 migraciones nuevas con `finished_at` no nulo.
- [ ] `data_audit_log` recibe filas al editar una entidad desde la consola, y `data-audit/verify` responde `ok`.
- [ ] `POST /v1/admin/tenants/:tenantId/audit/verify` responde `ok` (eventos `v1` y `v2` mezclados).
- [ ] Login y refresh de un cliente real funcionan; los adapters siguen validando con la JWKS.
- [ ] El logo, favicon y fuentes de la UI cargan (si no, revisar `GUARDIAN_CSP_*_ORIGINS`).
- [ ] CronJobs `guardian-purge` y `guardian-master-keys-retire` completan sin error.
- [ ] Los operadores de plataforma tienen los permisos nuevos que necesitan.

## 13.5 Migrar la master key de `env`/`file` a `db` (opcional)

Es un paso independiente que se hace después de estabilizar la 1.1. Conserva ROOT, versiones, estados y KCV, así que no hay que re-cifrar nada. El procedimiento completo (montar la KEK, `master-key-import.js --dry-run`, importar, cambiar la configuración y verificar) está en [MIGRATION-MASTER-KEY-DB.md](../MIGRATION-MASTER-KEY-DB.md); la jerarquía KEK, ROOT y claves derivadas, en [SECURITY-MODEL.md](../SECURITY-MODEL.md). Después de pasar a `db`, la KEK pasa a ser el secreto crítico del backup ([12-operacion](12-operacion.md)).

## 13.6 Rollback

- **Antes de migrar la base:** volver a desplegar las imágenes 1.0. Es seguro.
- **Después de migrar:** las migraciones son aditivas (las columnas nuevas tienen valor por defecto o admiten nulos), así que en principio los pods 1.0 siguen funcionando contra el esquema 1.1; probalo en QA antes de depender de esto. Sin embargo, los triggers de auditoría siguen activos: las escrituras de 1.0 quedan registradas con actor `system:<application_name>`, sin motivo ni `traceId`. Es el rollback recomendado: solo se revierte la imagen y se conservan los datos.
- **Rollback de esquema:** no hay migraciones `down`. Si es imprescindible, restaurar el dump previo (`pg_restore --clean --if-exists`) y perder lo escrito desde entonces; es una decisión de incidente, no de rutina.
- Si ya cambiaste a `MASTER_KEY_PROVIDER=db`, volver a `env`/`file` exige que las ROOT originales sigan disponibles; no las destruyas hasta cerrar la ventana de rollback.
- Las variables `GUARDIAN_*` no rompen un pod 1.0 solo si mantenés también `DATABASE_URL` y `REDIS_URL`: durante la ventana de rollback conservá ambas.
