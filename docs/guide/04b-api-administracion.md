# 4b. API de administración

Referencia de **todos** los endpoints de administración del auth-server (`/v1/admin/...`), leídos de los controllers reales en `node/apps/auth-server/src/api/admin`. Los endpoints públicos (OAuth, OIDC, credenciales, captcha, cuenta propia) están en [4a. API pública](04a-api-publica.md); los flujos completos, en [5. Flujos](05-flujos.md); las pantallas que consumen esta API, en [6. Pantallas](06-pantallas.md); las variables de entorno mencionadas, en [3. Configuración](03-configuracion.md).

## 1. Convenciones comunes

| Tema              | Regla                                                                                                                                                                                                                                                                                                                                    |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Autenticación     | `Authorization: Bearer <access_token>` de un **usuario** (no de un cliente M2M) emitido para la audiencia de administración: `ADMIN_API_AUDIENCE`, por defecto `<ISSUER_URL>/v1/admin`. Alternativa: cookie de sesión BFF, con `X-CSRF-Token` y `Origin` válidos en métodos que no son GET/HEAD/OPTIONS.                                 |
| Tenant en la ruta | `:tenantId` es el **id público** del tenant (campo `id` de `TenantView`), no el slug. Quien llama debe ser miembro de ese tenant; si no lo es (o no existe) la respuesta es **404**, nunca 403 (anti-BOLA).                                                                                                                              |
| Permisos          | Cada ruta declara `@RequirePermissions`. Se evalúan en el tenant de la ruta. Las rutas **de plataforma** (`/v1/admin/master-keys`, `/v1/admin/notification-providers`, `/v1/admin/platform/...`) no llevan `:tenantId`: se evalúan en el **tenant de origen** de quien llama. Un test e2e falla si una ruta queda sin permiso declarado. |
| Ids               | Todos los ids expuestos son públicos y opacos; los ids internos no salen nunca.                                                                                                                                                                                                                                                          |
| Paginación        | `?limit=` (1 a 100, default 50) y `?cursor=` (opaco, máx. 128 caracteres). Respuesta `{ "items": [...], "nextCursor": "..." \| null }`. Auditoría usa `before`/`nextBefore` (ver sección 10).                                                                                                                                            |
| Borrado lógico    | `DELETE` marca `deletedAt` y `status`. Los listados lo excluyen; `?includeDeleted=true` lo incluye y exige además el permiso `audit:read` en el tenant (si falta: 403, no se degrada en silencio). `POST .../restore` revierte.                                                                                                          |
| Validación        | `whitelist` + `forbidNonWhitelisted`: un campo no declarado es **400** y el valor recibido nunca se refleja.                                                                                                                                                                                                                             |
| Secretos          | Se muestran **una sola vez** (alta o regeneración). Ninguna respuesta de lectura devuelve secretos; solo indicadores (`hasSecret`, `secretConfigured`, `hint`).                                                                                                                                                                          |

### 1.1 Formato de error

Los errores son `application/problem+json` (RFC 9457) con cuerpo mínimo; nunca hay stack, mensaje interno ni eco del dato recibido.

```json
{
  "type": "about:blank",
  "title": "Entidad no procesable",
  "status": 422,
  "code": "CLIENT_SETTINGS_INVALID",
  "reasons": ["IP_REQUIRED"],
  "traceId": "7d3c5b1e9a2f4c60"
}
```

| Estado | Cuándo                                                                                                                                                                                                                                                    |
| ------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 400    | Campo desconocido, tipo o rango inválido (class-validator), cursor mal formado, parámetro de ruta no numérico (`:version`).                                                                                                                               |
| 401    | Token ausente, inválido, vencido, de otra audiencia, sesión revocada, o **step-up** requerido. Siempre con `WWW-Authenticate`.                                                                                                                            |
| 403    | Falta el permiso (`PERMISSION_DENIED` en la auditoría) o se pidió `includeDeleted` sin `audit:read`.                                                                                                                                                      |
| 404    | No existe, está borrado o pertenece a otro tenant.                                                                                                                                                                                                        |
| 409    | Conflicto de estado: nombre duplicado, auto-operación (desactivarse o borrarse a uno mismo), recurso en uso, rol `system` protegido, pedido de maker-checker ya decidido o vencido, transición inválida (por ejemplo restaurar algo que no está borrado). |
| 422    | Regla de negocio corregible. Lleva `code` y `reasons` de un conjunto cerrado.                                                                                                                                                                             |
| 429    | Límite de frecuencia (`Retry-After`), por ejemplo el envío de prueba de un proveedor.                                                                                                                                                                     |

### 1.2 Step-up (RFC 9470)

Algunas rutas exigen `acr` de MFA y una autenticación de hace como máximo **900 s**. Si el token no alcanza:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="insufficient_user_authentication", error_description="A different authentication level or a more recent authentication is required", acr_values="mfa", max_age="900"
```

El cliente debe repetir el flujo de autorización con esos parámetros (ver [5. Flujos](05-flujos.md), step-up). En la tabla de abajo, **SU** marca las rutas con step-up y **MC** las que pueden terminar en un pedido de maker-checker (**202**).

### 1.3 Variables usadas en los ejemplos

```bash
export ISSUER="https://auth.example.com"
export TOKEN="eyJ...token-de-administrador..."   # access token de usuario, audiencia <ISSUER>/v1/admin
export T="V1StGXR8_Z5jdHi6B-myT"                    # id público del tenant
```

## 2. Tabla resumen

### 2.1 Por tenant (`/v1/admin/tenants/:tenantId/...`)

| Método    | Ruta                                                       | Permiso                                           | Notas                                                                             |
| --------- | ---------------------------------------------------------- | ------------------------------------------------- | --------------------------------------------------------------------------------- |
| GET       | `/v1/admin/tenants`                                        | `tenants:read`                                    | `includeDeleted`                                                                  |
| POST      | `/v1/admin/tenants`                                        | `tenants:create`                                  | SU, MC (201 o 202)                                                                |
| POST      | `/v1/admin/tenants/:deletedTenant/restore`                 | `tenants:update`                                  | SU                                                                                |
| GET       | `/v1/admin/tenants/:tenantId`                              | `tenants:read`                                    |                                                                                   |
| PATCH     | `/v1/admin/tenants/:tenantId`                              | `tenants:update`                                  | SU                                                                                |
| DELETE    | `/v1/admin/tenants/:tenantId`                              | `tenants:delete`                                  | 204, lógico                                                                       |
| GET       | `.../memberships`                                          | `memberships:read`                                |                                                                                   |
| PUT       | `.../memberships/:userId`                                  | `memberships:create`                              | 204                                                                               |
| DELETE    | `.../memberships/:userId`                                  | `memberships:delete`                              | 204                                                                               |
| PATCH     | `.../memberships/:userId`                                  | `memberships:update`                              | atributos de la membresía (§25)                                                   |
| GET       | `.../attribute-definitions`                                | `attributes:read`                                 | `entity`, `includeDeleted` (§25)                                                  |
| POST      | `.../attribute-definitions`                                | `attributes:write`                                | 201 (§25)                                                                         |
| GET       | `.../attribute-definitions/:id`                            | `attributes:read`                                 |                                                                                   |
| PATCH     | `.../attribute-definitions/:id`                            | `attributes:write`                                | no cambia entidad, clave ni tipo                                                  |
| DELETE    | `.../attribute-definitions/:id`                            | `attributes:write`                                | 204, lógico                                                                       |
| POST      | `.../attribute-definitions/:id/restore`                    | `attributes:write`                                | 409 si la clave la ocupa otra viva                                                |
| GET       | `.../users`                                                | `users:read`                                      | `includeDeleted`                                                                  |
| POST      | `.../users`                                                | `users:create`                                    | 201                                                                               |
| POST      | `.../users/import`                                         | `users:import`                                    | SU, importación masiva, 200 (§5.3)                                                |
| GET       | `.../users/:userId`                                        | `users:read`                                      |                                                                                   |
| PATCH     | `.../users/:userId`                                        | `users:update`                                    |                                                                                   |
| DELETE    | `.../users/:userId`                                        | `users:delete`                                    | 204, lógico                                                                       |
| POST      | `.../users/:userId/restore`                                | `users:update`                                    | vuelve `disabled`                                                                 |
| PUT       | `.../users/:userId/roles/:roleId`                          | `roles:assign`                                    | MC (200 o 202)                                                                    |
| DELETE    | `.../users/:userId/roles/:roleId`                          | `roles:assign`                                    | 204                                                                               |
| POST      | `.../users/:userId/permissions`                            | `permissions:assign`                              | MC (201 o 202)                                                                    |
| DELETE    | `.../users/:userId/permissions/:permissionId`              | `permissions:assign`                              | 204                                                                               |
| GET       | `.../roles`                                                | `roles:read`                                      | `includeDeleted`                                                                  |
| POST      | `.../roles`                                                | `roles:create`                                    | 201                                                                               |
| GET       | `.../roles/:roleId`                                        | `roles:read`                                      |                                                                                   |
| PATCH     | `.../roles/:roleId`                                        | `roles:update`                                    |                                                                                   |
| PUT       | `.../roles/:roleId/permissions`                            | `roles:update`                                    | reemplaza el conjunto                                                             |
| POST      | `.../roles/:roleId/restore`                                | `roles:update`                                    |                                                                                   |
| DELETE    | `.../roles/:roleId`                                        | `roles:delete`                                    | 204                                                                               |
| GET       | `.../identity-sources`                                     | `identity-sources:read`                           | `includeDeleted`                                                                  |
| POST      | `.../identity-sources`                                     | `identity-sources:create`                         | SU, 201                                                                           |
| GET       | `.../identity-sources/:sourceId`                           | `identity-sources:read`                           |                                                                                   |
| PATCH     | `.../identity-sources/:sourceId`                           | `identity-sources:update`                         | SU                                                                                |
| DELETE    | `.../identity-sources/:sourceId`                           | `identity-sources:delete`                         | 204                                                                               |
| GET       | `.../identity-sources/:sourceId/rules`                     | `identity-sources:read`                           | `includeDeleted`                                                                  |
| POST      | `.../identity-sources/:sourceId/rules`                     | `identity-sources:update`                         | 201                                                                               |
| PATCH     | `.../identity-sources/:sourceId/rules/:ruleId`             | `identity-sources:update`                         |                                                                                   |
| DELETE    | `.../identity-sources/:sourceId/rules/:ruleId`             | `identity-sources:update`                         | 204                                                                               |
| GET       | `.../identity-sources/:sourceId/map-rules`                 | `identity-sources:read`                           | `includeDeleted`                                                                  |
| POST      | `.../identity-sources/:sourceId/map-rules`                 | `identity-sources:update`                         | SU, 201                                                                           |
| PATCH     | `.../identity-sources/:sourceId/map-rules/:ruleId`         | `identity-sources:update`                         | SU                                                                                |
| DELETE    | `.../identity-sources/:sourceId/map-rules/:ruleId`         | `identity-sources:update`                         | 204                                                                               |
| POST      | `.../identity-sources/:sourceId/map-rules/:ruleId/restore` | `identity-sources:update`                         | vuelve inhabilitada                                                               |
| GET       | `.../clients`                                              | `clients:read`                                    | `includeDeleted`                                                                  |
| POST      | `.../clients`                                              | `clients:create`                                  | SU, 201, secreto una vez                                                          |
| GET       | `.../clients/:clientId`                                    | `clients:read`                                    |                                                                                   |
| PATCH     | `.../clients/:clientId`                                    | `clients:update`                                  | SU                                                                                |
| PATCH     | `.../clients/:clientId/status`                             | `clients:update`                                  | `active` o `suspended`                                                            |
| DELETE    | `.../clients/:clientId`                                    | `clients:delete`                                  | 204, lógico, revoca credenciales                                                  |
| POST      | `.../clients/:clientId/restore`                            | `clients:update`                                  | vuelve `suspended` y sin credenciales                                             |
| GET       | `.../clients/:clientId/resource-permissions`               | `clients:read`                                    | 20f: permisos de recursos que llevan sus tokens `client_credentials`, por recurso |
| POST      | `.../clients/:clientId/secret`                             | `clients:update`                                  | SU, rota, `graceSeconds`, secreto una vez                                         |
| POST      | `.../clients/:clientId/jwks`                               | `clients:update`                                  | SU, 201, agrega una clave pública                                                 |
| POST      | `.../clients/:clientId/jwks/:kid/retire`                   | `clients:update`                                  | `graceSeconds`                                                                    |
| GET       | `.../trusted-issuers`                                      | `trusted-issuers:read`                            | `includeDeleted`                                                                  |
| POST      | `.../trusted-issuers`                                      | `trusted-issuers:create`                          | SU, 201                                                                           |
| GET       | `.../trusted-issuers/:issuerId`                            | `trusted-issuers:read`                            |                                                                                   |
| PATCH     | `.../trusted-issuers/:issuerId`                            | `trusted-issuers:update`                          | SU, reemplaza la JWKS si se envía                                                 |
| PATCH     | `.../trusted-issuers/:issuerId/status`                     | `trusted-issuers:update`                          | `active` o `suspended`                                                            |
| DELETE    | `.../trusted-issuers/:issuerId`                            | `trusted-issuers:delete`                          | 204, lógico                                                                       |
| POST      | `.../trusted-issuers/:issuerId/restore`                    | `trusted-issuers:update`                          | vuelve `suspended`                                                                |
| GET       | `.../email-rulesets`                                       | `email-rules:read`                                | `q`, `status`, `mode`, `includeDeleted`                                           |
| POST      | `.../email-rulesets`                                       | `email-rules:write`                               | 201                                                                               |
| POST      | `.../email-rulesets/validate-pattern`                      | `email-rules:read`                                | no guarda nada                                                                    |
| GET       | `.../email-rulesets/:code`                                 | `email-rules:read`                                | incluye `ineffective`                                                             |
| PATCH     | `.../email-rulesets/:code`                                 | `email-rules:write`                               | `status`, `mode` (+ `invertEffects`), `aliasPolicy`, `ownerClients`               |
| DELETE    | `.../email-rulesets/:code`                                 | `email-rules:write`                               | 204, lógico                                                                       |
| POST      | `.../email-rulesets/:code/restore`                         | `email-rules:write`                               | 409 si el `code` lo ocupa otro vivo                                               |
| POST      | `.../email-rulesets/:code/copy`                            | `email-rules:write`                               | 201                                                                               |
| GET       | `.../email-rules-flows`                                    | `email-rules:read`                                | reglas de email en los flujos propios (§21.1)                                     |
| PUT       | `.../email-rules-flows`                                    | `email-rules:write`                               | `register`, `adminCreate`: `{ ruleset, mode }`; reemplaza                         |
| POST      | `.../email-rulesets/:code/test`                            | `email-rules:read`                                | traza; `draftRule` opcional                                                       |
| GET       | `.../email-rulesets/:code/rules`                           | `email-rules:read`                                | `q`, `effect`, `target`, `operator`, `active`, `includeDeleted`                   |
| POST      | `.../email-rulesets/:code/rules`                           | `email-rules:write`                               | 201                                                                               |
| PATCH     | `.../email-rulesets/:code/rules/:ruleId`                   | `email-rules:write`                               |                                                                                   |
| DELETE    | `.../email-rulesets/:code/rules/:ruleId`                   | `email-rules:write`                               | 204, lógico                                                                       |
| POST      | `.../email-rulesets/:code/rules/:ruleId/restore`           | `email-rules:write`                               | vuelve inactiva                                                                   |
| POST      | `.../email-rulesets/:code/rules/import`                    | `email-rules:write`                               | `dryRun`; todo o nada                                                             |
| GET       | `.../email-rulesets/:code/rules/export`                    | `email-rules:read`                                | `text/csv`                                                                        |
| GET       | `.../webhooks`                                             | `webhooks:read`                                   | `includeDeleted`                                                                  |
| POST      | `.../webhooks`                                             | `webhooks:create`                                 | SU, 201, clave de firma una vez                                                   |
| GET       | `.../webhooks/:webhookId`                                  | `webhooks:read`                                   |                                                                                   |
| PATCH     | `.../webhooks/:webhookId`                                  | `webhooks:update`                                 |                                                                                   |
| PATCH     | `.../webhooks/:webhookId/status`                           | `webhooks:update`                                 | `active`, `paused` o `disabled`                                                   |
| POST      | `.../webhooks/:webhookId/rotate-secret`                    | `webhooks:update`                                 | SU, clave nueva una vez                                                           |
| DELETE    | `.../webhooks/:webhookId`                                  | `webhooks:delete`                                 | 204, lógico                                                                       |
| POST      | `.../webhooks/:webhookId/restore`                          | `webhooks:update`                                 | SU, vuelve `disabled` y rota la clave                                             |
| GET       | `.../webhooks/events`                                      | `webhooks:read`                                   | catálogo cerrado de eventos                                                       |
| GET       | `.../webhooks/:webhookId/deliveries`                       | `webhooks:read`                                   | `status`, `type`, `from`, `to`, `limit`, `cursor`                                 |
| GET       | `.../webhooks/:webhookId/deliveries/:deliveryId`           | `webhooks:read`                                   | metadatos y cuerpo del evento                                                     |
| POST      | `.../webhooks/:webhookId/deliveries/:deliveryId/redeliver` | `webhooks:update`                                 | 202, entrega nueva del mismo evento                                               |
| POST      | `.../webhooks/:webhookId/test`                             | `webhooks:update`                                 | 202, evento `webhook.test`                                                        |
| GET       | `.../consumers`                                            | `consumers:read`                                  | `includeDeleted`                                                                  |
| POST      | `.../consumers`                                            | `consumers:create`                                | 201                                                                               |
| GET/PATCH | `.../consumers/:consumerId`                                | `consumers:read` / `consumers:update`             |                                                                                   |
| DELETE    | `.../consumers/:consumerId`                                | `consumers:delete`                                | 204                                                                               |
| POST      | `.../consumers/:consumerId/restore`                        | `consumers:update`                                |                                                                                   |
| GET       | `.../sources`                                              | `sources:read`                                    | `includeDeleted`                                                                  |
| POST      | `.../sources`                                              | `sources:create`                                  | 201                                                                               |
| GET/PATCH | `.../sources/:sourceId`                                    | `sources:read` / `sources:update`                 |                                                                                   |
| DELETE    | `.../sources/:sourceId`                                    | `sources:delete`                                  | 204                                                                               |
| POST      | `.../sources/:sourceId/restore`                            | `sources:update`                                  |                                                                                   |
| GET       | `.../client-profiles`                                      | `client-profiles:read`                            | `includeDeleted`                                                                  |
| POST      | `.../client-profiles`                                      | `client-profiles:create`                          | 201                                                                               |
| GET/PATCH | `.../client-profiles/:profileId`                           | `client-profiles:read` / `client-profiles:update` |                                                                                   |
| DELETE    | `.../client-profiles/:profileId`                           | `client-profiles:delete`                          | 204                                                                               |
| GET       | `.../api-clients`                                          | `api-clients:read`                                | `status`, `consumerId`, `includeDeleted`                                          |
| POST      | `.../api-clients`                                          | `api-clients:create`                              | 201, devuelve credenciales                                                        |
| GET       | `.../api-clients/:clientId`                                | `api-clients:read`                                |                                                                                   |
| PATCH     | `.../api-clients/:clientId`                                | `api-clients:update`                              |                                                                                   |
| DELETE    | `.../api-clients/:clientId`                                | `api-clients:delete`                              | 204                                                                               |
| POST      | `.../api-clients/:clientId/restore`                        | `api-clients:update`                              |                                                                                   |
| POST      | `.../api-clients/:clientId/status`                         | `api-clients:update`                              | activar, suspender, revocar                                                       |
| POST      | `.../api-clients/:clientId/secret/regenerate`              | `api-clients:update`                              | `graceSeconds`                                                                    |
| GET       | `.../api-clients/:clientId/credentials`                    | `api-clients:read`                                |                                                                                   |
| POST      | `.../api-clients/:clientId/credentials`                    | `api-clients:update`                              | 201                                                                               |
| POST      | `.../api-clients/:clientId/credentials/:kid/rotate`        | `api-clients:update`                              |                                                                                   |
| POST      | `.../api-clients/:clientId/credentials/:kid/revoke`        | `api-clients:update`                              | 204                                                                               |
| GET       | `.../captcha-sites`                                        | `captcha:read`                                    | `includeDeleted`                                                                  |
| POST      | `.../captcha-sites`                                        | `captcha:create`                                  | 201, devuelve `secret`                                                            |
| GET/PATCH | `.../captcha-sites/:siteId`                                | `captcha:read` / `captcha:update`                 |                                                                                   |
| DELETE    | `.../captcha-sites/:siteId`                                | `captcha:delete`                                  | 204                                                                               |
| POST      | `.../captcha-sites/:siteId/restore`                        | `captcha:update`                                  |                                                                                   |
| POST      | `.../captcha-sites/:siteId/rotate-secret`                  | `captcha:update`                                  |                                                                                   |
| POST      | `.../captcha-sites/:siteId/rotate-sitekey`                 | `captcha:update`                                  |                                                                                   |
| PUT       | `.../captcha-sites/:siteId/gateway-secret`                 | `captcha:update` + step-up                        | secreta del proveedor, solo escritura                                             |
| GET       | `.../captcha-sites/:siteId/metrics`                        | `captcha:read`                                    | `hours` 1 a 720                                                                   |
| GET       | `.../login-policy`                                         | `login-policy:read`                               |                                                                                   |
| PUT       | `.../login-policy`                                         | `login-policy:update`                             | SU                                                                                |
| GET       | `.../branding`                                             | `branding:read`                                   |                                                                                   |
| PUT       | `.../branding`                                             | `branding:update`                                 |                                                                                   |
| GET       | `.../maker-checker`                                        | `maker-checker:read`                              | `status`                                                                          |
| GET       | `.../maker-checker/policy`                                 | `maker-checker:read`                              | política del tenant                                                               |
| PUT       | `.../maker-checker/policy`                                 | `maker-checker:configure`                         | SU, reemplaza la política                                                         |
| POST      | `.../maker-checker/:requestId/approve`                     | `maker-checker:approve`                           | el checker no puede ser el maker                                                  |
| POST      | `.../maker-checker/:requestId/reject`                      | `maker-checker:approve`                           |                                                                                   |
| GET       | `.../notifications`                                        | `notifications:read`                              | ledger de envíos                                                                  |
| GET       | `.../audit`                                                | `audit:read`                                      | `includeData` exige `data-audit:read`                                             |
| POST      | `.../audit/verify`                                         | `audit:verify`                                    |                                                                                   |
| GET       | `.../data-audit`                                           | `data-audit:read`                                 |                                                                                   |

### 2.2 Globales y de plataforma

| Método | Ruta                                           | Permiso                         | Notas                                        |
| ------ | ---------------------------------------------- | ------------------------------- | -------------------------------------------- |
| GET    | `/v1/admin/permissions`                        | `permissions:read`              | catálogo global                              |
| POST   | `/v1/admin/permissions`                        | `permissions:create`            |                                              |
| PATCH  | `/v1/admin/permissions/:permissionId`          | `permissions:update`            |                                              |
| DELETE | `/v1/admin/permissions/:permissionId`          | `permissions:delete`            | 409 si está asignado                         |
| GET    | `/v1/admin/master-keys`                        | `master-keys:read`              |                                              |
| POST   | `/v1/admin/master-keys`                        | `master-keys:rotate`            | SU, MC, 202, solo `db`                       |
| POST   | `/v1/admin/master-keys/verify`                 | `master-keys:verify`            | SU                                           |
| POST   | `/v1/admin/master-keys/:version/retire`        | `master-keys:retire`            | SU, MC, 202, solo `db`                       |
| GET    | `/v1/admin/notification-providers`             | `notification-providers:read`   | incluye cadena efectiva                      |
| POST   | `/v1/admin/notification-providers`             | `notification-providers:create` | SU, MC (201 o 202)                           |
| GET    | `/v1/admin/notification-providers/:providerId` | `notification-providers:read`   |                                              |
| PATCH  | `/v1/admin/notification-providers/:providerId` | `notification-providers:update` | SU, MC (200 o 202)                           |
| PATCH  | `.../:providerId/status`                       | `notification-providers:update` |                                              |
| DELETE | `.../:providerId`                              | `notification-providers:delete` | 204                                          |
| POST   | `.../:providerId/test`                         | `notification-providers:test`   | 3 por minuto y proveedor                     |
| GET    | `/v1/admin/platform/login-policy`              | `platform-settings:read`        |                                              |
| PUT    | `/v1/admin/platform/login-policy`              | `platform-settings:update`      | SU                                           |
| GET    | `/v1/admin/platform/branding`                  | `platform-settings:read`        | documento guardado                           |
| PUT    | `/v1/admin/platform/branding`                  | `platform-settings:update`      | lectura pública: `GET /v1/platform/branding` |
| GET    | `/v1/admin/signing-keys`                       | `signing-keys:read`             | sin material privado                         |
| POST   | `/v1/admin/signing-keys/rotate`                | `signing-keys:rotate`           | SU, 202, pre-publica; `family` classic o pq  |
| POST   | `/v1/admin/signing-keys/:kid/retire`           | `signing-keys:retire`           | SU, 204                                      |
| POST   | `/v1/admin/maintenance/purge`                  | `maintenance:purge`             | SU, conteos                                  |
| POST   | `/v1/admin/platform/data-audit/verify`         | `data-audit:verify`             |                                              |

### 2.3 Tareas que siguen siendo CLI

Lo que antes se resolvía por seed o por SQL (clientes OAuth, emisores de confianza, webhooks, claves de firma y purga) ya tiene API y pantalla: secciones 17 a 20. Lo que sigue siendo una tarea de una sola pasada se corre como CLI (CronJobs de Kubernetes) o con los planificadores internos:

- Purga, ancla de auditoría de datos, sincronización y re-cifrado de master keys: `node dist/cli/maintenance.js <purge|data-audit-anchor|master-keys-sync|master-keys-reencrypt>` (o `PURGE_ENABLED`, `GUARDIAN_DATA_AUDIT_ANCHOR_ENABLED`). La purga también se dispara por API (sección 20).
- Rotación de la KEK del provider `db`: `guardian-kek-rewrap`.
- Alta inicial del tenant de plataforma y del primer administrador: `guardian-seed` (capítulo de [Instalación](01-instalacion.md)).

```mermaid
flowchart LR
  subgraph API[API de administración]
    T[tenants] --> U[users]
    T --> R[roles]
    T --> IS[identity-sources]
    IS --> RU[reglas JIT]
    T --> CO[consumers]
    T --> SO[sources M2M]
    T --> CP[client-profiles]
    CO --> AC[api-clients]
    CP --> AC
    AC --> CR[credenciales]
    T --> CS[captcha-sites]
    T --> MC[maker-checker y su política]
    IS --> MR[reglas map]
    T --> OC[clientes OAuth]
    T --> TI[trusted-issuers]
    T --> WH[webhooks]
  end
  P[plataforma] --> MK[master-keys]
  P --> SK[signing-keys]
  P --> MT[purga]
  P --> NP[notification-providers]
  P --> PS[login-policy y branding de plataforma]
  U -- roles y permisos --> R
```

## 3. Permisos y roles semilla

El catálogo vive en `src/modules/authz/permission-catalog.ts`. Formato `recurso:acción`; el comodín `recurso:*` cubre todas las acciones del recurso.

**`ADMIN_PERMISSIONS`**: lo recibe el rol `admin` de **todo** tenant nuevo (y del tenant demo del seed):

`tenants:*`, `users:*` (incluye `users:import`, oleada 20a), `attributes:*` (`attributes:read` y `attributes:write`, oleada 22), `roles:*`, `clients:*`, `api-clients:*`, `client-profiles:*`, `identity-sources:*`, `captcha:*`, `audit:read`, `audit:verify`, `data-audit:read`, `notifications:read`, `sessions:*`, `consumers:*`, `sources:*`, `memberships:*`, `permissions:*`, `maker-checker:*`, `login-policy:*`, `branding:*`, `trusted-issuers:*`, `webhooks:*`, `email-rules:*`, `resources:*`.

**`PLATFORM_PERMISSIONS`**: solo el admin del tenant demo del seed; los tenants creados por API **no** los reciben (no deben ver claves ni proveedores globales):

`master-keys:read|rotate|retire|verify`, `notification-providers:read|create|update|delete|test`, `data-audit:verify`, `platform-settings:read|update`, `signing-keys:read|rotate|retire` y `maintenance:purge`.

**Roles semilla.** Un solo rol de sistema: `admin` ("Administración total del tenant"), `system: true`, `privileged: true`. Los roles `system` no se pueden editar ni borrar (409). Además el seed crea perfiles de cliente (`bff`, `backoffice`, `integrator`, sección 8) y datos demo (`demo-spa`, `demo-m2m`, `demo-integrator`, usuario `admin@example.com`).

> `signing-keys:*` ya no está en el catálogo de tenant: las claves de firma son globales y sus permisos son de plataforma. La migración `20261223000000_admin_gaps` da de baja el comodín viejo para que ningún administrador de tenant herede el control de las claves de todos. La migración `20261224000200_admin_permissions_grants` reparte a los roles `admin` de sistema que ya existen los permisos de tenant nuevos (`trusted-issuers:*`, `webhooks:*`, `maker-checker:*`, `clients:*`) y, solo a los que ya operan la plataforma (tienen `platform-settings:read` o `master-keys:read`), los de plataforma (`signing-keys:read|rotate|retire`, `maintenance:purge`): una actualización 1.0 a 1.1 no necesita re-seed. Los tenants nuevos los reciben del catálogo. `sessions:*` sigue siendo un permiso reservado sin rutas de administración. La migración `20261225000000_email_rules` (oleada 15a) hace lo mismo con `email-rules:*`: lo reparte a los roles `admin` de sistema que ya existen (idempotente, con el actor `system:migration` en la auditoría de datos), sin re-seed.

**ABAC liviano.** Un permiso directo (`POST .../users/:userId/permissions`) admite `conditions` con `tenantId`, `ownerId` e `ipRange`, evaluadas por el `PolicyEvaluator`.

## 4. Tenants, membresías y permisos globales

### 4.1 Tenants

`TenantView`:

```json
{
  "id": "V1StGXR8_Z5jdHi6B-myT",
  "slug": "demo",
  "name": "Demo",
  "status": "active",
  "createdAt": "2026-12-12T10:00:00.000Z",
  "deletedAt": null,
  "mfa": null,
  "passkeyLogin": false,
  "registrationEnabled": false,
  "tokenProfile": "classic"
}
```

`registrationEnabled` es el autoregistro de cuentas (`settings.registration.enabled`): apagado por defecto; con él apagado el login no ofrece "Crear una cuenta" y el alta pública responde 404.

| Operación | Cuerpo                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Crear     | `slug` (obligatorio, `^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`), `name` (1 a 120).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| Modificar | `name` (1 a 120), `status` (`active` \| `suspended`), `mfa` (objeto: política MFA del tenant y de sus roles; **422** `TENANT_INVALID` con razones cerradas `mfa`, `mfa.unknownKey`, `mfa.mode`, `mfa.allowedFactors`, `mfa.recoveryCountsAsMfa`, `mfa.loginAlerts`, `mfa.roles`, `mfa.roles.mode`, `mfa.roles.allowedFactors`; step-up; auditoría `MFA_POLICY_CHANGED`; ver [3.14.1](03-configuracion.md)), `passkeyLogin` (boolean: login sin contraseña con passkey), `tokenProfile` (`classic` \| `hybrid` \| `pq`: perfil de firma de los tokens del tenant, ver abajo). |

```bash
curl -sS -X POST "$ISSUER/v1/admin/tenants" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"slug":"acme-demo","name":"Acme Demo"}'
```

- **201** con el `TenantView` si el maker-checker no está activo. Al crear, el servidor arma en una transacción: fuente `internal`, rol `admin` (con `ADMIN_PERMISSIONS`) y a quien llama como primer miembro.
- **202** `{ "status": "pending", "requestId": "Mq5xC9bR3tY7nVd2KfLhS" }` si el maker-checker está activo (`MAKER_CHECKER_ENABLED` o `settings.makerChecker.enabled` en el tenant de origen). Otra persona debe aprobar (sección 14).
- Errores: 409 (slug duplicado), 401 (step-up).

**Cambios del cuerpo de `Modificar`.** `registrationEnabled` (boolean) enciende o apaga el autoregistro sin tocar el resto de `settings` (auditoría `CONFIG_UPDATED`; la ruta exige step-up).

**Tenant suspendido.** Un tenant `suspended` es invisible para cualquier operación (404), con dos excepciones para quien tiene permiso de plataforma sobre él: `PATCH` con **solo** `status` (`tenants:update`, para reactivarlo; mezclar `status` con otro campo responde 404) y `DELETE` (`tenants:delete`, para eliminarlo). Las dos quedan auditadas (`CONFIG_UPDATED` y `CONFIG_DELETED`).

`DELETE /v1/admin/tenants/:tenantId` es lógico (`status: deleted`). El guard no resuelve tenants borrados, por eso la restauración usa un parámetro distinto, `POST /v1/admin/tenants/:deletedTenant/restore` (permiso evaluado en el tenant de origen de quien llama, que además debe ser miembro del borrado): 200 con el tenant `active`, 404 si es ajeno o inexistente, 409 si no estaba borrado.

**Perfil de firma de tokens del tenant.** `tokenProfile` decide cómo firma el servidor los access e ID tokens de los clientes del tenant que no definen el suyo (`spec/PQ-PROFILES.md`): `classic` (ES256, por defecto), `hybrid` (ES256 + ML-DSA-65 en el header `pqs`) o `pq` (ML-DSA-65). Pasar a `hybrid` o `pq` **crea la clave ML-DSA-65 activa** si todavía no existe (una sola, idempotente, auditada) y la JWKS la publica como `AKP`. `hybrid` con `SIGNING_ALG=RS256` da **422** `TENANT_INVALID` (`tokenProfile.hybrid`): firma ES256 con la clave clásica. Es una escritura de política: exige step-up, queda auditada (`TOKEN_PROFILE_CHANGED`) e **invalida los access tokens vigentes del tenant** (incluido el de quien lo cambia: hay que volver a iniciar sesión). Los clientes `cookieSession` quedan en `classic`.

`GET /v1/admin/tenants` lista los tenants visibles para quien llama (`limit`, `cursor`, `includeDeleted`).

### 4.2 Membresías

`GET .../memberships` devuelve `{ items: [{ userId, email, displayName, home, attributes }], nextCursor }` (`attributes`: los atributos extensibles de la entidad `membership`, oleada 22); `home: true` si el usuario pertenece de origen a ese tenant. `PUT .../memberships/:userId` (204) suma a una persona de otro tenant: quien llama debe pertenecer también al tenant de origen de esa persona (si no, 404, para no enumerar usuarios ajenos). `PUT` acepta un cuerpo `{ attributes? }` (y sobre una membresía existente los actualiza) y `PATCH .../memberships/:userId` con `{ attributes }` los edita (permiso `memberships:update`, responde la membresía). Alta, cambio y baja emiten el evento `membership.changed` ([14](14-eventos-webhooks.md)). `DELETE .../memberships/:userId` (204) la quita y limpia sus roles y permisos en ese tenant; no se puede quitar a uno mismo (409).

### 4.3 Catálogo de permisos (global)

`GET /v1/admin/permissions` (`includeDeleted`) devuelve `PermissionView`: `{ id, key, description, status, deletedAt }`.

**Permiso inexistente en un rol.** Crear un rol o reemplazar sus permisos (`PUT .../roles/:roleId/permissions`) con una clave bien formada que no está en el catálogo responde **422** `ROLE_PERMISSION_INVALID` con `reasons: ["permission.unknown:users:leer", ...]` (hasta 10, una por clave inexistente; la razón repite solo la clave, que ya pasó la validación de formato). Una clave mal formada la rechaza el DTO con **400**. El catálogo usa comodines (`users:*` cubre todas las acciones del recurso): para conceder `users:read` hay que usar esa clave si existe en el catálogo, o crearla con `POST /v1/admin/permissions`.

| Operación | Cuerpo                                                                       |
| --------- | ---------------------------------------------------------------------------- |
| POST      | `key` (`^[a-z][a-z0-9-]*:([a-z][a-z0-9-]*\|\*)$`), `description` (máx. 200). |
| PATCH     | `description` (máx. 200), `status` (`active` \| `disabled`).                 |
| DELETE    | Lógico. **409** si el permiso está asignado a un rol o a un usuario.         |

## 5. Usuarios, roles y asignaciones

`UserView`: `{ id, email, displayName, status, deletedAt, emailVerified, createdAt, lastLoginAt, attributes }`. Nunca hashes ni campos internos. `attributes` son los atributos extensibles declarados por el tenant (oleada 22, §25); `POST` y `PATCH` aceptan `attributes` y `GET .../users` filtra con `attrKey` y `attrValue`.

| Operación | Cuerpo                                                                                                                                                                        |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| POST      | `email` (obligatorio, hasta 254, `local@dominio` sin espacios), `displayName` (máx. 100), `password` (máx. 512, opcional: si viene se valida con la política de contraseñas). |
| PATCH     | `displayName`, `status` (`active` \| `disabled`).                                                                                                                             |

```bash
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/users" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"email":"ana@example.com","displayName":"Ana","password":"una-clave-larga-de-ejemplo-9"}'
```

Errores: **409** (email duplicado; desactivarse o borrarse a uno mismo), **422** `PASSWORD_POLICY` con `reasons` (largo, contraseña filtrada si `HIBP_ENABLED`, etc.), **422** `EMAIL_NOT_ALLOWED` (sin `reasons`) si el tenant aplica un ruleset de email al alta por la API de administración en modo `enforce` y el email no pasa ([21.1](#211-reglas-de-email-en-los-flujos-propios-de-guardian-por-tenant)). Crear el usuario genera credencial y membresía en una transacción. Desactivar o borrar revoca sus sesiones. `restore` lo devuelve `disabled`.

### 5.0 Importación masiva de usuarios con hashes heredados (oleada 20a)

`POST /v1/admin/tenants/:tenantId/users/import` crea hasta **1000** usuarios por llamada conservando el hash de contraseña del sistema de origen: las personas entran con la clave de siempre y, en el **primer ingreso correcto**, guardian lo reemplaza por Argon2id (sin renovar la edad de la contraseña). Permiso `users:import` (lo cubre `users:*` del rol `admin`), **step-up** (SU) y, como el cuerpo puede pesar más de 100 KiB, `BODY_LIMIT_BYTES` tiene que ser mayor (por ejemplo `2097152`, [capítulo 3](03-configuracion.md)). La guía de migración completa está en [12.11](12-operacion.md#1211-migrar-usuarios-desde-otro-sistema).

| Campo (cada fila de `users`) | Significado                                                                                                                                                                                       |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `username`                   | Obligatorio (hasta 254). El login de guardian es por correo: si no hay `email` y `username` tiene forma de correo, se usa como correo; si no, la fila se rechaza (`email_required`).              |
| `email`                      | Correo (`local@dominio`, hasta 254). Se normaliza a minúsculas. Manda sobre `username`.                                                                                                           |
| `name`                       | Nombre para mostrar (máx. 100).                                                                                                                                                                   |
| `phone`                      | Se valida (`+`, dígitos, espacios, `()-.`; hasta 32) pero **hoy no se guarda**: guardian no tiene un campo de teléfono de la persona.                                                             |
| `passwordHash`               | Hash heredado en uno de los formatos de abajo, o Argon2id. Sin él, el usuario queda **sin credencial** y entra por recuperación de contraseña. **Nunca** se registra, se audita ni se devuelve.   |
| `emailVerified`              | `true` si el origen ya verificó el correo (default `false`).                                                                                                                                      |
| `attributes`                 | Atributos extensibles de la persona (oleada 22, §25): se validan contra las definiciones `user` del tenant; una fila inválida se rechaza con `attributes_invalid` y `fields` (razones por campo). |
| `roles`                      | Nombres de roles del tenant (hasta 10). Solo **no privilegiados** y que el llamador pueda conceder; si no, la fila se rechaza (`role_not_found`, `role_privileged`, `role_not_allowed`).          |

Y en el nivel superior: `dryRun` (boolean; `true` valida todo y devuelve el mismo resultado **sin escribir nada**).

**Formatos de hash aceptados** (el resto se rechaza con `password_hash_unsupported`; fallo cerrado):

| Formato  | Forma                                                                                | Topes anti-DoS                                                                                                                |
| -------- | ------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------- |
| bcrypt   | `$2a$`, `$2b$` o `$2y$` + costo de dos dígitos                                       | costo 4 a 14 (el 15 ya no se acepta desde 1.12). Una contraseña de más de 72 bytes **no verifica** (no se trunca en silencio) |
| PBKDF2   | PHC `$pbkdf2-sha256$i=<iter>$<sal>$<hash>` o `$pbkdf2-sha512$...` (también sin `i=`) | 1000 a 2.000.000 iteraciones                                                                                                  |
| scrypt   | PHC `$scrypt$ln=<log2N>,r=<r>,p=<p>$<sal>$<hash>`                                    | `ln` ≤ 20, `r` ≤ 32, `p` ≤ 16 y memoria `128·N·r` ≤ 256 MiB (p. ej. `ln=18,r=8`; antes 1 GiB)                                 |
| Argon2id | PHC `$argon2id$v=19$m=..,t=..,p=..$<sal>$<hash>`                                     | `m` ≤ 256 MiB, `t` ≤ 10, `p` ≤ 16                                                                                             |

Sal y hash en base64 estándar o en el "adapted base64" de passlib (`.` en lugar de `+`), con o sin relleno.

**Cambio de topes en 1.12 (O-2 del pentest).** bcrypt bajó de costo 15 a **14** y la memoria de scrypt de 1 GiB a **256 MiB**: con el tope anterior cada intento de login contra una cuenta importada podía costar ≈ 2,5 s de CPU o 1 GiB. Un hash ya importado fuera del tope nuevo deja de verificar (la persona entra por recuperación de contraseña); la importación lo rechaza con `password_hash_unsupported`. Además, las verificaciones de hashes heredados comparten un **limitador global** (`LEGACY_HASH_MAX_CONCURRENCY`, por defecto 2 a la vez; espera máxima `LEGACY_HASH_MAX_WAIT_MS`, por defecto 2000 ms): si no hay cupo, el login responde el mismo error genérico que una clave incorrecta, **sin sumar un fallo** a la cuenta. El Argon2id guardado también se verifica solo dentro de los topes. Tras el primer login correcto el hash se reescribe a Argon2id con los parámetros vigentes (`needsRehash`), y el limitador deja de intervenir para esa cuenta.

**Reglas por fila.** Un usuario que **ya existe** en el tenant (aunque esté borrado) se **omite** (`skipped`) y nunca se pisa; un correo repetido dentro del mismo archivo cuenta una sola vez y el resto como `skipped`. Si el tenant aplica un ruleset de email al alta por administración, un correo denegado se rechaza (`email_not_allowed`). Cada usuario creado emite `user.created` con `origin: "import"` ([capítulo 14](14-eventos-webhooks.md)).

**Transacción por lote.** Todo lo que se crea, se crea en **una** transacción: si falla (p. ej. una carrera con otra alta del mismo correo, **409**), no queda nada a medias y se reintenta el archivo entero (los ya existentes pasarán a `skipped`).

```bash
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/users/import" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "dryRun": false,
    "users": [
      { "username": "ana@example.com", "name": "Ana", "emailVerified": true,
        "passwordHash": "$2b$12$C6UzMDM.H6dfI/f/IKcEeO5w1V7q8m4oLhY3z0kQnXrT9sJd2uVbS",
        "roles": ["soporte"] },
      { "username": "bea", "email": "bea@example.com", "phone": "+595 21 555 0100",
        "passwordHash": "$pbkdf2-sha256$i=600000$c2FsdHNhbHRzYWx0MTIzNA$8vC6y0m0aJm4XJk2h0QyY8d3j0o2k1r0n5q7s9u1w3E" },
      { "username": "carla@example.com" },
      { "username": "dani@example.com", "passwordHash": "{bcrypt}$2a$10$x" },
      { "username": "ana@example.com" }
    ]
  }'
```

```json
{
  "created": 3,
  "skipped": 1,
  "rejected": [{ "index": 3, "reason": "password_hash_unsupported" }],
  "dryRun": false
}
```

`index` es la posición (desde 0) de la fila en `users`. Los motivos son un conjunto cerrado: `email_required`, `email_invalid`, `phone_invalid`, `password_hash_unsupported`, `email_not_allowed`, `role_not_found`, `role_privileged`, `role_not_allowed`. En el ejemplo, la fila 3 trae el prefijo `{bcrypt}` de Spring Security sin quitar (ver 12.11) y la fila 4 repite un correo ya importado en la 0.

Errores: **400** (más de 1000 filas, campo desconocido o de forma inválida), **401** (falta el step-up), **403** (sin `users:import`), **409** (carrera de unicidad: reintentar), **413** (cuerpo mayor que `BODY_LIMIT_BYTES`). Auditoría: un único `USERS_IMPORTED` (`admin.users.import`) con los conteos `created`, `skipped`, `rejected` y `dryRun`; **nunca** hashes ni correos. Consola: **Usuarios → Importar usuarios** (sube el JSON, "Simulación" viene marcada y muestra el resultado).

**Delegar solo la importación.** `users:*` ya incluye `users:import`; para un rol que solo importe, dá de alta la clave `users:import` en el catálogo global ([4.3](#43-catálogo-de-permisos-global)) y asignásela al rol.

### 5.1 Roles

`RoleView`: `{ id, name, description, system, privileged, status, deletedAt, permissions: string[] }`.

| Operación                           | Cuerpo                                                                                                                |
| ----------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| POST                                | `name` (1 a 64), `description` (máx. 200), `privileged` (boolean), `permissions` (hasta 200 claves `recurso:acción`). |
| PATCH                               | `name`, `description`, `privileged`, `status` (`active` \| `disabled`).                                               |
| PUT `.../roles/:roleId/permissions` | `{ "permissions": ["users:read", "roles:*"] }`: **reemplaza** el conjunto (hasta 200).                                |

Un rol `system` no se modifica ni se borra (409). Borrar un rol con asignaciones vigentes también da 409. `restore` lo devuelve sin sus asignaciones ni permisos anteriores.

### 5.2 Asignar roles y permisos directos

```bash
# Rol con vencimiento opcional
curl -sS -X PUT "$ISSUER/v1/admin/tenants/$T/users/$USER_ID/roles/$ROLE_ID" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"expiresAt":"2027-06-30T00:00:00Z"}'
# 200 {"status":"applied"}   |   202 {"status":"pending","requestId":"Mq5xC9bR3tY7nVd2KfLhS"}

# Permiso directo con condiciones
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/users/$USER_ID/permissions" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"permission":"users:read","conditions":{"ipRange":"203.0.113.0/24"},"expiresAt":"2027-01-31T00:00:00Z"}'
# 201 {"status":"applied"}   |   202 {"status":"pending","requestId":"Mq5xC9bR3tY7nVd2KfLhS"}
```

- Asignar un rol `privileged` pasa por **maker-checker** si está activo en el tenant (202). Conceder un permiso directo también.
- `expiresAt` es ISO 8601. `permission` debe respetar `recurso:acción`.
- `DELETE .../roles/:roleId` y `DELETE .../permissions/:permissionId` (204) desasignan.
- Al aprobar se revalida: si el rol o el usuario cambiaron, la ejecución falla con 409.

## 6. Fuentes de identidad y reglas JIT

`SourceView`: `{ id, kind, name, enabled, status, deletedAt, priority, config, hasSecret, federatedMfaPolicy, createdAt }`. `status` es `active`, `disabled` o `deleted`.

| Campo                | Reglas                                                                                                                                                                                |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `kind`               | `internal`, `oidc_federation`, `ldap`, `remote_verifier`, `trusted_issuer` (solo al crear).                                                                                           |
| `preset`             | Solo al crear y solo con `oidc_federation`: `google` \| `apple`. El servidor completa issuer, endpoints, JWKS y scopes (ver [6.0](#60-plantillas-google-y-apple-sign-in-with-apple)). |
| `name`               | 1 a 64.                                                                                                                                                                               |
| `enabled`            | boolean. En PATCH, `status` (`active` \| `disabled`) equivale; si vienen los dos, manda `status`.                                                                                     |
| `priority`           | entero 0 a 10000.                                                                                                                                                                     |
| `config`             | objeto **no secreto**, hasta 8192 bytes serializado. Una clave que parezca secreto (`secret`, `password`, `credential`, `private`, `api_key`...) se rechaza.                          |
| `secret`             | 1 a 512. Se cifra con GEE-1; nunca se devuelve (`hasSecret`).                                                                                                                         |
| `rotateSecret`       | PATCH, solo `remote_verifier`: genera una clave compartida nueva y la devuelve **una vez**.                                                                                           |
| `federatedMfaPolicy` | `trust_idp_amr` \| `require_local_mfa` (solo significativa en `oidc_federation`).                                                                                                     |

Claves de `config` por tipo (las que lee el código):

| Tipo                         | Obligatorias                                                                         | Opcionales                                                                                                                                                                                                                                                            |
| ---------------------------- | ------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ldap`                       | `url` (`ldap:` o `ldaps:`), `baseDn`; `secret` si hay `bindDn`                       | `bindDn`, `startTls`, `loginAttribute`, `emailAttribute`, `nameAttribute`, `subjectAttribute`, `claimMapping`                                                                                                                                                         |
| `oidc_federation`            | `authorizationEndpoint`, `tokenEndpoint`, `issuer`, `clientId`, y `jwksUri` o `jwks` | `scope`, `tokenAuthMethod`, `emailClaim`, `nameClaim`, `allowedAlgs`, `trustUnverifiedEmail`, `claimMapping`, `provider`, `allowedHostedDomains`, `audiences`, `teamId`, `keyId`, `linkByVerifiedEmail` (ver [6.0](#60-plantillas-google-y-apple-sign-in-with-apple)) |
| `remote_verifier`            | `url` (https)                                                                        | `trustEmail`, `claimMapping`; el `secret` es la clave GRS-1 compartida (se genera si no se envía)                                                                                                                                                                     |
| `internal`, `trusted_issuer` | sin validación de `config`                                                           |                                                                                                                                                                                                                                                                       |

En producción las URLs deben ser `https:` (`ldap:` solo con `startTls: true`) y el host de cada URL (salvo `authorizationEndpoint`) debe estar en `OUTBOUND_ALLOWED_HOSTS`. Error: **422** `SOURCE_CONFIG` con `reasons` como `config.url`, `config.baseDn`, `secret`, `config.size`.

```bash
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/identity-sources" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "kind":"oidc_federation","name":"idp-corporativo","priority":20,
    "federatedMfaPolicy":"require_local_mfa",
    "config":{"issuer":"https://idp.example.org","clientId":"guardian",
      "authorizationEndpoint":"https://idp.example.org/authorize",
      "tokenEndpoint":"https://idp.example.org/token",
      "jwksUri":"https://idp.example.org/jwks.json","scope":"openid email profile"},
    "secret":"secreto-del-cliente-de-ejemplo"
  }'
```

Crear y modificar requieren **step-up** (definen cómo se confía en un IdP externo). En la respuesta de `remote_verifier` sin `secret` explícito, aparece `"secret": "<valor>"` una única vez. Flujo completo: [5. Flujos](05-flujos.md), federación.

### 6.0 Plantillas Google y Apple (Sign in with Apple)

Google y Apple se administran como una fuente `oidc_federation` más (mismo flujo, mismas reglas JIT, misma política MFA federada); la plantilla (`preset`) solo completa lo que ya sabe el proveedor y agrega las diferencias de protocolo. La consola las ofrece en **Fuentes de identidad → Nueva fuente → Plantilla de proveedor**.

`GET /v1/admin/tenants/:tenantId/identity-sources/presets` (permiso `identity-sources:read`) devuelve `{ items: [{ id, name, config, fields, outboundHosts }] }`: `config` es lo fijo del proveedor, `fields` lo que hay que pedir (`kind`: `text`, `list`, `secret`, `boolean`) y `outboundHosts` los hosts que el operador debe agregar a `OUTBOUND_ALLOWED_HOSTS` (ver [12.9](12-operacion.md)). Con `preset`, lo fijo del proveedor **pisa** lo que mande el cliente (issuer, endpoints, JWKS, scope y `provider`), así que una plantilla no sirve para apuntar a otro host.

| Plantilla | Campos que se envían                                                                                                                                                                                  | Hosts de salida                                                      |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| `google`  | `config.clientId`; `secret` = secreto de cliente; opcionales `config.allowedHostedDomains`, `config.nativeClientIds`, `config.linkByVerifiedEmail`                                                    | `accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com` |
| `apple`   | `config.teamId`, `config.keyId`, `config.clientId` (el **Services ID**); `secret` = clave privada `.p8` en PEM; opcionales `config.audiences`, `config.nativeClientIds`, `config.linkByVerifiedEmail` | `appleid.apple.com`                                                  |

- **Google**: issuer `https://accounts.google.com`, scope `openid email profile`, `email_verified` obligatorio para el JIT. `allowedHostedDomains` (lista de hasta 20 dominios) restringe a cuentas de Google Workspace: el `id_token` debe traer el claim `hd` y coincidir (sin distinguir mayúsculas); una cuenta personal de `gmail.com` no trae `hd` y se rechaza. Con **un solo** dominio, el servidor también manda `hd=<dominio>` a Google como pista de la pantalla de selección de cuenta; el control real es el claim, no la pista.
- **`nativeClientIds`** (Google, Apple y OIDC genérico; lista de hasta 20, `^[A-Za-z0-9._:-]{1,255}$`): los client IDs de las **apps móviles propias** ante el IdP (iOS y Android en Google; el bundle id en Apple). Son la `aud` aceptada del `id_token` en el login nativo (`POST /v1/native/login/:flow/federated`, ver [4a](04a-api-publica.md#login-nativo-sin-navegador-v1nativelogin)); el client web no vale como audiencia nativa y una fuente sin la lista no acepta `id_token`s nativos. No cambia el login web.
- **Apple**: scope `name email` con `response_mode=form_post` (el callback llega por **POST**, ver [5.8](05-flujos.md)). El `client_secret` que Apple pide en el canje no es una cadena fija: es un **JWT ES256** firmado por guardian con la `.p8` (header `kid` = Key ID; claims `iss` = Team ID, `sub` = Services ID, `aud` = `https://appleid.apple.com`, `iat`, `exp` a 10 minutos; se firma uno nuevo por canje). La `.p8` es el `secret` de la fuente: se cifra con GEE-1, **nunca se devuelve** (solo `hasSecret`) ni se loguea, y se valida al guardar (debe ser una clave EC P-256 legible; si no, 422 con `reasons: ["secret"]`). `audiences` lista audiencias extra aceptadas en el `id_token` (por ejemplo el bundle id de una app nativa); el `id_token` de la web trae como `aud` el Services ID. El `email_verified` de Apple puede venir como texto `"true"` y se acepta. Si el usuario eligió **ocultar su email**, Apple entrega un correo de relay (`is_private_email`): el JIT funciona igual, pero ese email es un reenvío de Apple, no la dirección real de la persona.
- **El nombre de Apple no es identidad.** Apple manda el nombre solo la primera vez, en el campo `user` del POST; no está verificado. Se sanea (texto, sin caracteres de control, 100 caracteres) y **solo completa un nombre vacío** (alta JIT o usuario vinculado sin nombre): nunca pisa uno existente ni se usa para emails o roles.
- **Vincular cuentas locales por email: `linkByVerifiedEmail`** (por defecto **apagado**). Sin el flag, un email federado que coincide con una cuenta local se rechaza (`JIT_EMAIL_CONFLICT`, auditado): evita que un IdP que afirma un email ajeno tome una cuenta. Con el flag encendido se vincula solo si se cumple **todo**: el IdP afirma `email_verified` (no vale `trustUnverifiedEmail`), la cuenta local está activa, sin borrado lógico, con el email verificado en guardian, sin `externalId` y es de la fuente `internal` o sin fuente (nunca una cuenta de LDAP ni ya federada). El vínculo guarda `externalId` e `identitySourceId` de la fuente, deja el evento `JIT_LINKED` (`action: jit.link`, `reason: JIT_LINKED_BY_EMAIL`, es/en/pt) y encender el flag queda auditado como `admin.identity-sources.link-by-email.enable`. Las contraseñas locales siguen funcionando.
- Los usuarios que **revocan** el acceso desde Apple (Ajustes → ID de Apple → Iniciar sesión con Apple) siguen existiendo en guardian: las notificaciones servidor a servidor de Apple (consent-revoked, account-delete) **quedan fuera de esta versión**. Hasta entonces, desactivá o borrá al usuario desde la consola si la baja es obligatoria; el siguiente login por Apple fallará de todos modos porque Apple ya no emite el código.

```bash
# Google (restringido a un dominio de Workspace)
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/identity-sources" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"kind":"oidc_federation","preset":"google","name":"Google",
       "config":{"clientId":"123456-abc.apps.googleusercontent.com","allowedHostedDomains":["example.com"]},
       "secret":"secreto-de-cliente-de-google"}'

# Apple (la .p8 en PEM, como cadena JSON con \n)
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/identity-sources" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d "$(jq -n --rawfile key AuthKey_KEY1234567.p8 '{
        kind:"oidc_federation", preset:"apple", name:"Apple",
        config:{teamId:"TEAM123456", keyId:"KEY1234567", clientId:"com.example.web",
                audiences:["com.example.app"]},
        secret:$key}')"
```

Errores **422** `SOURCE_CONFIG` con razones cerradas (nombres de campo, nunca valores): `kind` (preset con un tipo que no es `oidc_federation`), `secret` (falta, o la `.p8` no es una EC P-256), `config.clientId`, `config.teamId`, `config.keyId`, `config.provider`, `config.issuer`, `config.allowedHostedDomains`, `config.audiences`, `config.nativeClientIds`, `config.linkByVerifiedEmail`, `config.tokenEndpoint`/`config.jwksUri` (host fuera de `OUTBOUND_ALLOWED_HOSTS`). Crear y modificar exigen **step-up** como el resto de las fuentes, y cada alta y cambio queda en la auditoría (`admin.identity-sources.create|update`).

También se puede declarar en el seed (`federationSources`, ver [12.9](12-operacion.md)).

### 6.1 Reglas de aprovisionamiento JIT

`RuleView`: `{ id, effect, field, operator, pattern, priority, enabled, status, deletedAt }`.

| Campo      | Valores                                                              |
| ---------- | -------------------------------------------------------------------- |
| `effect`   | `allow` \| `deny`                                                    |
| `field`    | `email` \| `domain`                                                  |
| `operator` | `equals` \| `suffix` \| `glob` \| `regex` (las regex corren con RE2) |
| `pattern`  | 1 a 256                                                              |
| `priority` | 0 a 10000                                                            |
| `enabled`  | boolean (en PATCH también `status`)                                  |

```bash
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/identity-sources/$SRC/rules" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"effect":"allow","field":"domain","operator":"equals","pattern":"example.org","priority":10}'
```

### 6.2 Reglas de mapeo de atributos a roles y claims

Las reglas `map` traducen **atributos del usuario externo** (grupos de LDAP, claims de un IdP, `claims` de un verificador remoto o del JWT de un emisor de confianza) a un **rol del tenant** o a un **claim** del token. Se evalúan en el aprovisionamiento JIT y en **cada login**: el resultado se resincroniza, así que si el IdP deja de afirmar el grupo, se quita el rol y el claim. No aplican a la fuente `internal` (no tiene atributos externos).

`MapRuleView`: `{ id, attribute, operator, pattern, action, target, claimValue, priority, enabled, status, deletedAt }`.

| Campo        | Reglas                                                                                                                                                                                                                                                                                                                                                                       |
| ------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `attribute`  | Nombre del atributo (`groups`, `memberOf`, `department`...), `^[A-Za-z][A-Za-z0-9_.:-]{0,63}$`; no distingue mayúsculas. En LDAP se piden al buscar.                                                                                                                                                                                                                         |
| `operator`   | `equals`, `suffix`, `glob` (no distinguen mayúsculas) o `regex` (RE2, valor completo; para ignorar mayúsculas `(?i)`). Un atributo con varios valores coincide si **alguno** coincide.                                                                                                                                                                                       |
| `pattern`    | 1 a 256. Una regex que RE2 no compila da 422 y, si llegara a la base, no coincide (fallo cerrado).                                                                                                                                                                                                                                                                           |
| `action`     | `assign_role`, `add_claim` o `set_attribute` (oleada 22). Todas las reglas que coinciden se aplican (unión), por orden de `priority`.                                                                                                                                                                                                                                        |
| `target`     | `assign_role`: id público de un rol del tenant, que **no** puede ser `system` ni `privileged` (esos siguen yendo por maker-checker). `add_claim`: nombre del claim. `set_attribute`: clave del atributo extensible `user` (debe estar declarada; el valor se valida contra su tipo: 422 `target.attributeUndefined` o `claimValue`; si en el login no cumple, no se guarda). |
| `claimValue` | `add_claim` y `set_attribute` (el valor del atributo): texto de 1 a 256 sin caracteres de control. Varios valores del mismo claim quedan como lista.                                                                                                                                                                                                                         |

Reglas de seguridad:

- Los claims agregados salen de una **allowlist** de nombres (`GUARDIAN_MAPPED_CLAIMS_ALLOWED`, vacía por defecto: sin ella `add_claim` da 422 `target.notAllowed`).
- **Nunca** se puede agregar ni sobrescribir un claim reservado: `sub`, `iss`, `aud`, `exp`, `iat`, `nbf`, `jti`, `scope`, `cnf`, `tenant` y los propios del token (`tid`, `client_id`, `sid`, `amr`, `acr`, `auth_time`, `act`, `azp`, `nonce`, `at_hash`, `c_hash`, `email`, `email_verified`, `name`, `pqs`, `typ`, `kid`, `alg`). 422 `target.reserved`; además, al emitir el token se revalida contra la allowlist **actual**.
- Solo se tocan los `user_role` que creó este mecanismo (`assigned_by = map:<fuente>`): lo asignado a mano ni se quita ni se pisa. Los claims van en el access token y en el `id_token` del usuario.
- Cada cambio de regla queda auditado (`admin.identity-sources.map-rules.*`) y cada resincronización que cambia algo deja un evento `IDENTITY_MAPPING_SYNCED` con conteos (sin valores).

```bash
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/identity-sources/$SRC/map-rules" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"attribute":"groups","operator":"equals","pattern":"lectores","action":"assign_role","target":"'$ROLE'"}'
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/identity-sources/$SRC/map-rules" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"attribute":"groups","operator":"suffix","pattern":"-ops","action":"add_claim","target":"dept","claimValue":"operaciones"}'
```

Crear y cambiar exige **step-up** (decide qué privilegios obtiene un usuario externo). Errores: **422** `MAP_RULE_INVALID` con `reasons` (`attribute`, `pattern`, `target.reserved`, `target.notAllowed`, `target.role`, `claimValue`, `source.kind`); **404** si la fuente o la regla no existen o son de otro tenant; el `restore` deja la regla inhabilitada.

## 7. Consumers, sources M2M, perfiles y API clients

Modelo: un **Source** es un sistema que expone APIs (con su `audience`); un **Consumer** es un sistema que las llama; un **ApiClient** es la credencial de un consumer, heredando un **ClientProfile** (política con nombre que el cliente puede endurecer pero no relajar).

```mermaid
stateDiagram-v2
  [*] --> active: alta
  active --> suspended: status=suspended (motivo)
  suspended --> active: status=active
  active --> revoked: status=revoked (motivo)
  suspended --> revoked: status=revoked (motivo)
  revoked --> [*]: terminal
  active --> deleted: DELETE (lógico)
  deleted --> suspended: restore
```

### 7.1 Consumers y sources

| Recurso  | Crear                            | Modificar                                                 | Vista                                                     |
| -------- | -------------------------------- | --------------------------------------------------------- | --------------------------------------------------------- |
| Consumer | `name`, `description` (máx. 500) | `name`, `description`, `status` (`active` \| `suspended`) | `{ id, name, description, status, createdAt, deletedAt }` |
| Source   | `name`, `audience` (1 a 512)     | `name`, `audience`, `status` (`active` \| `suspended`)    | `{ id, name, audience, status, createdAt, deletedAt }`    |

`name` cumple `^[A-Za-z0-9][A-Za-z0-9 ._-]{0,118}[A-Za-z0-9]$` (o un solo carácter alfanumérico). Borrar un consumer con API clients vivos da 409. `restore` devuelve el recurso `suspended`. Un source "se borra" revocándolo.

### 7.2 Perfiles de cliente

`ProfileView`: `{ id, name, description, allowedAuthModes, allowedTokenAuthMethods, defaultScopes, requireIp, rateLimitPerMinute, burst, requireExpiry, maxExpiryDays, enabled, status, deletedAt, createdAt }`.

| Campo                                   | Rango                                                                                |
| --------------------------------------- | ------------------------------------------------------------------------------------ |
| `allowedAuthModes`                      | hasta 4 de `basic`, `api_key`, `client_credentials`, `signed` (obligatorio al crear) |
| `allowedTokenAuthMethods`               | hasta 3 de `client_secret_basic`, `client_secret_post`, `private_key_jwt`            |
| `defaultScopes`                         | hasta 50, formato `dominio:acción` o `dominio:*`                                     |
| `requireIp`, `requireExpiry`, `enabled` | boolean                                                                              |
| `rateLimitPerMinute`                    | 1 a 100000                                                                           |
| `burst`                                 | 0 a 100000                                                                           |
| `maxExpiryDays`                         | 1 a 3650                                                                             |

El perfil no se renombra (`name` solo al crear). Modificar un perfil revalida a todos sus clientes: si alguno quedaría fuera de política, **422** `PROFILE_WOULD_BE_VIOLATED` (`CLIENTS_OUT_OF_POLICY`). Borrar un perfil con clientes vivos da 409. Perfiles semilla: `bff` (`basic`/`client_credentials`, scope `portal:*`), `backoffice` (IP obligatoria, `signed`/`client_credentials` con `private_key_jwt`, 60 rpm, burst 10), `integrator` (`api_key`/`signed`, vencimiento obligatorio de hasta 365 días, 120 rpm, burst 20).

### 7.3 API clients

`ApiClientView`:

```json
{
  "id": "pAx3kQ9mL2vTn8Wc4YhRe",
  "clientId": "ac_3Kx9Qm2PzT7vW1aB4",
  "name": "facturacion",
  "consumerId": "Zk4mP8qR2sT6vXb1NcJdA",
  "profile": "integrator",
  "allowedAuthModes": ["api_key", "signed"],
  "scopes": ["reports:read"],
  "allowedIps": ["203.0.113.0/24"],
  "rateLimitPerMinute": 60,
  "burst": 10,
  "expiresAt": "2027-12-01T00:00:00.000Z",
  "status": "active",
  "statusReason": null,
  "statusChangedBy": null,
  "statusChangedAt": null,
  "lastUsedAt": null,
  "deletedAt": null,
  "createdAt": "2026-12-13T09:00:00.000Z"
}
```

| Campo                | Reglas                                                                             |
| -------------------- | ---------------------------------------------------------------------------------- |
| `name`               | patrón de nombre de la sección 7.1 (obligatorio al crear)                          |
| `consumerId`         | obligatorio al crear, máx. 64; consumer inexistente = 404                          |
| `profileId`          | opcional, máx. 64                                                                  |
| `allowedAuthModes`   | hasta 4 de `basic`, `api_key`, `client_credentials`, `signed`                      |
| `scopes`             | hasta 50, `dominio:acción` o `dominio:*`                                           |
| `allowedIps`         | hasta 50 CIDR/IP, 64 caracteres cada uno                                           |
| `rateLimitPerMinute` | 1 a 100000; `burst` 0 a 100000                                                     |
| `tokenAuthMethod`    | `client_secret_basic` \| `client_secret_post` \| `private_key_jwt`                 |
| `audiences`          | hasta 20, 512 caracteres                                                           |
| `publicJwk`          | objeto: clave pública para `signed` (GAK-1A) o `private_key_jwt`                   |
| `expiresAt`          | ISO 8601 estricto; en PATCH también `null` para quitarlo (si el perfil lo permite) |

Listado: `?status=active|suspended|revoked`, `?consumerId=`, `?includeDeleted=true`, `limit`, `cursor`.

**Alta.** Qué credencial se emite depende de los modos:

| Modo habilitado                                       | Credencial devuelta                                  |
| ----------------------------------------------------- | ---------------------------------------------------- |
| `basic`, o `client_credentials` sin `private_key_jwt` | `secret` (`gcs1_...`)                                |
| `api_key`, o `signed` sin `publicJwk`                 | `apiKey` (GAK-1: `key`, `kid`, `hint`, `generation`) |
| `publicJwk` presente                                  | `publicKey` (`kid`, `alg`)                           |
| `client_credentials`                                  | además se crea el cliente OAuth espejo               |

```bash
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/api-clients" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"facturacion","consumerId":"'"$CONSUMER"'","profileId":"'"$PROFILE"'",
       "allowedAuthModes":["api_key"],"scopes":["reports:read"],
       "allowedIps":["203.0.113.0/24"],"rateLimitPerMinute":60,"burst":10,
       "expiresAt":"2027-12-01T00:00:00Z"}'
```

```json
{
  "client": {
    "id": "pAx3kQ9mL2vTn8Wc4YhRe",
    "clientId": "ac_3Kx9Qm2PzT7vW1aB4",
    "status": "active",
    "...": "..."
  },
  "credentials": {
    "apiKey": {
      "key": "gdn_live_EJEMPLO-NO-REAL",
      "kid": "k1",
      "hint": "...EMPLO",
      "generation": 1
    }
  }
}
```

La `key` y el `secret` **no se pueden volver a leer**. `PATCH` responde igual (`client` + `credentials`); `credentials` solo trae algo si el cambio emitió una credencial nueva.

**422 `CLIENT_SETTINGS_INVALID`**, `reasons` posibles: `PROFILE_DISABLED`, `MODE_NOT_IN_PROFILE`, `NO_AUTH_MODES`, `SCOPE_EXCEEDS_PROFILE`, `TOKEN_AUTH_METHOD_NOT_IN_PROFILE`, `IP_REQUIRED`, `RATE_INVALID`, `RATE_EXCEEDS_PROFILE`, `BURST_EXCEEDS_PROFILE`, `EXPIRY_REQUIRED`, `EXPIRY_EXCEEDS_PROFILE`, `EXPIRY_IN_PAST`.

**Estado.** `POST .../status` con `{ "status": "active" | "suspended" | "revoked", "reason": "..." }`; `reason` (1 a 200) es obligatorio para suspender o revocar (`422 REASON_REQUIRED`) y queda en `statusReason`, `statusChangedBy` y la auditoría. Revocar es terminal: cualquier cambio posterior da 409. `DELETE` es lógico; `restore` lo deja `suspended` con sus credenciales revocadas.

**Regenerar el secreto** (`basic`, `client_credentials`):

```bash
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/api-clients/$CLIENT/secret/regenerate" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"graceSeconds":3600}'
```

```json
{
  "secret": "gcs1_EJEMPLO-NO-REAL",
  "generation": 2,
  "hint": "...EMPLO",
  "graceUntil": "2026-12-13T10:00:00.000Z"
}
```

`graceSeconds` es 0 a 2592000 (30 días, default 0): el secreto anterior sigue válido hasta `graceUntil`. 409 si el cliente está revocado o no usa `basic` ni `client_credentials`.

**Credenciales.**

- `GET .../credentials` devuelve `[{ id, type, generation, hint, status, graceUntil, expiresAt, createdAt }]`; `id` es el `kid` (o `secret-g<n>` para secretos), `type` es `api_key`, `public_key` o `secret`.
- `POST .../credentials` con `{ "type": "api_key" | "public_key", "publicJwk": {...} }` agrega una credencial (201, devuelve `IssuedCredentials`).
- `POST .../credentials/:kid/rotate` con `{ "graceSeconds": 0..2592000, "publicJwk": {...} }`: una `api_key` se rota solo con el `kid`; una `public_key` exige `publicJwk` nuevo. Cualquier otro caso da **422** `ROTATION_UNSUPPORTED`.
- `POST .../credentials/:kid/revoke` con `{ "reason": "..." }` (máx. 200) responde 204.

Los cambios publican eventos en el feed de revocaciones (SSE) que invalidan cachés de los adapters; ver la guía de operación.

## 8. Sitios de captcha

`SiteView`: `{ id, name, siteKey, allowedHosts, status, config, hasGatewaySecret, verifiedRate, version, secretGraceUntil, siteKeyGraceUntil, createdAt, deletedAt }`. `verifiedRate` es la tasa de verificación de las últimas 24 h (verificados en `siteverify` sobre desafíos emitidos, 0 a 1 con 4 decimales; `null` si no hubo emisiones); la traen el listado y el detalle (`GET`), y el alta, las rotaciones y el `PATCH` devuelven `null`. `version` es la versión optimista del sitio (`aud_version`, la sube el trigger de auditoría de datos en cada cambio). `siteKey` empieza con `gck_`; la secreta con `gcs`.

| Campo           | Reglas                                                                               |
| --------------- | ------------------------------------------------------------------------------------ |
| `name`          | 1 a 100                                                                              |
| `allowedHosts`  | 1 a 50 patrones de host (253 caracteres); arman también `frame-ancestors`, nunca `*` |
| `config`        | objeto (abajo); se valida y se completa con defaults                                 |
| `gatewaySecret` | 1 a 512; secreta del proveedor externo, cifrada, nunca devuelta (`hasGatewaySecret`) |

**Secreta del proveedor (`PUT .../captcha-sites/:siteId/gateway-secret`).** Es el camino recomendado para cargarla o reemplazarla (la consola usa este). Body `{ "secret": "<1 a 512>", "reason": "<1 a 200, opcional>" }`; exige `captcha:update` y step-up (MFA hecho hace 15 minutos o menos; si no, 401 `insufficient_user_authentication`). Acepta `If-Match` opcional, con la misma semántica que el `PATCH` (412 `VERSION_CONFLICT`), y responde el `SiteView` con `ETag`, nunca la secreta. Queda auditado como `admin.captcha-sites.gateway-secret` (`CAPTCHA_GATEWAY_SECRET_CHANGED`, detalle `replaced`). `POST` y `PATCH` siguen aceptando `gatewaySecret` por compatibilidad, pero desde 1.14.0 también exigen el mismo step-up cuando lo traen (sin `gatewaySecret`, no cambian).

```bash
curl -sS -X PUT "$ISSUER/v1/admin/tenants/$T/captcha-sites/$SITE/gateway-secret" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"secret":"<secreta del proveedor>","reason":"rotación en el proveedor"}'
```

| `status` | PATCH: `active` \| `suspended` |
| `reason` | PATCH, opcional: 1 a 200; motivo del cambio (va a `changed_reason`, ver abajo) |

`config`:

| Clave             | Valores                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ----------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ladder`          | 1 a 8 escalones `{ minScore: 0..100, kind: pow\|arithmetic\|riddle\|slider\|gateway }`; el primero en `minScore: 0`, sin repetidos                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `powBits`         | `{ min, max }` entre 1 y 24, `max >= min`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `riddles`         | banco de adivinanzas con prompts por idioma (`es`, `en`, `pt`; cargá cada adivinanza con respuesta válida en cada idioma, no una traducción literal que la cambie); las respuestas se guardan con HMAC. Semántica de edición en 8.1                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `enforcedActions` | acciones `^[a-z][a-z0-9_-]{0,31}$` que exigen captcha; con `login`, `register` o `reset` rige el resguardo del login propio (ver abajo)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `bindIp`          | boolean                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `slider`          | `{ tolerancePx: 1..50, trackWidth: 120..600 }`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `minSolveMs`      | por tipo (`pow`, `arithmetic`, `riddle`, `slider`): 0 a 60000                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `scoring`         | pesos 0..100 que suman al riesgo: `perFailure` (1..100, por fallo reciente de la IP) y por señal de interacción `webdriver` (40), `clickSkipped` (30), `clickTooFast` (20), `noPointerMoves` (10), `solveTooFast` (15); un peso en 0 apaga la señal                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `interaction`     | `{ clickMode: never\|always\|risk, riskThreshold: 0..100 }` (defaults `never` y 35): casilla "No soy un robot"; `risk` la exige con puntaje >= umbral o cliente sospechoso                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `widget`          | `{ mode: managed\|non_interactive\|invisible, providerRender?: frame\|host }` (defaults `managed` y `frame`). `mode`: modo por defecto del widget (si se exige la casilla siempre se muestra). `providerRender`: dónde se dibuja el proveedor externo; con `host` el `hostname` que informe el proveedor debe ser del sitio. `minVerifyingMs` (entero 0 a 3000, default 800): tiempo mínimo visible del estado «verificando»; el token llega a la página al terminar la animación. `footer` (default `null`): pie opcional `{ text: 1..60, linkText?: 1..30, linkUrl?: https hasta 300 }`, texto plano sin `<`, `>` ni caracteres de control, enlace completo (texto y URL) o ausente; `null` lo quita. Actualización parcial |
| `onSuspended`     | `reject` (default) \| `bypass`. Con `bypass`, un sitio suspendido deja pasar (kill switch para incidentes); cambiarlo se audita (`CAPTCHA_BYPASS_CHANGED`) y el panel lo advierte                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `defaultLocale`   | dos letras minúsculas                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `gateway`         | `{ provider: turnstile\|hcaptcha\|recaptcha, siteKey, failover: boolean, minScore?: 0..1, clientFailoverExtraBits?: 0..8, appearance?: always\|interaction-only\|execute }`; el escalón `gateway` lo exige. `minScore` (default 0,5) es el puntaje mínimo de reCAPTCHA v3; `clientFailoverExtraBits` (default 2), los bits de PoW extra del desafío local endurecido cuando el proveedor falla en el navegador (ver [4a §10](04a-api-publica.md)); `appearance` viaja al widget                                                                                                                                                                                                                                               |
| `rateLimit`       | opcional, `{ issuePerMinute?, redeemPerMinute?, siteverifyPerMinute? }`, cada uno 1 a 100000, **por sitio e IP** (`siteverify` por sitio y `remoteip`). Sin configurar, rige solo el límite global; al superarlo, **429** con `Retry-After`. `redeemPerMinute` aplica a `solve` y `redeem`. Reemplaza la sección completa (`{}` quita los límites propios)                                                                                                                                                                                                                                                                                                                                                                    |
| `escalation`      | opcional, escalada por volumen (8.3): `{ enabled, windowSeconds: 60..3600, everyAttempts: 2..1000, powBitsPerStep: 0..8, requireGatewayAt: 1..100000 \| null, blockAt: 1..100000 \| null, failoverQuota: 0..20 }`. Defaults `true`, 600, 10, 2, 20, `null` (apagado), 2. Actualización parcial: lo no enviado conserva el valor; `null` apaga `requireGatewayAt` o `blockAt`. Si ambos existen, `blockAt > requireGatewayAt`                                                                                                                                                                                                                                                                                                  |
| `events`          | opcional, `{ storeClientIp: boolean, storeUserAgent: boolean, retentionDays?: 1..365 }`; desde 1.13.0 **ambos encendidos por defecto** (IP y User-Agent en claro: datos personales; ver 8.2 y [12.5](12-operacion.md#125-retención-y-purga)). Reemplaza la sección completa: lo no enviado vuelve a encendido. Un sitio que ya tenía `false` guardado lo conserva                                                                                                                                                                                                                                                                                                                                                             |

```bash
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/captcha-sites" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"formulario-contacto","allowedHosts":["www.example.com"],
       "config":{"enforcedActions":["contact"],"ladder":[{"minScore":0,"kind":"pow"},{"minScore":50,"kind":"slider"}]}}'
```

La respuesta (201) es el `SiteView` más `"secret": "gcs..."` (una sola vez). `POST .../rotate-secret` (200) devuelve lo mismo con secreta nueva y deja la anterior válida durante `secretGraceUntil`; `POST .../rotate-sitekey` (200) devuelve el `SiteView` con la nueva `siteKey` y la anterior vigente hasta `siteKeyGraceUntil`. Ambas aceptan un cuerpo opcional `{ "graceHours": 0..168 }` que elige la gracia de **esa** rotación (entero; `0` invalida la anterior al instante; sin valor, la global `CAPTCHA_SECRET_GRACE_SECONDS` o `CAPTCHA_SITEKEY_GRACE_SECONDS`); un valor fuera de rango, decimal o no numérico es **400**. La gracia efectiva queda en la auditoría (`admin.captcha-sites.rotate-secret` / `rotate-sitekey`, `reason: "grace-hours:<n>"`). `GET .../metrics?hours=24` (1 a 720) devuelve buckets por hora `[{ bucket, issued, solved, failed, redeemed, escalated, verified, invalid, duplicate, expired, bypass }]` (`verified` es `redeemed` sin los bypass). También acepta `from` y `to` en ISO 8601 (ventana de hasta 720 h; sin `from`, `hours` hacia atrás desde `to`; rango invertido o mayor es 400) y `totals=true`, que cambia la respuesta a `{ "items": [...], "totals": { ...mismos contadores } }`; con filtros opcionales `action`, `hostname`, `browser` (`chrome|firefox|safari|edge|other`), `os` (`windows|macos|linux|android|ios|other`), `provider` (el que actuó: `local|turnstile|hcaptcha|recaptcha|other`) y `level` (`pow|arithmetic|riddle|slider|gateway|bypass|failover|other`); sin filtros suma todas las dimensiones. Un valor fuera de esos conjuntos es **400**. Las dimensiones tienen cardinalidad acotada: la acción es una de las conocidas del sitio (`enforcedActions` y `default`) o `other`, el hostname es el patrón permitido que coincidió o `other`, y proveedor y nivel salen de conjuntos cerrados. `provider` es `local` para el motor propio y el del proveedor configurado para el desafío `gateway`; `level` es el tipo de desafío servido, `bypass` para el sitio suspendido y `failover` para el desafío local endurecido tras un fallo del proveedor en el navegador. Las filas anteriores a estas dos dimensiones quedan en `other`. El nivel `failover` cuenta en `issued`, `solved` y `failed`; `redeemed` (el `siteverify`) no puede distinguirlo porque el token GCT-1 no lo lleva. `escalated` cuenta los desafíos emitidos por encima del primer escalón. `GET .../events` lista el log de eventos (8.2). En el alta, una config inválida da **400**; en el `PATCH`, **422** `CAPTCHA_CONFIG_INVALID` con `reasons` (ver 8.1). Uso desde el cliente: [4a. API pública](04a-api-publica.md) y [5. Flujos](05-flujos.md), captcha.

**Resguardo del login propio (desde 1.16.0).** Las acciones `login`, `register` y `reset` de `enforcedActions` las exige el propio guardian y las resuelve **su** login-ui (`LOGIN_UI_URL`). Un sitio que las declare se valida al guardar (alta, `PATCH` y `guardian-seed`) con dos reglas, y si no las cumple la respuesta es **422** `CAPTCHA_CONFIG_INVALID` con estas `reasons` (también en el alta, para que la consola muestre el motivo):

| Código                                  | Regla                                                                                                                                                                                                 |
| --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enforcedActions.loginUiHostNotAllowed` | `allowedHosts` debe admitir el host de `LOGIN_UI_URL` (mismo criterio que el iframe: exacto o `*.dominio`). Si no, `frame-ancestors` del iframe `/captcha/v1/frame` bloquea la login-ui y nadie entra |
| `enforcedActions.providerRenderHost`    | `widget.providerRender` no puede ser `host`: la CSP de la login-ui no carga scripts de terceros                                                                                                       |

Un sitio de **otro producto** (por ejemplo `enforcedActions: ["contact"]` verificado con `siteverify`) no se ve afectado. En el `PATCH` la regla se aplica cuando el cambio toca `config`, `allowedHosts` o reactiva el sitio (`status: "active"`, también con `?dryRun=true`): renombrar o **suspender** un sitio ya mal guardado sigue funcionando. Para datos guardados antes de 1.16.0, el servidor **ignora** en tiempo de ejecución el sitio que no cumpla (la política `GET /v1/tenants/:slug/captcha` no lo publica y el login, el registro y el reset no piden captcha por él) y deja un `warn` por sitio en el log (`sitio de captcha <id> ignorado para el login propio (...)`), sin secretos. Corregilo agregando el host de la login-ui a `allowedHosts` (o con `providerRender: "frame"`), o quitando esas acciones.

> **Alta declarativa (GitOps).** Los mismos sitios se pueden declarar en el `seed.json` de `guardian-seed` (`captchaSites`), con la misma validación y semántica que el `PATCH`; ver [01-instalacion](01-instalacion.md) (primer arranque) y [12-operacion](12-operacion.md#gitops-con-argo-cd-seed-declarativo).

### 8.1 Editar la configuración (`PATCH`)

El `PATCH` es parcial **por sección** de `config`: las secciones ausentes conservan su valor; las enviadas lo reemplazan. Toda la configuración sigue viviendo en el JSON `config` validado por el servidor (no hay tablas ni constantes de preguntas fuera de él).

**Riddles: reemplazo de lista, respuestas de solo escritura.** Enviar `riddles` reemplaza la lista completa: lo que no mandes **se elimina**. El `GET` nunca devuelve respuestas ni HMAC: por pregunta solo `{ id, prompts, answers: <cantidad>, answerRefs: ["r1", ..., "rN"] }`. Las referencias son posicionales (posición dentro de las respuestas guardadas), no derivan del valor ni del HMAC y valen mientras la lista no cambie; por eso el panel siempre manda `If-Match`.

| Entrada de la pregunta                                  | Resultado                                                                                      |
| ------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `id` existente, sin `answers` ni `keepAnswers`          | conserva **todas** las respuestas; los `prompts` se reemplazan por los enviados                |
| `id` existente con `answers`                            | reemplaza **todas** las respuestas (compatibilidad)                                            |
| `id` existente con `keepAnswers: ["r1","r3"]`           | conserva esas y suma las de `answers` (si hay), deduplicado; permite quitar una sola respuesta |
| `id` nuevo sin `answers`                                | **422** `riddles.newNeedsAnswers`                                                              |
| `id` nuevo con `keepAnswers`                            | **422** `riddles.keepNew`                                                                      |
| `answers: []` sin `keepAnswers`, o total fuera de 1..10 | **422** `riddles.answersCount` (no se deja una pregunta sin respuestas)                        |
| referencia inexistente en `keepAnswers`                 | **422** `riddles.keepRef`                                                                      |

`keepAnswers` sin `If-Match` se resuelve contra la versión **vigente** en el momento de escribir; con referencias posicionales conviene mandar siempre `If-Match`.

**Concurrencia optimista.** `GET .../captcha-sites/:siteId` y la respuesta del `PATCH` llevan `ETag: "<version>"` (por ejemplo `"7"`; el valor es `SiteView.version`). El `PATCH` acepta `If-Match` **opcional**: se aceptan `"7"`, `W/"7"` y `7`; `*` equivale a no mandarlo; un formato inválido da 400. Si no coincide con la versión vigente: **412** (`application/problem+json`, `code: "VERSION_CONFLICT"`) y no se escribe nada. La escritura es atómica (`UPDATE ... WHERE id = ? AND aud_version = <leída>`): una carrera entre dos administradores termina en 412 para el segundo. Sin `If-Match`, una carrera se relee y reintenta (hasta 3 veces; luego 409): la última escritura gana. CORS permite el header `If-Match` y expone `ETag`.

**Motivo.** `reason` (body, 1 a 200) tiene prioridad sobre `X-Change-Reason`; viaja al contexto de auditoría de la transacción y queda en `changed_reason` de `captcha_site` y en `data_audit_log` (además del evento `admin.captcha-sites.update`, `CONFIG_UPDATED`). Es opcional en la API; el panel lo exige siempre.

**422 `CAPTCHA_CONFIG_INVALID`.** `reasons` es una lista de códigos `sección.detalle` (nunca valores): `config.object`, `ladder.invalid`, `ladder.gatewayRequired`, `gateway.invalid`, `gateway.minScore`, `gateway.clientFailoverExtraBits`, `gateway.appearance`, `widget.mode`, `widget.providerRender`, `widget.minVerifyingMs`, `widget.footer` (no es objeto ni `null`, o trae una clave ajena), `widget.footer.text`, `widget.footer.linkText`, `widget.footer.linkUrl`, `widget.footer.link` (texto y URL del enlace van juntos), `escalation.invalid`, `escalation.<clave>` (`enabled`, `windowSeconds`, `everyAttempts`, `powBitsPerStep`, `requireGatewayAt`, `blockAt`, `failoverQuota`, o una clave ajena; `escalation.blockAt` también si no supera a `requireGatewayAt`), `rateLimit.invalid`, `rateLimit.<clave>` (`issuePerMinute`, `redeemPerMinute`, `siteverifyPerMinute`, o una clave ajena), `events.invalid`, `events.<clave>` (`storeClientIp`, `storeUserAgent`, `retentionDays`, o una clave ajena), `enforcedActions.invalid`, `bindIp.invalid`, `scoring.invalid`, `scoring.<clave>` (`perFailure`, `webdriver`, `clickSkipped`, `clickTooFast`, `noPointerMoves`, `solveTooFast`), `interaction.invalid`, `interaction.clickMode`, `interaction.riskThreshold`, `widget.mode`, `onSuspended.invalid`, `defaultLocale.invalid`, `powBits.invalid`, `slider.invalid`, `minSolveMs.<tipo>`, `riddles.list`, `riddles.id`, `riddles.prompts`, `riddles.newNeedsAnswers`, `riddles.answersCount`, `riddles.keepList`, `riddles.keepNew`, `riddles.keepRef`, `riddles.duplicateIds`, `enforcedActions.loginUiHostNotAllowed`, `enforcedActions.providerRenderHost` (resguardo del login propio, ver abajo). (Antes el `PATCH` respondía 400 sin lista.)

**`?dryRun=true`.** Valida y devuelve el `SiteView` resultante **sin escribir** (header `X-Dry-Run: true`; mismas reglas, incluidos 412 y 422). Sirve para "ver cambios" antes de guardar.

```bash
# 1) Leer: ETag y version
curl -sS -i "$ISSUER/v1/admin/tenants/$T/captcha-sites/$SITE" -H "Authorization: Bearer $TOKEN"
# HTTP/1.1 200 OK
# ETag: "7"
# {"id":"...","version":7,"config":{"riddles":[{"id":"q1","prompts":{"es":"..."},"answers":3,"answerRefs":["r1","r2","r3"]}], ...}}

# 2) Cambiar solo el puntaje por fallo (las demás secciones no se tocan)
curl -sS -i -X PATCH "$ISSUER/v1/admin/tenants/$T/captcha-sites/$SITE" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -H 'If-Match: "7"' \
  -d '{"reason":"endurecer ante abuso","config":{"scoring":{"perFailure":30}}}'
# 200 y ETag: "8"   |   412 {"code":"VERSION_CONFLICT"} si otro cambió antes

# 3) Editar los textos de q1 conservando sus respuestas, y quitar la 2.ª respuesta de q2
curl -sS -X PATCH "$ISSUER/v1/admin/tenants/$T/captcha-sites/$SITE" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -H 'If-Match: "8"' \
  -d '{"reason":"revisión de banco","config":{"riddles":[
        {"id":"q1","prompts":{"es":"¿De qué color es el cielo?","en":"What color is the sky?"}},
        {"id":"q2","prompts":{"es":"Dos más dos"},"keepAnswers":["r1","r3"]},
        {"id":"q3","prompts":{"es":"Capital de Francia"},"answers":["París","Paris"]}]}}'

# 4) Solo validar
curl -sS -X PATCH "$ISSUER/v1/admin/tenants/$T/captcha-sites/$SITE?dryRun=true" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"config":{"riddles":[{"id":"nuevo","prompts":{"es":"x"}}]}}'
# 422 {"code":"CAPTCHA_CONFIG_INVALID","reasons":["riddles.newNeedsAnswers"]}
```

**Filtros del listado.** `GET .../captcha-sites` acepta `search` (texto en el nombre o en un hostname), `status` (`active`, `suspended`, `revoked`), `provider` (`local`, `turnstile`, `hcaptcha`, `recaptcha`), `mode` (`widget.mode`) y `hostname` (hostname concreto que el sitio admite, con comodines). Se combinan entre sí y con la paginación.

### 8.2 Eventos del sitio (`GET .../captcha-sites/:siteId/events`)

Permiso `captcha:read`; siempre acotado al tenant del administrador (un sitio ajeno es 404). Devuelve `{ items, nextCursor }` (con `withTotal=true`, además `total` y `totalCapped`; se cuenta hasta 10000), los más nuevos primero. Cada evento: `{ id, ts, outcome, kind, level, action, hostname, browser, os, interaction, interacted, solveMs, score, errorCode, ip, userAgent, cid, provider }`. **Nunca** devuelve el hash de la IP: la tabla `captcha_event` guarda siempre `ipH` (HMAC con fecha, el mismo esquema de GCT-1) y `browser`/`os` en buckets gruesos derivados del `User-Agent`. `ip` y `userAgent` son `null` si el sitio apagó `events.storeClientIp` / `events.storeUserAgent` (ver abajo). `cid` es el id del desafío (une emitido, resuelto, verificado y duplicado) y `provider`, quién actuó.

| Query           | Valores                                                                                                                                                                                 |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `outcome`       | uno o varios (`outcome=failed&outcome=invalid` o `outcome=failed,invalid`): `issued`, `solved`, `failed`, `verified`, `invalid`, `duplicate`, `expired`, `rejected-suspended`, `bypass` |
| `hostname`      | hostname exacto                                                                                                                                                                         |
| `action`        | `^[a-z][a-z0-9_-]{0,31}$`                                                                                                                                                               |
| `from`, `to`    | ISO 8601                                                                                                                                                                                |
| `sameIpAs`      | id de un evento: solo los que tienen el mismo `ipH` (mismo día UTC: el hash incluye la fecha). Si el evento no existe o no tiene IP, la lista es vacía                                  |
| `ip`            | IP exacta (v4 o v6), solo sobre eventos que la guardaron. Se normaliza igual que al guardar (`2001:db8::1` encuentra `2001:db8:0:0:0:0:0:1`); un valor inválido es 400                  |
| `ipPrefix`      | prefijo con punto o dos puntos final, por octeto (v4: `10.`, `10.1.`, `10.1.2.`) o por grupo (v6: `2001:db8:`); sin `::`, sin comodines ni regex; inválido es 400                       |
| `userAgent`     | texto contenido en el User-Agent guardado (hasta 100 caracteres, sin distinguir mayúsculas; se busca literal, nunca como regex)                                                         |
| `cursor`        | `nextCursor` de la página anterior                                                                                                                                                      |
| `limit`         | 1 a 100 (default 50); más de 100 es 400                                                                                                                                                 |
| `cid`           | id del desafío                                                                                                                                                                          |
| `provider`      | `local`, `turnstile`, `hcaptcha`, `recaptcha`, `other` (sin dato)                                                                                                                       |
| `kind`, `level` | tipo de desafío y escalón (entero)                                                                                                                                                      |
| `errorCode`     | código interno exacto                                                                                                                                                                   |
| `browser`, `os` | buckets gruesos (`chrome`, `firefox`, `safari`, `edge`, `other`; `windows`, `macos`, `linux`, `android`, `ios`, `other`)                                                                |
| `withTotal`     | `true` agrega `total` y `totalCapped`                                                                                                                                                   |

Cuándo se emite cada `outcome`: `issued` al emitir un desafío (`score` = puntaje de riesgo); `failed` al fallar `solve` o el canje (`errorCode`: `wrong`, `too_fast`, `honeypot`, `ip_mismatch`, `click_required`, `risk_signals`...); `solved` al **canjear** el ticket (lleva `interacted`, el `solveMs` medido por el servidor y el `score` de las señales); `verified` en un `siteverify` correcto; `invalid`, `duplicate` y `expired` en `siteverify` con token inválido, ya usado o vencido (o desafío/ticket vencido o reutilizado); `rejected-suspended` si el sitio suspendido rechazó una llamada; `bypass` al emitir/verificar con `onSuspended: bypass`. Los eventos de `siteverify` solo tienen el User-Agent del cliente final si el backend lo manda (`remoteua` o las cabeceras de origen, [4a §10](04a-api-publica.md#10-captcha)); si no, `browser` y `os` quedan en `other`. `errorCode` internos de `siteverify`: `already-verified`, `token-expired`, `site-mismatch`, `invalid-input-response`; de `redeem`: `already-redeemed` (antes `ticket_reused`). La respuesta pública no cambia.

**IP y User-Agent en claro (encendidos por defecto).** Salvo que `config.events.storeClientIp` / `storeUserAgent` estén en `false`, cada evento nuevo del sitio guarda además `ip` (forma canónica: v4 con cuatro octetos; v6 en ocho grupos en minúscula sin ceros a la izquierda ni `::`; una v4 mapeada se guarda como v4; hasta 45 caracteres) y `user_agent` (sin caracteres de control, truncado a 512). Son **datos personales**: la base legal, el aviso a las personas y la retención son responsabilidad de quien opera el sitio ([12.5](12-operacion.md#125-retención-y-purga)). El `ipH` se sigue guardando siempre. Al apagar la opción, los eventos nuevos dejan de guardar esos datos; los ya guardados quedan hasta borrarlos o hasta que venza la retención.

**Agrupados.** `GET .../events/top?by=ipH|ip|userAgent` (mismos filtros, p. ej. `outcome`, `from`, `to`; `limit` 1 a 100, default 10) responde `{ "by": "ip", "items": [{ "value": "203.0.113.10", "count": 42 }] }`, de mayor a menor. Los eventos sin el dato no cuentan. `by=ipH` agrupa por el hash de IP del día.

**Exportación.** `GET .../events/export?format=csv|ndjson` (default `csv`, permiso `captcha:read`, mismos filtros) transmite en streaming hasta 100000 eventos, los más nuevos primero. El CSV antepone `'` a las celdas que empiezan como fórmula. Queda auditada (`admin.captcha-sites.export-events`, código `CAPTCHA_EVENTS_EXPORTED`).

`POST .../captcha-sites/:siteId/events/clear-client-data` (permiso `captcha:update`, 200) borra la IP y el User-Agent **ya guardados** del sitio (`ip` y `user_agent` pasan a `NULL`; el resto del evento y su `ipH` se conservan) y responde `{ "cleared": <eventos limpiados> }`. Queda auditado (`admin.captcha-sites.clear-client-data`, código `CAPTCHA_CLIENT_DATA_CLEARED`, es/en/pt).

```bash
# Fijar una retención de 7 días
curl -sS -X PATCH "$ISSUER/v1/admin/tenants/$T/captcha-sites/$SITE" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"reason":"investigar abuso","config":{"events":{"storeClientIp":true,"retentionDays":7}}}'

# Buscar por prefijo y por User-Agent
curl -sS "$ISSUER/v1/admin/tenants/$T/captcha-sites/$SITE/events?ipPrefix=203.0.113.&userAgent=Firefox" \
  -H "Authorization: Bearer $TOKEN"

# Borrar lo ya guardado
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/captcha-sites/$SITE/events/clear-client-data" \
  -H "Authorization: Bearer $TOKEN"
# {"cleared":128}
```

Errores propios del modo gateway que aparecen en `errorCode` de los eventos `failed`: `gateway-hostname-mismatch`, `gateway-action-mismatch`, `gateway-cdata-mismatch`, `gateway-low-score`, `gateway-client-failover` (el proveedor falló en el navegador y se emitió el desafío local endurecido), `gateway-client-failover-denied` (idem, pero sin cupo o con volumen alto: se sigue exigiendo el proveedor), `volume-blocked` (429 por `escalation.blockAt`), `unavailable` (idem sin failover permitido) y `gateway_unavailable` (el servidor del proveedor no respondió); ver [4a §10](04a-api-publica.md).

> **Pérdida acotada.** Los eventos se escriben con un buffer en memoria (volcado cada 2 s o al juntar 200, con tope de 5000) para no bloquear el request. Si el proceso cae o la base no responde al volcar, se pierde a lo sumo el buffer pendiente (del orden de 2 s de eventos). Es telemetría de diagnóstico, no auditoría: la auditoría real es `audit_event`. La retención global es `CAPTCHA_EVENTS_RETENTION_DAYS`; el sitio puede acortarla con `events.retentionDays` ([12.5](12-operacion.md#125-retención-y-purga)).

### 8.3 Escalada por volumen (`escalation`)

**El problema.** La escalera de riesgo sube con los **fallos** de la IP. Un bot que resuelve (la PoW se fuerza por fuerza bruta y las señales de interacción se inventan) **nunca falla**, así que nunca escala y acuña tokens sin parar en el primer escalón. La **PoW es un COSTO, no una prueba de humanidad**: encarece la automatización, no la impide. Por eso, en **alta de usuarios y login configurá un gateway** (`turnstile`, `hcaptcha` o `recaptcha`) y dejá la escalada por volumen activa.

**Cómo funciona.** El servidor cuenta, por sitio y por **hash de la IP con fecha** (nunca la IP en claro en Redis), los **intentos**: cada `issue` suma 1 (un intento completo cuenta una sola vez; `solve` y `redeem` solo leen el contador para el bloqueo y el cupo de failover). La ventana es fija (`windowSeconds`; Redis compartido entre pods, memoria acotada por pod sin Redis). Sin IP conocida no se cuenta. Con `tramos = floor(volumen / everyAttempts)`:

- Cada tramo sube **un escalón** de la escalera: nivel efectivo = el mayor entre el del puntaje de riesgo y el del volumen.
- Mientras el escalón sea `pow`, cada tramo suma `powBitsPerStep` bits (tope absoluto 24).
- Pasado el **último** escalón de la escalera: si el sitio tiene `gateway` se sirve el **gateway**; si no, queda el último tipo local disponible (el visual: slider, adivinanza o aritmética según la escalera) y, si es `pow`, con los bits al máximo.
- Desde `requireGatewayAt` (si el sitio tiene `gateway`): se exige el gateway **sin importar la escalera**. `null` = nunca forzar.
- Desde `blockAt` (opcional, apagado por defecto: detrás de una NAT corporativa muchas personas comparten IP): `issue`, `solve` y `redeem` responden **429** `rate-limited` con `Retry-After` = segundos que faltan para cerrar la ventana. El evento `volume-blocked` se registra una sola vez por ventana, al cruzar el umbral, para no multiplicar escrituras durante un ataque.

Además, el escalón elegido **nunca baja**: si no está disponible (p. ej. banco de adivinanzas vacío o gateway no configurado) se sube al siguiente disponible y, si no hay ninguno superior, queda el más alto disponible con la PoW al máximo.

```mermaid
sequenceDiagram
  autonumber
  participant B as Bot o navegador
  participant AS as auth-server
  participant R as Redis
  participant P as Proveedor (gateway)
  B->>AS: issue
  AS->>R: suma 1 al volumen de sitio e ipH
  alt volumen mayor o igual a blockAt
    AS-->>B: 429 con Retry-After hasta el fin de la ventana
  else volumen mayor o igual a requireGatewayAt
    AS-->>B: desafio gateway (gateway-forced)
    B->>P: resuelve en el proveedor
    B->>AS: solve con el token del proveedor
    AS->>P: siteverify
  else cada everyAttempts sube un escalon
    AS-->>B: pow, aritmetica, slider (volume-escalated)
    Note over AS,B: pasado el ultimo escalon: gateway si existe o tope local con PoW maxima
  end
```

**Ejemplo completo** (alta con gateway: escala cada 5 pasos, exige el proveedor desde 15 y bloquea desde 60):

```bash
curl -sS -X PATCH "$ISSUER/v1/admin/tenants/$T/captcha-sites/$SITE" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -H 'If-Match: "7"' \
  -d '{"reason":"endurecer el alta contra bots que resuelven",
       "config":{
         "gateway":{"provider":"turnstile","siteKey":"0x4AAAAAAAexample","failover":true},
         "escalation":{"enabled":true,"windowSeconds":600,"everyAttempts":5,"powBitsPerStep":2,
                       "requireGatewayAt":15,"blockAt":60,"failoverQuota":2}}}'
```

Misma sección en el `seed.json` (`captchaSites[].config.escalation`), con la misma validación:

```json
{
  "captchaSites": [
    {
      "tenant": "demo",
      "name": "alta",
      "allowedHosts": ["www.example.com", "login.example.com"],
      "config": {
        "enforcedActions": ["register", "login"],
        "gateway": {
          "provider": "hcaptcha",
          "siteKey": "10000000-ffff-ffff-ffff-000000000001",
          "failover": true
        },
        "escalation": {
          "everyAttempts": 5,
          "requireGatewayAt": 15,
          "blockAt": 60,
          "failoverQuota": 2
        }
      }
    }
  ]
}
```

**Cupo del failover del navegador.** Un cliente puede **declarar** que el proveedor falló (`providerFailed` o `unavailable` en el `solve`) sin prueba. Para que no sea una puerta para saltarse el gateway a voluntad, esa declaración solo se acepta si el volumen es menor que `everyAttempts` **y** quedan usos del cupo `failoverQuota` en la ventana (contador por sitio e `ipH`). Si no, el `solve` responde `{ "success": false, "next": {gateway} }` y el evento `failed` lleva `errorCode: gateway-client-failover-denied`: se sigue exigiendo el proveedor. `failoverQuota: 0` desactiva ese failover. El failover porque el **servidor** no pudo hablar con el proveedor (`gateway_unavailable`) no cambia.

**Eventos y métricas.** Los eventos usan los resultados existentes; la razón va en `errorCode`: `issued` con `volume-escalated` (el volumen subió el escalón o los bits) o `gateway-forced` (se sirvió el gateway por `requireGatewayAt` o por pasar el tope), y `failed` con `volume-blocked` (429) o `gateway-client-failover-denied`. Las métricas cuentan `issued` y `escalated` (si el nivel es mayor a 0) y `failed` en los bloqueos y rechazos; no hay dimensiones nuevas. El cambio de `escalation` queda en la auditoría de la config (`admin.captcha-sites.update` y `data_audit_log`, motivo incluido) como cualquier sección. En el panel está en **Configuración > Escalada por volumen** (ver [6](06-pantallas.md)).

## 9. Política de login

Valores efectivos = base de datos y, para el campo que falta, la variable de entorno equivalente. El `PUT` **reemplaza** el documento: un campo ausente vuelve al valor de entorno.

| Ámbito     | Ruta                                       | Campos                                                           | Rango                          |
| ---------- | ------------------------------------------ | ---------------------------------------------------------------- | ------------------------------ |
| Tenant     | `/v1/admin/tenants/:tenantId/login-policy` | `maxFailedAttempts`, `lockoutSeconds`, `lockoutMaxSeconds`       | 3 a 50, 5 a 3600, 30 a 86400   |
| Plataforma | `/v1/admin/platform/login-policy`          | `ipMaxFailedAttempts`, `ipLockoutSeconds`, `ipLockoutMaxSeconds` | 3 a 1000, 5 a 3600, 30 a 86400 |

Equivalentes de entorno: `LOGIN_MAX_FAILED_ATTEMPTS`, `LOGIN_LOCKOUT_SECONDS`, `LOGIN_LOCKOUT_MAX_SECONDS`, `LOGIN_IP_MAX_FAILED_ATTEMPTS`, `LOGIN_IP_LOCKOUT_SECONDS`, `LOGIN_IP_LOCKOUT_MAX_SECONDS` (ver [3. Configuración](03-configuracion.md)). El `PUT` exige **step-up** porque puede debilitar la protección contra fuerza bruta.

```bash
curl -sS -X PUT "$ISSUER/v1/admin/tenants/$T/login-policy" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"maxFailedAttempts":5,"lockoutSeconds":60,"lockoutMaxSeconds":3600}'
```

```json
{
  "configured": { "maxFailedAttempts": 5, "lockoutSeconds": 60, "lockoutMaxSeconds": 3600 },
  "effective": { "maxFailedAttempts": 5, "lockoutSeconds": 60, "lockoutMaxSeconds": 3600 },
  "defaults": { "maxFailedAttempts": 5, "lockoutSeconds": 30, "lockoutMaxSeconds": 3600 }
}
```

Errores: **422** `LOGIN_POLICY_INVALID` con `reasons`: `UNKNOWN_FIELD:<campo>`, `OUT_OF_RANGE:<campo>`, `MAX_BELOW_BASE:<campo>` (el máximo no puede ser menor que la base). Los campos deben ser enteros (400 si no).

## 10. Proveedores de notificación (plataforma)

Cadena por canal: los proveedores `active` de la base, ordenados por `priority`; si no hay ninguno, la configuración `NOTIFY_*` de entorno. Cada proveedor tiene circuit breaker y failover.

`ProviderView`: `{ id, channel, type, name, priority, status, settings, secretConfigured, createdAt, updatedAt, deletedAt }`. `GET /v1/admin/notification-providers` devuelve además `channels`: `[{ channel, source: "database"|"environment", providers: [{ name, state }] }]` con el estado del circuito.

| Campo      | Reglas                                                                                                 |
| ---------- | ------------------------------------------------------------------------------------------------------ |
| `channel`  | `sms` \| `email`                                                                                       |
| `type`     | sms: `twilio`, `infobip`, `aws-sns`; email: `smtp`, `ses`, `sendgrid` (debe corresponder al canal)     |
| `name`     | 1 a 64, `^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`                                                       |
| `priority` | 0 a 10000                                                                                              |
| `status`   | `active` \| `disabled`                                                                                 |
| `settings` | objeto **no secreto**, claves cerradas por tipo (abajo)                                                |
| `secret`   | objeto **solo escritura**, hasta 900 bytes de JSON, valores de hasta 512; se guarda en un bloque GKB-1 |

| Tipo       | `settings` (obligatorias en negrita)             | `secret`              |
| ---------- | ------------------------------------------------ | --------------------- |
| `twilio`   | **`accountSid`**, **`from`**                     | **`authToken`**       |
| `infobip`  | **`baseUrl`** (https), `from`                    | **`apiKey`**          |
| `aws-sns`  | **`region`**, `senderId`                         | (sin secreto)         |
| `smtp`     | **`host`**, **`from`**, `port`, `secure`, `user` | `password` (opcional) |
| `ses`      | **`region`**, **`from`**                         | (sin secreto)         |
| `sendgrid` | **`from`**                                       | **`apiKey`**          |

```bash
curl -sS -X POST "$ISSUER/v1/admin/notification-providers" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"channel":"email","type":"smtp","name":"smtp-principal","priority":10,
       "settings":{"host":"smtp.example.com","port":587,"from":"no-reply@example.com","user":"mailer"},
       "secret":{"password":"clave-de-ejemplo"}}'
```

Respuesta **201** con el `ProviderView` (`"secretConfigured": true`, nunca el valor) o **202** `{ "status": "pending", "requestId": "..." }` si el tenant de origen tiene maker-checker activo (crear y cambiar proveedores lo exigen; acción `notification-provider.create`/`update`). `POST` y `PATCH` requieren **step-up**. `PATCH :providerId` acepta `name`, `priority`, `settings`, `secret`. `PATCH :providerId/status` acepta `{ "status": "active" | "disabled" }` (sin maker-checker). `DELETE` es lógico y descarta el secreto.

Errores: **422** `NOTIFICATION_PROVIDER_INVALID` con `reasons` como `SETTING_REQUIRED:<campo>`, `SETTING_INVALID:<campo>`; **409** (nombre duplicado, tipo que no corresponde al canal, proveedor en estado incompatible).

**Prueba de envío.**

```bash
curl -sS -X POST "$ISSUER/v1/admin/notification-providers/$PROVIDER/test" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"to":"ops@example.com"}'
# 200 {"delivered":true}   |   200 {"delivered":false,"errorCode":"TIMEOUT"}   (o "PROVIDER_ERROR")
```

`to` tiene de 3 a 254 caracteres. Límite: **3 por minuto y proveedor** (429 con `Retry-After: 60`). Queda en el ledger y en la auditoría.

El ledger de envíos de un tenant está en `GET /v1/admin/tenants/:tenantId/notifications?limit=` (`notifications:read`): `{ items: [{ id, at, channel, provider, recipient (enmascarado), template, status, attempt, errorCode }] }`.

## 11. Branding

Lectura y escritura del documento de branding. El `PUT` reemplaza el documento completo; un campo ausente usa el default. Los tokens, su semántica y los overrides por pantalla se describen en [THEMING](../THEMING.md).

| Ámbito     | Escritura                                  | Lectura                                                                                           | Permiso                                               |
| ---------- | ------------------------------------------ | ------------------------------------------------------------------------------------------------- | ----------------------------------------------------- |
| Tenant     | `PUT /v1/admin/tenants/:tenantId/branding` | `GET /v1/admin/tenants/:tenantId/branding` (documento) y pública `GET /v1/tenants/:slug/branding` | `branding:update` / `branding:read`                   |
| Plataforma | `PUT /v1/admin/platform/branding`          | `GET /v1/admin/platform/branding` (documento guardado) y pública `GET /v1/platform/branding`      | `platform-settings:update` / `platform-settings:read` |

Las lecturas públicas aceptan `?screen=<screenId>` (catálogo cerrado `SCREEN_IDS`) y devuelven además los tokens de esa pantalla mezclados sobre el global; llevan `Cache-Control: public, max-age=60`.

Campos del documento (todos opcionales): `logoUrl`, `faviconUrl`, `primaryColor`, `accentColor` (compatibilidad), `palette` (`light`/`dark`, cada una con `primary`, `accent`, `bg`, `surface`, `text`, `muted`, `danger` en `#RRGGBB`), `colorScheme` (`light`, `dark`, `auto`), `radius` (0 a 24), `fontFamily`, `fontCssUrl` (https y con origen en `GUARDIAN_BRANDING_FONT_ORIGINS`), `spacing` (0.75 a 1.5), `shadow` (`none`, `sm`, `md`), `buttonStyle` (`solid`, `outline`), `logoPosition` (`top`, `left`), `texts` (`loginTitle`, `loginSubtitle`, `consentTitle`, `footer`, por idioma), `screens.<screenId>` y `notificationTexts.<lang>` (`emailSubject` 120, `emailHeader` 200, `emailFooter` 300, `smsPrefix` 30 caracteres).

`screenId` válidos: login-ui `login`, `mfa`, `passkey`, `recovery`, `consent`, `account`, `error`, `logout`; admin-console `admin-home`, `admin-tenants`, `admin-users`, `admin-roles`, `admin-sources`, `admin-consumers`, `admin-clients`, `admin-captcha`, `admin-approvals`, `admin-audit`, `admin-master-keys`, `admin-providers`, `admin-login-policy`, `admin-branding`, `admin-data-audit`; y `captcha-widget`, `email`, `sms`.

```bash
curl -sS -X PUT "$ISSUER/v1/admin/tenants/$T/branding" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"logoUrl":"https://cdn.example.com/logo.svg","colorScheme":"auto","radius":8,
       "palette":{"light":{"primary":"#0B5FFF","accent":"#00A88F","bg":"#FFFFFF","surface":"#F4F6FA","text":"#101828","muted":"#475467","danger":"#B42318"}},
       "notificationTexts":{"es":{"emailSubject":"Tu código de acceso"}}}'
```

Errores: **422** `BRANDING_INVALID` con `reasons`: `UNKNOWN_FIELD:<campo>`, `URL_INVALID:<campo>`, `FONT_ORIGIN_NOT_ALLOWED`, `COLOR_INVALID:<ruta>`, `PALETTE_INCOMPLETE:<ruta>`, `CONTRAST:text-on-bg:<ruta>` y `CONTRAST:text-on-surface:<ruta>` (AA 4.5:1), `OUT_OF_RANGE:<campo>`, `INVALID_VALUE:<campo>`, `TEXTS_INVALID`, `TEXT_INVALID`, `TOO_MANY_LANGS`, `SCREENS_INVALID`, `SCREEN_INVALID:<id>`, `UNKNOWN_SCREEN:<id>`. El valor recibido nunca se refleja. Nunca hay CSS, HTML ni `style=""` del tenant.

## 12. Master keys (plataforma)

Solo con `MASTER_KEY_PROVIDER=db` se puede rotar y retirar desde la API (otro proveedor: **422** `MASTER_KEY_PROVIDER_UNSUPPORTED`, `PROVIDER_NOT_DB`). Ninguna respuesta incluye material de clave. Jerarquía KEK, ROOT y claves derivadas: [SECURITY-MODEL](../SECURITY-MODEL.md); procedimiento paso a paso: la guía de operación.

| Operación                                    | Respuesta                                                                                                                                                                                                                                                                                                                           |
| -------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /v1/admin/master-keys`                  | `{ items: [{ version, state, kcv, provider, activatedAt, retiredAt }] }`. Estados: `pending`, `active`, `verify_only`, `retired`.                                                                                                                                                                                                   |
| `POST /v1/admin/master-keys`                 | **202** `{ "status":"pending", "requestId":"Mq5xC9bR3tY7nVd2KfLhS", "version": 2, "kcv":"a1b2c3" }`. Crea la versión `pending` (ROOT de 32 bytes por CSPRNG, cifrada con la KEK) y un pedido de maker-checker. Nada se activa hasta que otra persona aprueba (con step-up). Si ya hay una rotación esperando: 409.                  |
| `POST /v1/admin/master-keys/verify`          | Cuerpo opcional `{ "version": 2 }`. **200** `{ items: [{ version, state, kcv, ok }] }` sobre las versiones `active` y `verify_only`. No cambia nada.                                                                                                                                                                                |
| `POST /v1/admin/master-keys/:version/retire` | **202** igual que rotar. Solo versiones `verify_only` (si no, 409; inexistente, 404). Si quedan datos cifrados con esa versión: **422** `MASTER_KEY_IN_USE` con `reasons` `<almacén>:<conteo>`. Al aprobarse re-cifra, deposita en custodia solo la clave de auditoría derivada (la ROOT no se toca) y pasa la versión a `retired`. |

Todas exigen **step-up**. Aprobar **cualquier** pedido de maker-checker (no solo estas dos acciones) exige además step-up reciente en quien aprueba (MFA y `auth_time` ≤ 900 s): `401 insufficient_user_authentication` si no. Rechazar no lo exige.

**Aprobar y ejecutar son una sola operación.** Si al aprobar el ejecutor falla (por ejemplo, un `slug` de tenant que ya existe: 409), el pedido **no** queda aprobado: vuelve a `pending`, la respuesta es el error del ejecutor y el pedido muestra `lastError` (código cerrado como `HTTP_409` o el código de la regla de negocio, nunca datos del pedido) y `attempts` (cuántas aprobaciones se intentaron). Se puede reintentar la aprobación (otra persona, o la misma, después de corregir la causa) o rechazarlo. El intento fallido queda en la auditoría como `MAKER_CHECKER_APPROVAL_FAILED` (`outcome: failure`). Entre la decisión y el fin de la ejecución el pedido figura `approved` unos instantes; si el proceso muriera justo en ese tramo habría que reponerlo a mano (caso no esperable, la reversión es inmediata).

```mermaid
sequenceDiagram
  participant A as Admin (maker)
  participant S as auth-server
  participant B as Otro admin (checker)
  A->>S: POST /v1/admin/master-keys (step-up)
  S-->>A: 202 pending, requestId, version, kcv
  B->>S: GET .../maker-checker?status=pending
  B->>S: POST .../maker-checker/{id}/approve (step-up)
  S->>S: version nueva active, la anterior verify_only
  A->>S: POST /v1/admin/master-keys/1/retire
  S-->>A: 202 pending
  B->>S: approve
  S->>S: re-cifra, custodia clave de auditoría, retired
```

## 13. Auditoría

### 13.1 Eventos de seguridad

`GET /v1/admin/tenants/:tenantId/audit` (`audit:read`). Query:

| Parámetro     | Tipo / rango                                                                                     |
| ------------- | ------------------------------------------------------------------------------------------------ |
| `before`      | entero >= 1: `seq` desde el cual traer eventos más antiguos                                      |
| `limit`       | 1 a 100                                                                                          |
| `action`      | texto, máx. 60                                                                                   |
| `outcome`     | `success` \| `failure` \| `denied`                                                               |
| `code`        | código del catálogo `AUDIT_CODES`, `^[A-Z][A-Z0-9_]{0,63}$`                                      |
| `actor`       | texto, máx. 200 (por ejemplo `user:<id>`)                                                        |
| `from`, `to`  | fechas ISO 8601                                                                                  |
| `traceId`     | 8 a 64 caracteres `[A-Za-z0-9-]`                                                                 |
| `lang`        | `es` \| `en` \| `pt` (idioma de `name` y `description`)                                          |
| `includeData` | `true`: agrega los cambios de datos de cada traza; exige además `data-audit:read` (403 si falta) |

```bash
curl -sS "$ISSUER/v1/admin/tenants/$T/audit?limit=2&outcome=denied&lang=es" -H "Authorization: Bearer $TOKEN"
```

```json
{
  "items": [
    {
      "seq": 412,
      "at": "2026-12-13T09:12:44.000Z",
      "actor": "user:Uq7rT2yK9mWc4HbLxN5pE",
      "action": "admin.access",
      "resource": "GET /v1/admin/tenants/:tenantId/users",
      "outcome": "denied",
      "reason": "PERMISSION_DENIED",
      "traceId": "7d3c5b1e9a2f4c60",
      "hash": "...",
      "code": "ADMIN_ACCESS_DENIED",
      "canonVersion": 2,
      "name": "Acceso de administración denegado",
      "description": "...",
      "detail": null
    }
  ],
  "nextBefore": 410
}
```

`canonVersion` es 2 si código, trace id y detalle están dentro del MAC de la cadena y 1 en eventos anteriores (ambos verifican). `name` y `description` los genera el servidor desde el código, nunca texto libre.

`POST .../audit/verify` (`audit:verify`, 200) recorre la cadena `audit-chain` del tenant: `{ "ok": true, "length": 412, "head": "..." }` o `{ "ok": false, "code": "AUDIT_CHAIN_<motivo>" }`.

### 13.2 Auditoría de datos

`GET /v1/admin/tenants/:tenantId/data-audit` (`data-audit:read`). Query: `table` (`^[a-z_]{1,63}$`), `recordId` (máx. 100), `actor` (máx. 200), `from`, `to`, `before` (entero >= 1), `limit` (1 a 100). Respuesta `{ items, nextBefore }` con entradas:

```json
{
  "seq": 5120,
  "at": "2026-12-13T09:00:00.000Z",
  "table": "role",
  "recordId": "...",
  "recordPublicId": "Rl3nB8vQ2xZ6cKd9TmWpA",
  "operation": "update",
  "version": 3,
  "changedColumns": ["description"],
  "oldData": { "description": "anterior" },
  "newData": { "description": "nueva" },
  "actor": "user:Uq7rT2yK9mWc4HbLxN5pE",
  "reason": null,
  "traceId": "7d3c5b1e9a2f4c60",
  "ip": "203.0.113.10"
}
```

`old_data` y `new_data` nunca incluyen secretos (tabla de redacción y convención `_hash`, `_block`, `_encrypted`, `secret*`). `operation` es `insert`, `update` o `delete`.

`POST /v1/admin/platform/data-audit/verify` (`data-audit:verify`, plataforma, 200) recorre la cadena global, las cadenas por registro y los anclajes en `audit_event`:

```json
{ "ok": true, "auditEvents": 412, "dataRows": 5120, "headSeq": 5120, "anchorsChecked": 17 }
```

o `{ "ok": false, "code": "DATA_CHAIN_BROKEN" | "RECORD_CHAIN_BROKEN" | "ANCHOR_MALFORMED" | "ANCHOR_HEAD_MISSING" | "ANCHOR_MISMATCH" | "AUDIT_CHAIN_<motivo>", "seq": 5101 }`. Retención de `data_audit_log`: `GUARDIAN_DATA_AUDIT_RETENTION_DAYS` (default 365).

## 14. Maker-checker

Doble control para: crear tenants, asignar roles `privileged`, conceder permisos directos, crear o cambiar proveedores de notificación, rotar y retirar master keys. Se activa con `MAKER_CHECKER_ENABLED` (global) o con la política del tenant (`settings.makerChecker`, que tiene precedencia y se edita por API, sección 14.1). Rotar y retirar master keys **siempre** pasan por aquí. Los pedidos vencen a los `MAKER_CHECKER_TTL_SECONDS` (default 86400).

`MakerCheckerView`: `{ id, action, status, requestedBy, decidedBy, expiresAt, createdAt }`. `action` es una de `tenant.create`, `role.assign`, `permission.grant`, `notification-provider.create`, `notification-provider.update`, `master-key.rotate`, `master-key.retire`.

```bash
curl -sS "$ISSUER/v1/admin/tenants/$T/maker-checker?status=pending" -H "Authorization: Bearer $TOKEN"
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/maker-checker/$REQ/approve" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"reason":"verificado con el titular"}'
```

- `status` del listado: `pending`, `approved`, `rejected`, `expired`.
- `approve` y `reject` (permiso `maker-checker:approve`, cuerpo opcional `{ "reason": "..." }` hasta 200) responden **200** con el pedido decidido. Aprobar **ejecuta** la acción revalidando el estado actual.
- **409**: el pedido ya no está pendiente, venció, o quien decide es quien lo pidió (el maker no se aprueba a sí mismo), o la revalidación falló.
- **401** con step-up si se aprueba `master-key.rotate` o `master-key.retire` sin MFA reciente.
- Un pedido de otro tenant: 404.

```mermaid
sequenceDiagram
  participant M as Maker
  participant S as auth-server
  participant C as Checker
  M->>S: acción sensible
  S-->>M: 202 pending, requestId
  C->>S: GET maker-checker?status=pending
  C->>S: POST approve (o reject)
  S->>S: decisión atómica, solo un checker gana
  S->>S: ejecuta el comando registrado
  S-->>C: 200 pedido approved
```

### 14.1 Política de doble control por tenant

`GET .../maker-checker/policy` (`maker-checker:read`) devuelve `{ enabled, source, actions, available, mandatory, ttlSeconds }`: `source` es `tenant` si el tenant fijó el valor o `environment` si rige `MAKER_CHECKER_ENABLED`; `actions` son las acciones que exigen aprobación **cuando está activo**; `available` es el catálogo elegible (`tenant.create`, `role.assign`, `permission.grant`, `notification-provider.create`, `notification-provider.update`) y `mandatory` lo que ninguna política apaga (`master-key.rotate`, `master-key.retire`).

`PUT .../maker-checker/policy` (`maker-checker:configure`, **step-up**) **reemplaza** el documento: `{ "enabled": true, "actions": ["role.assign", "permission.grant"] }`. `enabled` ausente vuelve al valor de entorno y `actions` ausente significa todas. Una acción fuera del catálogo, repetida, o una de las obligatorias da **422** `MAKER_CHECKER_POLICY_INVALID`. Los pedidos de `tenant.create` y de proveedores de notificación se evalúan con la política del tenant **de origen** del operador. El cambio queda auditado (`MAKER_CHECKER_POLICY_CHANGED`).

## 15. Borrado lógico, activar y restaurar

| Entidad                      | Borrar (`DELETE`)                                | Activar / inactivar                               | Restaurar                                                |
| ---------------------------- | ------------------------------------------------ | ------------------------------------------------- | -------------------------------------------------------- |
| Tenant                       | lógico                                           | `PATCH status` (`active`/`suspended`)             | `POST /tenants/:deletedTenant/restore`                   |
| Usuario                      | lógico, revoca sesiones                          | `PATCH status` (`active`/`disabled`)              | `POST .../restore` (queda `disabled`)                    |
| Rol                          | lógico                                           | `PATCH status` (`active`/`disabled`)              | `POST .../restore` (sin asignaciones)                    |
| Permiso                      | lógico, 409 si asignado                          | `PATCH status` (`active`/`disabled`)              | no                                                       |
| Fuente de identidad y reglas | lógico                                           | `enabled` o `status` (`active`/`disabled`)        | no                                                       |
| Perfil de cliente            | lógico                                           | `enabled` o `status`                              | no                                                       |
| Consumer, source M2M         | lógico                                           | `PATCH status` (`active`/`suspended`)             | `POST .../restore` (queda `suspended`)                   |
| API client                   | lógico                                           | `POST .../status`                                 | `POST .../restore` (queda `suspended`)                   |
| Sitio de captcha             | lógico                                           | `PATCH status` (`active`/`suspended`)             | `POST .../restore` (queda `suspended`)                   |
| Proveedor de notificación    | lógico, descarta secreto                         | `PATCH .../status`                                | no                                                       |
| Cliente OAuth                | lógico, revoca secretos, claves y refresh tokens | `PATCH .../status` (`active`/`suspended`)         | `POST .../restore` (queda `suspended`, sin credenciales) |
| Emisor de confianza          | lógico                                           | `PATCH .../status` (`active`/`suspended`)         | `POST .../restore` (queda `suspended`)                   |
| Webhook                      | lógico                                           | `PATCH .../status` (`active`/`paused`/`disabled`) | `POST .../restore` (queda `disabled`, clave nueva)       |
| Regla `map`                  | lógico                                           | `PATCH` `enabled` o `status`                      | `POST .../restore` (queda inhabilitada)                  |

Los índices únicos son parciales (`WHERE deleted_at IS NULL`), así que un nombre borrado se puede reutilizar. Las tablas de vínculo (`role_permission`, `user_role`, membresías) se borran físicamente, pero el trigger de auditoría de datos lo registra (sección 13.2).

## 16. Administración restante (oleada 14f)

Las secciones 17 a 20 documentan los recursos que antes se gestionaban por seed o por SQL. Todos tienen permisos propios, columnas estándar y auditoría de datos por trigger, borrado lógico con restore, step-up en lo sensible y 404 uniforme para lo inexistente y lo ajeno (anti-BOLA). Ningún secreto sale en una lectura, en un log ni en `data_audit_log`.

## 17. Clientes OAuth (por tenant)

`OAuthClientView`: `{ id, clientId, name, type, applicationType, trustedFirstParty, status, deletedAt, redirectUris, postLogoutRedirectUris, allowedOrigins, grantTypes, scopes, audiences, tokenEndpointAuthMethod, tokenMode, requireConsent, dpopRequired, cookieSession, tokenProfile, accessTokenTtlSeconds, refreshAbsoluteTtlSeconds, refreshIdleTtlSeconds, secrets, jwks, createdAt }`. `secrets` lista `{ generation, hint, status, graceUntil }` (la pista son los últimos 4 caracteres) y `jwks` lista `{ kid, alg, status, expiresAt }`: nunca el valor ni material privado. `status` es `active`, `suspended`, `revoked` o `deleted`. El `clientId` lo genera el servidor (`cl_...`).

| Campo                                                          | Reglas                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| -------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `applicationType`                                              | `web` (default) o `native` (OIDC Dynamic Registration `application_type`, RFC 8252). **No cambia.** Un nativo solo puede ser `public` (sin secreto) y sin `cookieSession`; PKCE `S256` es obligatorio para TODOS los clientes y no hay forma de desactivarlo.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `trustedFirstParty`                                            | Solo nativos (`false` por defecto): permite `requireConsent: false` aunque algún redirect sea un esquema propio. Cambiarlo queda auditado (`CLIENT_TRUSTED_FIRST_PARTY_CHANGED`). Con `web` es **422** (`trustedFirstParty.native`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `type`                                                         | `public` o `confidential`. **No cambia** (se crea otro cliente).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `tokenEndpointAuthMethod`                                      | Público: `none`. Confidencial: `client_secret_basic` (default), `client_secret_post` o `private_key_jwt`. **No cambia.** `gak1_api_key` solo lo crea el API Client unificado.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `grantTypes`                                                   | Allowlist: `authorization_code`, `refresh_token`, `client_credentials`, `urn:ietf:params:oauth:grant-type:token-exchange`, `urn:ietf:params:oauth:grant-type:jwt-bearer`, `urn:ietf:params:oauth:grant-type:device_code` (device grant, RFC 8628: así se habilita por cliente; público o confidencial, sin redirect URIs), `urn:guardian:grant-type:app-attestation` (token por atestación de la app; **solo clientes nativos**, razón 422 `grantTypes.appAttestation`; exige `attestation` en `shadow` o `enforce` al usarlo). **`implicit` y `password` no existen.** Un público no usa `client_credentials`, token exchange ni jwt-bearer; `refresh_token` exige `authorization_code` o `device_code`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `redirectUris`                                                 | Hasta 20, **coincidencia exacta**: sin comodines (`*`), absolutas, sin fragmento ni credenciales, `https` (fuera de producción, `http` solo a `localhost`, `127.0.0.1` y `[::1]`). Obligatorias con `authorization_code` y sobrantes sin él. Con `applicationType: "native"` rigen las reglas de _Clientes nativos_ (esquema propio de dominio inverso y loopback con puerto variable).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `postLogoutRedirectUris`                                       | Mismas reglas (para un nativo, las mismas que `redirectUris`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `allowedOrigins`                                               | Orígenes exactos `esquema://host[:puerto]` (CORS), sin path ni comodines.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `scopes`, `audiences`                                          | Hasta 50 scopes (RFC 6749) y 20 audiencias, sin repetidos; las audiencias sin comodines.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `tokenMode`, `dpopRequired`, `cookieSession`, `requireConsent` | Perfil del token: `embedded` o `reference`, DPoP obligatorio, sesión BFF (solo públicos) y consentimiento.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `tokenProfile`                                                 | Perfil de **firma** de los tokens del cliente: `classic`, `hybrid` o `pq`; `null` (o ausente) hereda el del tenant. Un perfil no clásico crea la clave ML-DSA-65 si falta y es **422** con `cookieSession` (`tokenProfile.cookieSession`: el token PQ no entra en la cookie de 4 KB) y con `hybrid` si `SIGNING_ALG` no es ES256 (`tokenProfile.hybrid`). Cambiarlo invalida los access tokens vigentes del cliente y queda auditado (`TOKEN_PROFILE_CHANGED`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| TTL                                                            | `accessTokenTtlSeconds` de 300 a `min(900, ACCESS_TOKEN_MAX_TTL_SECONDS)`; `refreshIdleTtlSeconds` de 300 a `refreshAbsoluteTtlSeconds` (máximo 31536000).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `mfa`                                                          | Política MFA propia del cliente: `{ "mode": "optional" \| "required", "allowedFactors": ["totp","email","sms","webauthn"] }` (ambos opcionales, sin repetidos, `allowedFactors` no vacío). `null` en `PATCH` la quita; ausente no cambia nada. Opcional por defecto: el cliente solo **sube** lo que exigen tenant y roles. Razones 422: `mfa`, `mfa.unknownKey`, `mfa.mode`, `mfa.allowedFactors`, `mfa.allowedFactors.disjoint`. Cambiarlo queda auditado como `MFA_POLICY_CHANGED`. Se devuelve en la vista como `mfa` (`null` = sin política propia). Ver [3.14.1](03-configuracion.md).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `attestation`                                                  | Solo clientes **nativos**: atestación de app del login nativo (20c) y del grant `app-attestation`. `{ "mode": "off"\|"shadow"\|"enforce", "android"?: { "packageName", "certSha256": ["<huella SHA-256 hex, con o sin ':'>"], "requireDeviceIntegrity": "basic"\|"device"\|"strong" (por defecto `device`), "requirePlayRecognized": true\|false (por defecto `true`) }, "ios"?: { "teamId" (10 caracteres), "bundleId", "environment": "production"\|"development" } }`. `shadow` y `enforce` exigen al menos una plataforma. `null` en `PATCH` la quita (vuelve a `off`); ausente no cambia nada. Las huellas se guardan normalizadas (minúscula, sin `:`). Razones 422: `attestation`, `attestation.unknownKey`, `attestation.mode`, `attestation.platform`, `attestation.notNative`, `attestation.android`, `attestation.android.unknownKey`, `attestation.android.packageName`, `attestation.android.certSha256`, `attestation.android.requireDeviceIntegrity`, `attestation.android.requirePlayRecognized`, `attestation.ios`, `attestation.ios.unknownKey`. Cambiarla queda auditado como `CLIENT_ATTESTATION_CHANGED`. Se devuelve en la vista como `attestation` (`null` = apagada). Ejemplo y semántica de los modos en [4a](04a-api-publica.md#atestación-de-app-play-integrity-y-app-attest). |
| `publicJwk` (alta)                                             | Solo `private_key_jwt`: JWK **pública** ES256 o EdDSA validada por el core; una parte privada da 422 sin eco del valor.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |

```bash
# Cliente público (SPA) y cliente confidencial; el secreto del segundo sale UNA vez en el 201
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/clients" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"SPA","type":"public","grantTypes":["authorization_code","refresh_token"],
       "redirectUris":["https://app.example.com/callback"],"allowedOrigins":["https://app.example.com"],"scopes":["openid"]}'
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/clients" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"Servicio","type":"confidential","grantTypes":["client_credentials"],"scopes":["reports:read"],"audiences":["https://api.example.com"]}'
# 201 {"id":"...","clientId":"cl_...","secret":"gcs1_...", ...}
```

- **Secreto**: 32 bytes de CSPRNG (`gcs1_<b64u>`); en la base solo queda el `HMAC-SHA256` con clave derivada de la master key. `POST .../secret` (`{ "graceSeconds": 0 a 2592000 }`, **step-up**) emite una generación nueva y devuelve el secreto UNA vez; la anterior vale hasta la gracia (0 = revocada ya). Dos rotaciones a la vez: gana una y la otra recibe **409** (restricción única `(client_id, generation)`).
- **JWKS**: `POST .../jwks` agrega una clave pública (hasta 5 activas); `POST .../jwks/:kid/retire` la revoca o, con `graceSeconds`, le fija un vencimiento para rotar sin corte.
- **Borrar** (`DELETE`) deja al cliente inexistente para el protocolo y revoca sus secretos, claves y refresh tokens. **Restaurar** lo deja `suspended` y **sin credenciales**: hay que reactivarlo y emitir un secreto nuevo.
- Los clientes que pertenecen a un API Client (sección 7.3) se administran allí: acá responden 404.
- **Editar lo ya creado (20e).** `PATCH .../clients/:id` (**step-up**, `clients:update`) cambia `audiences` (la **allowlist de recursos**: lo que el cliente puede pedir como `resource`) y, en nativos, `trustedFirstParty`. Se validan igual que en el alta (422 `audiences`, `trustedFirstParty.native`, `requireConsent.nativePrivateScheme`) y cada cambio queda auditado: `CLIENT_RESOURCE_ALLOWLIST_CHANGED` (solo si la lista cambia de verdad, aunque se reordene) y `CLIENT_TRUSTED_FIRST_PARTY_CHANGED` (solo si el valor cambia), es/en/pt.
- **Reglas que dependen del entorno.** `GET .../clients/rules` (`clients:read`) devuelve `{ "production": boolean }`: en producción un cliente **web** no acepta redirect ni origen `http` (ni a loopback); fuera de producción sí a `localhost`, `127.0.0.1` y `[::1]`. Los **nativos no dependen del entorno** (loopback IP siempre). La consola lo usa para validar en vivo con la **misma regla que el servidor** (mientras no lo sabe asume producción, lo más estricto); la ruta no revela nada más.
- Errores: **422** `OAUTH_CLIENT_INVALID` con `reasons` (`redirectUris`, `grantTypes`, `grantTypes.public`, `grantTypes.refresh`, `applicationType.native.public`, `applicationType.native.cookieSession`, `requireConsent.nativePrivateScheme`, `trustedFirstParty.native`, `redirectUris.required`, `redirectUris.unused`, `tokenEndpointAuthMethod`, `scopes`, `audiences`, `accessTokenTtlSeconds`...); **422** `BAD_PUBLIC_KEY`; **409** (rotar un cliente sin secreto, JWKS en un cliente con secreto, restaurar lo que no está borrado); **400** (campo inmutable o no declarado).

### Clientes nativos (apps móviles y de escritorio, RFC 8252)

`applicationType: "native"` es el equivalente de `application_type=native` de OIDC Dynamic Registration. Un cliente nativo es siempre **público** (el binario se descompila: no puede guardar un secreto), usa **PKCE S256 obligatorio** (como todos; el servidor no tiene un interruptor para apagarlo) y no usa sesión BFF. Lo que cambia es qué redirect URIs admite (RFC 8252 §7):

| Tipo de redirect                                                    | Ejemplo registrado                                   | Notas                                                                                                                                                                                                                    |
| ------------------------------------------------------------------- | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **https verificado** (App Links de Android, Universal Links de iOS) | `https://app.example.com/callback`                   | El más seguro: solo la app dueña del dominio lo abre. Misma regla que un cliente web.                                                                                                                                    |
| **Esquema propio** en dominio inverso                               | `com.example.app:/oauth2redirect`                    | El esquema va en minúsculas, con **al menos un punto** (`^[a-z][a-z0-9+-]*(\.[a-z0-9+-]+)+$`) y la ruta empieza con `/` (`scheme:/path` o `scheme://host/path`). Exacto, sin comodines, fragmento ni usuario/contraseña. |
| **Loopback IP**                                                     | `http://127.0.0.1/callback`, `http://[::1]/callback` | Nunca `localhost` (RFC 8252 §8.3). Se admite también en producción (apps de escritorio y CLI). El **puerto es variable**: se registra sin puerto (o con uno cualquiera) y la app pide el que el sistema le dio.          |

**Qué se rechaza (422 `redirectUris`).** Esquemas peligrosos o genéricos, tanto el esquema completo como su primer rótulo: `javascript`, `vbscript`, `data`, `file`, `filesystem`, `about`, `blob`, `http` y `https` como esquema propio, `ws`, `wss`, `ftp`, `mailto`, `tel`, `sms`, `intent`, `chrome`, `view-source`, `jar` y `content`; cualquier esquema sin punto (`myapp:/cb`); mayúsculas en el esquema (`Com.Example.App:/cb`); esquema sin ruta (`com.example.app:cb`); fragmento, usuario/contraseña, comodines, espacios y barras invertidas; `http://localhost`, `http` a un host que no sea `127.0.0.1` o `[::1]` (también las formas alternativas como `127.1`) y puertos fuera de 1 a 65535 o con ceros a la izquierda. Los clientes **no nativos conservan exactamente las reglas de antes**.

**Comparación en `/oauth2/authorize` (y en `post_logout_redirect_uri`).** Exacta para todo, salvo el puerto del loopback IP de un cliente nativo (§7.3): `http://127.0.0.1:53211/callback` coincide con el registrado `http://127.0.0.1/callback` si el host literal (`127.0.0.1` o `[::1]`), la ruta y la query son iguales. El código queda ligado al `redirect_uri` exacto que se pidió (con su puerto) y el canje en `/oauth2/token` debe repetirlo igual.

**Consentimiento y esquemas propios (RFC 8252 §8.6).** Otra app instalada en el dispositivo puede reclamar el mismo esquema propio e interceptar el código; PKCE evita que lo canjee, pero el usuario tiene que ver quién pide acceso. Por eso un cliente nativo nace con `requireConsent: true` y, si algún redirect es un esquema propio, `requireConsent: false` es **422** (`requireConsent.nativePrivateScheme`) salvo que el administrador marque `trustedFirstParty: true` (cambio auditado, solo para apps propias). Con https verificado o loopback no hay ese riesgo y el consentimiento es opcional como en cualquier cliente. Los refresh tokens de los clientes públicos **rotan en cada uso con detección de reuso** (revoca toda la familia; ver [5.7](05-flujos.md#57-refresh-con-rotación-y-detección-de-reuso)): no hay nada que activar.

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/clients" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"App móvil","type":"public","applicationType":"native",
       "grantTypes":["authorization_code","refresh_token"],
       "redirectUris":["com.example.app:/oauth2redirect","http://127.0.0.1/callback"],
       "postLogoutRedirectUris":["com.example.app:/logout"],
       "scopes":["openid","profile","email"]}'
# 201 {"clientId":"cl_...","applicationType":"native","type":"public","requireConsent":true,"trustedFirstParty":false, ...}
```

## 18. Emisores de confianza (por tenant)

Registran a un tercero cuyos JWT guardian acepta en token exchange y jwt-bearer. `TrustedIssuerView`: `{ id, issuer, status, deletedAt, jwks, allowedAlgs, allowedAudiences, allowedClientIds, subjectClaim, requiredClaims, claimMapping, identitySourceId, createdAt }`.

| Campo                                            | Reglas                                                                                                                                                                                                                                                                                                           |
| ------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `issuer`                                         | URL `https` sin query ni fragmento; es el `iss` de sus tokens y **no cambia**. Único entre los vivos del tenant (409; borrar libera el nombre).                                                                                                                                                                  |
| `jwks`                                           | `{ "keys": [...] }` con 1 a 10 claves **públicas** ES256 (P-256), EdDSA (Ed25519) o RS256 (RSA de al menos 2048 bits), con `kid` único. Se guarda la JWKS registrada: guardian no descarga nada del emisor (sin SSRF). Una parte privada o una clave simétrica da 422. Rotarla es reemplazar el juego (`PATCH`). |
| `allowedAlgs`                                    | Subconjunto de `ES256`, `EdDSA`, `RS256`; cada uno necesita una clave compatible (`none` y HS\* no existen).                                                                                                                                                                                                     |
| `allowedAudiences`                               | De 1 a 20; sin audiencias el emisor no serviría (fallo cerrado).                                                                                                                                                                                                                                                 |
| `allowedClientIds`                               | `client_id` **vivos del mismo tenant**; uno ajeno o inexistente da 422.                                                                                                                                                                                                                                          |
| `subjectClaim`, `requiredClaims`, `claimMapping` | Nombres de claim de un alfabeto seguro; `claimMapping` solo admite `email`, `name` y `emailVerified`.                                                                                                                                                                                                            |
| `identitySourceId`                               | Id público de una fuente `trusted_issuer` viva del mismo tenant: decide el JIT y sus reglas `map` (sección 6.2).                                                                                                                                                                                                 |

```bash
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/trusted-issuers" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"issuer":"https://idp.example.com","jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"...","y":"...","kid":"k1","alg":"ES256"}]},
       "allowedAlgs":["ES256"],"allowedAudiences":["https://auth.example.com"],"allowedClientIds":["cl_..."]}'
```

Crear y cambiar exige **step-up**. Un emisor suspendido o borrado deja de aceptarse al instante; restaurar lo deja `suspended`. Error: **422** `TRUSTED_ISSUER_INVALID` con `reasons` (`issuer`, `jwks`, `allowedAlgs`, `allowedAudiences`, `allowedClientIds`, `subjectClaim`, `requiredClaims`, `claimMapping`, `identitySourceId`).

## 19. Webhooks (por tenant)

`WebhookView`: `{ id, name, url, events, status, deletedAt, maxRetries, backoffBaseMs, backoffMaxMs, secretGeneration, lastStatus, lastDeliveryAt, createdAt }`; `status` es `active`, `paused`, `disabled` o `deleted`. El contrato de lo que se entrega (cuerpo, firma, reintentos, idempotencia, orden y receptores de ejemplo) está en el [capítulo 14](14-eventos-webhooks.md).

- **URL**: `https`, sin query, y el host debe estar en `OUTBOUND_ALLOWED_HOSTS` (anti-SSRF: la entrega nunca sale a un host no permitido). **Reintentos**: `maxRetries` 0 a 10, `backoffBaseMs` 100 a 60000, `backoffMaxMs` hasta 300000.
- **Eventos (catálogo cerrado, 18c)**: de 1 a 50 entradas del catálogo (`GET .../webhooks/events`: `user.created`, `user.updated`, `user.deleted`, `user.restored`, `user.locked`, `user.unlocked`, `user.email_verified`, `user.password_changed`, `user.mfa_enrolled`, `user.mfa_removed`, `user.roles_changed`, `consent.accepted`) o el comodín `user.*`. Cualquier otro valor da **422** (ver abajo). **Compatibilidad**: los webhooks creados antes de la 18c pudieron guardar texto libre; ese valor no se migra ni se borra, simplemente **no coincide con ningún evento** y se ignora al despachar. Editar un webhook **sin** mandar `events` no vuelve a validarlos (no te bloquea el resto de la edición); mandarlos sí exige que sean todos del catálogo.
- **Clave de firma (GRS-1)**: se **deriva** de la master key (`webhookSigningKey`), no se guarda. El `POST` (201) responde `signingKey: { kid, key, generation }` UNA vez; ninguna lectura la devuelve. El receptor verifica con esa clave y `verifyWebhook` (o `verifyRequest`).
- **Rotar** (`POST .../rotate-secret`, **step-up**): sube `secretGeneration` (atómico, 409 al que pierde la carrera) y las entregas siguientes se firman con la clave nueva (`endpointId.g<n>`); no hay gracia del lado emisor, así que el receptor debe aceptar las dos claves mientras migra.
- **Restaurar** deja el webhook `disabled` y **rota la clave** (devuelve la nueva una vez): la anterior pudo haberse expuesto.

```bash
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/webhooks" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"Eventos","url":"https://hooks.example.com/in","events":["user.created","user.deleted"]}'
# 201 {"id":"...","signingKey":{"kid":"v1.wh_...","key":"<base64url>","generation":1}, ...}
```

Error: **422** `WEBHOOK_INVALID` con `reasons` (`name`, la URL con una razón cerrada: `url.format` (no es una URL absoluta válida o lleva usuario o fragmento), `url.scheme` (no es https; http solo hacia loopback fuera de producción), `url.query` (lleva query), `url.host` (fuera de `OUTBOUND_ALLOWED_HOSTS`) o `url.destination` (localhost, `*.internal` o IP no pública), `events`, `events.unknown`, `events.duplicate`, `maxRetries`, `backoffBaseMs`, `backoffMaxMs`).

### 19.1 Catálogo, entregas, reentrega y prueba (18c)

`GET .../webhooks/events` devuelve `{ version, events: [{ type, version, fields, pii }], wildcards: ["user.*", "role.*", "membership.*"] }` (`pii` lista los campos personales de `data`; `webhook.test` no se suscribe y no figura).

`DeliveryView`: `{ id, eventId, type, status, attempts, nextAttemptAt, lastAttemptAt, deliveredAt, lastStatus, lastError, manual, createdAt }`. `status`: `pending`, `delivered`, `failed` (dead-letter: reintentos agotados o error permanente) o `discarded` (endpoint borrado o evento fuera de catálogo). `lastError` es un **código estable** (`HTTP_503`, `TIMEOUT`, `NETWORK`, `HOST_NOT_ALLOWED`, `RETRIES_EXHAUSTED`, `ENDPOINT_DELETED`...), nunca texto del receptor. Si el receptor respondió (un 5xx o una redirección) se guarda su estado real (`lastStatus: 500`, `lastError: "HTTP_500"`); `NETWORK` con `lastStatus: 0` queda solo para errores de red sin respuesta. La consola lo muestra como «HTTP 500 · se reintenta» o «Error de red (sin respuesta) · se reintenta».

| Operación                                                                | Resultado                                                                                                                                                                            |
| ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `GET .../webhooks/:id/deliveries?status=&type=&from=&to=&limit=&cursor=` | Página `{ items, nextCursor }`, **más nuevas primero**. `status` ∈ los 4 estados, `type` = un tipo, `from` y `to` ISO 8601 sobre la fecha de creación (400 si la forma es inválida). |
| `GET .../webhooks/:id/deliveries/:deliveryId`                            | `DeliveryView` más `payload` (el sobre `{ id, type, version, occurredAt, sequence, tenant, data }`). **Sin** firma ni cabeceras. `payload: null` si el evento ya se purgó.           |
| `POST .../webhooks/:id/deliveries/:deliveryId/redeliver`                 | **202** y la entrega nueva (`manual: true`, `attempts: 0`) del **mismo evento** (mismo `id`). **409** si el endpoint no está `active`. Auditoría `WEBHOOK_REDELIVERED`.              |
| `POST .../webhooks/:id/test`                                             | **202** y la entrega del evento `webhook.test` a ese endpoint. **409** si no está `active`. Auditoría `WEBHOOK_TEST_SENT`.                                                           |

Reentregar y probar exigen `webhooks:update` y **no** piden step-up (no exponen ni rotan secretos; el cuerpo ya lo recibió el mismo endpoint). Todo está acotado por tenant: el `deliveryId` de otro tenant o de otro webhook es **404**.

```bash
curl -sS "$ISSUER/v1/admin/tenants/$T/webhooks/$W/deliveries?status=failed" -H "Authorization: Bearer $TOKEN"
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/webhooks/$W/deliveries/$D/redeliver" -H "Authorization: Bearer $TOKEN"
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/webhooks/$W/test" -H "Authorization: Bearer $TOKEN"
```

## 20. Claves de firma, purga y branding de plataforma

**Claves de firma** (recurso global; permisos de plataforma, un administrador de tenant da 403). `SigningKeyView`: `{ kid, alg, state, masterKeyVersion, activatedAt, publishedAt, retiredAt, verifyUntil, published }`, **sin** el bloque privado (GKB-1, `exportability: none`).

- `GET /v1/admin/signing-keys`: las últimas 100, con su estado (`active`, `pending`, `retired`) y si la JWKS las publica.
- `POST /v1/admin/signing-keys/rotate` (**202**, step-up): cuerpo opcional `{ "family": "classic" | "pq" }` (por defecto `classic`). **Pre-publica** la clave siguiente (`pending`) de esa familia en la JWKS; el job de rotación la activa cuando pasaron `2 x JWKS_CACHE_SECONDS`, para que los verificadores con la JWKS en caché ya la conozcan. Una sola pendiente **por familia** (**409** si ya hay una o la rotación está tomada por otro pod); la clásica y la PQ rotan por separado. La familia `pq` (claves ML-DSA-65, JWK `AKP`) existe solo cuando algún tenant o cliente usa `hybrid` o `pq`: desde que existe, el job de rotación la rota con la misma regla (`SIGNING_KEY_ROTATION_DAYS`, pre-publicación en dos tiempos). Si todavía no hay clave PQ, rotar la familia `pq` crea la primera ya activa. La clave PQ se guarda como bloque GKB-1 (`usage sign`, `exportability none`, la semilla de 32 bytes). Cada rotación queda auditada (`SIGNING_KEY_ROTATED`).
- `POST /v1/admin/signing-keys/:kid/retire` (**204**, step-up): cancela una pendiente o **corta ya** la publicación de una retirada (clave comprometida). La `active` no se retira (**409**: primero se rota); una ya retirada, 409; una inexistente, 404.

**Purga bajo demanda**: `POST /v1/admin/maintenance/purge` (`maintenance:purge`, step-up) dispara la **misma** tarea del job periódico y del CronJob (idempotente, bajo advisory lock). Responde `{ "purged": true, "counts": { "jtiRecord": 3, ... } }` o `{ "purged": false }` si otro pod ya purga. Solo conteos; queda auditada (`PURGE_REQUESTED`).

**Branding de plataforma**: `GET /v1/admin/platform/branding` (`platform-settings:read`) devuelve el documento guardado; la lectura pública y sin permisos sigue siendo `GET /v1/platform/branding`.

## 21. Reglas de email (por tenant)

Un **ruleset** es una lista de reglas allow/deny sobre emails (o sus dominios) que otros sistemas consultan con [`POST /v1/email-rules/evaluate`](04a-api-publica.md#post-v1email-rulesevaluate) para decidir, por ejemplo, quién puede registrarse. La semántica (normalización, orden, primera coincidencia, defaults, suspendido, malformado) está en esa sección; acá, la administración. Reutiliza el evaluador de reglas de JIT (glob iterativo, RE2, deny antes que allow), así que ambos se comportan igual. Permisos: `email-rules:read` y `email-rules:write` (el catálogo da `email-rules:*` al rol `admin`). Todo cambio queda en la auditoría (`EMAIL_RULESET_CHANGED`, `EMAIL_RULES_CHANGED`, `EMAIL_RULES_IMPORTED`, `EMAIL_RULES_FLOWS_CHANGED`) y en la auditoría de datos (las tablas `email_ruleset` y `email_rule` tienen las columnas y el trigger estándar).

**Ruleset** (`EmailRulesetView`): `{ id, code, name, description, mode, aliasPolicy, ownerClients, status, version, ruleCount, activeRuleCount, deletedAt, createdAt, updatedAt, ineffective? }`. `code` es un slug único por tenant entre los vivos (`^[a-z0-9]+(-[a-z0-9]+)*$`, hasta 64); `mode` es `allowlist` (lo que no coincide se niega) o `denylist` (se permite); `status` es `active`, `suspended` o `deleted`. `version` sube en cada cambio del ruleset **o de sus reglas**. `suspended` es el interruptor de emergencia: la API de evaluación responde `allow` con `ruleset-suspended`. Borrar es lógico y `restore` lo devuelve como estaba (409 si otro ruleset vivo ya usa el `code`).

**Política de alias** (`aliasPolicy`, oleada 16a): `allow` (default; **no cambia** el comportamiento de los rulesets existentes) o `deny`. Con `deny`, un email cuya parte local tiene `+` (`ana+promo@example.com`) se rechaza con `reason: "alias-not-allowed"` **antes** de evaluar las reglas; **lo recomendado para rulesets de altas es `deny`**, porque evita que una misma persona abra varias cuentas con alias de un mismo buzón. La **forma canónica** es la parte local sin `+etiqueta` (todo desde el primer `+`; los puntos no se tocan; si quedara vacía se conserva la original) con el dominio ya normalizado. Cada regla de `target: email` se compara contra el original **y** contra el canónico (coincide si coincide cualquiera) y `not_equals` exige que **ninguno** coincida; las de `target: domain` no cambian. Se cambia con `PATCH` (`{ "aliasPolicy": "deny" }`; verbo de auditoría `update-alias-policy`) o al crear/copiar.

**Dueños** (`ownerClients`, oleada 16a): lista **opcional** de `clientId` de API Clients del mismo tenant (hasta **20**, sin repetidos; un cliente `client_credentials` se autentica como el API Client al que está asociado, así que se lista por el `clientId` del API Client). **Vacío o ausente = como hasta hoy**: cualquier cliente del tenant con el scope `email-rules:evaluate` evalúa el ruleset. Si está definido, la evaluación desde otro cliente responde el mismo `404` genérico que un ruleset inexistente. Al guardar se valida que cada uno exista y esté vivo en el tenant (si no, **422** `EMAIL_RULESET_INVALID` con `reasons: ["ownerClients"]`; nunca se revela si existe en otro tenant). `PATCH { "ownerClients": [] }` los vacía; el verbo de auditoría es `update-owners`. Copiar un ruleset conserva `aliasPolicy` y `ownerClients`.

**Regla** (`EmailRuleView`): `{ id, target, operator, pattern, caseSensitive, matchSubdomains, effect, priority, validFrom, validUntil, active, description, reason, status, noEffect, deletedAt }`.

| Campo                     | Valores y reglas                                                                                                                                                                                                                                                                                              |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `target`                  | `domain` (el dominio normalizado) o `email` (`local@dominio` con el dominio normalizado).                                                                                                                                                                                                                     |
| `operator`                | `equals`, `not_equals`, `suffix`, `glob` (`*` y `?`) o `regex` (RE2, debe calzar el valor completo).                                                                                                                                                                                                          |
| `pattern`                 | 1 a 256. Se normaliza al guardar: en dominio con `equals`/`not_equals` va en minúsculas, sin punto final y en punycode (`bücher.example` se guarda `xn--bcher-kva.example`); con `equals` sobre email se valida como email. `suffix` es una comparación textual del final (para subdominios, `.example.com`). |
| `caseSensitive`           | `false` por defecto: compara en minúsculas. Con `true`, la parte local distingue mayúsculas (el dominio ya está en minúsculas).                                                                                                                                                                               |
| `matchSubdomains`         | Solo con `domain` + `equals`/`not_equals`: `example.com` también cubre `mail.example.com`.                                                                                                                                                                                                                    |
| `effect`, `priority`      | `allow` o `deny`; prioridad 0 a 100000 (default 100; menor se evalúa antes).                                                                                                                                                                                                                                  |
| `validFrom`, `validUntil` | Vigencia `[desde, hasta)` en ISO 8601; sin cota = abierta. `hasta` debe ser posterior a `desde`.                                                                                                                                                                                                              |
| `active`, `description`   | Activa (default `true`); descripción de hasta 500.                                                                                                                                                                                                                                                            |
| `reason`                  | Motivo de la regla (por qué existe), hasta 255, opcional (oleada 16a). Sale en el CSV, en la tabla del panel y en la traza de "probar"; se edita con `PATCH` (`null` o vacío lo borra).                                                                                                                       |

Un par `(target, operator, lower(pattern))` no se repite entre las reglas vivas (409; índice único parcial). Hasta **5000** reglas vivas por ruleset (422 `limit`). Error de validación: **422** `EMAIL_RULE_INVALID` o `EMAIL_RULESET_INVALID` con `reasons` cerradas (`target`, `operator`, `effect`, `pattern`, `matchSubdomains`, `priority`, `validity`, `description`, `reason`, `limit`, `code`, `name`, `invertEffects`, `ownerClients`); nunca se refleja el valor.

```bash
# crear un ruleset allowlist y una regla
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/email-rulesets" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"code":"alta-usuarios","name":"Alta de usuarios","mode":"allowlist"}'
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/email-rulesets/alta-usuarios/rules" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target":"domain","operator":"equals","pattern":"example.com","matchSubdomains":true,"effect":"allow"}'
```

**Estado y modo** (`PATCH .../email-rulesets/:code`): `name`, `description`, `status` (`active` | `suspended`) y `mode`. Cambiar el modo sin más **cambia el resultado** de todo lo que no coincide con ninguna regla (el default se invierte). Con `"invertEffects": true` el resultado **se conserva**: las reglas no se tocan y se agrega una regla final `target: email, operator: glob, pattern: "*"` con el efecto del default anterior y prioridad 100000 (descripción `catch-all`). Se rechaza con 409 si ya existe una regla `*` viva, si ya hay 5000 reglas, o al pasar de `allowlist` a `denylist` si hay una `allow` en prioridad 100000 (el catch-all `deny` ganaría el empate). `invertEffects` sin cambio de modo es 422.

**Reglas sin efecto.** `GET .../email-rulesets/:code` incluye `ineffective: [{ ruleId, reason, shadowedBy? }]` y cada regla trae `noEffect`. Es una heurística **conservadora** (nunca marca una regla que sí decide; puede dejar sin marcar alguna redundante) sobre las reglas activas:

1. `default-effect`: el efecto de la regla es el default del modo (`deny` en `allowlist`, `allow` en `denylist`) y **ninguna regla posterior** en el orden de evaluación tiene el efecto contrario; es lo único que podría necesitar de ella. Quitarla no cambia ninguna decisión.
2. `shadowed`: otra regla **anterior**, siempre vigente y sin `caseSensitive`, la cubre por completo (mismo `target`; un `suffix` que termina igual, un `equals` idéntico con o sin subdominios, o un `glob` `*`), así que nunca decide.

**Probar** (`POST .../email-rulesets/:code/test`, `{ "email": "...", "draftRule"?: {...} }`): evalúa con las reglas vigentes más, si se envía, una regla **borrador** (el mismo cuerpo que el alta; no se guarda; su id es `draft`). Devuelve `{ decision, reason, matchedBy, ruleId?, version, normalizedEmail, canonicalEmail, suspended, draft, trace }`; `trace` lista cada regla en orden (con su `reason` si tiene) con `status`: `matched`, `no_match`, `invalid_pattern` (falla cerrado), `inactive`, `not_yet_valid`, `expired` o `not_reached` (ya se decidió antes). Con el ruleset suspendido la prueba sigue mostrando lo que dirían las reglas (`suspended: true`), aunque en producción la respuesta sería `allow`.

**Validar un patrón** (`POST .../email-rulesets/validate-pattern`, mismo cuerpo que una regla): `{ valid, problems, normalized? }`, sin guardar.

**Importar** (`POST .../email-rulesets/:code/rules/import`): `{ "csv": "..." }` **o** `{ "fromRuleset": "<code>" }` (copia las reglas vivas de otro ruleset del tenant), más `"dryRun": true|false`. El CSV tiene encabezado obligatorio con `target,operator,pattern,effect` y, opcionales, `priority,caseSensitive,matchSubdomains,validFrom,validUntil,active,description,reason` (`reason` va **al final**; un CSV anterior sin esa columna se importa igual); hasta **5000 filas** y **1 MiB**. Respuesta: `{ dryRun, applied, total, toCreate, duplicates, errorCount, preview }`, con `preview` de las primeras 200 filas (`line`, `status`: `create` | `duplicate` | `error`, `problems`). Los **duplicados** (contra lo existente o dentro del archivo) se omiten; las **filas con error** bloquean: aplicar es **todo o nada** (422 `EMAIL_RULE_INVALID` con `errors` y nada cambia), así que el flujo es `dryRun: true`, corregir y recién después aplicar. La importación sube la `version` una sola vez.

> El cuerpo de la importación por CSV puede pesar hasta ~1 MiB: `BODY_LIMIT_BYTES` (por defecto 100 KiB, [capítulo 3](03-configuracion.md)) tiene que ser mayor (por ejemplo `2097152`) para que el servidor lo acepte.

**Exportar** (`GET .../email-rulesets/:code/rules/export`): CSV (`text/csv`) de las reglas vivas, en orden de evaluación y con las mismas columnas. Protege contra la **inyección de fórmulas**: toda celda que empieza con `=`, `+`, `-`, `@`, tab o CR se prefija con `'` para que una planilla no la ejecute; al importar, ese prefijo se quita, así que exportar e importar de nuevo no pierde nada.

**Copiar** (`POST .../email-rulesets/:code/copy`, `{ code, name, mode? }`): crea otro ruleset con las reglas vivas (versión 1); 409 si el `code` ya existe.

### 21.1 Reglas de email en los flujos propios de guardian (por tenant)

Además de que otros sistemas las consulten, el propio guardian puede aplicar un ruleset en dos flujos. La configuración vive en `Tenant.settings.emailRules` y se administra con `GET`/`PUT /v1/admin/tenants/:tenantId/email-rules-flows` (permisos `email-rules:read` / `email-rules:write`; el `PUT` **reemplaza** el documento y un flujo ausente queda sin regla):

```json
{
  "register": { "ruleset": "altas-publicas", "mode": "enforce" },
  "adminCreate": { "ruleset": "altas-publicas", "mode": "shadow" }
}
```

| Flujo         | Punto donde se aplica                                                                                                                   | `enforce` rechaza con                                                                                          |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `register`    | Auto-registro público `POST /v1/tenants/:slug/register` ([4a](04a-api-publica.md)).                                                     | La respuesta **uniforme** de siempre: `202 {}`, sin crear la cuenta ni mandar ningún email (anti-enumeración). |
| `adminCreate` | Alta de usuario por la API de administración, `POST /v1/admin/tenants/:tenantId/users` ([sección 5](#5-usuarios-roles-y-asignaciones)). | `422` genérico con `code: "EMAIL_NOT_ALLOWED"` y `reasons: []` (no dice qué regla ni por qué).                 |

`mode`: `off` (o ausente: comportamiento de siempre), `shadow` (evalúa y **audita** lo que habría rechazado, pero deja pasar) o `enforce`. El evaluador es el interno (sin HTTP ni `ownerClients`) y respeta el kill switch: un ruleset **suspendido** deja pasar todo. **Fallo cerrado**: en `enforce`, un ruleset inexistente o un error al evaluarlo **rechaza** y deja un log de error de configuración (y el evento `EMAIL_RULES_FLOW_CONFIG_ERROR`); en `shadow` deja pasar. Al guardar se valida el formato y que el ruleset exista (**422** `EMAIL_RULES_FLOWS_INVALID`, `reasons`: `register`, `register.ruleset`, `adminCreate`, `adminCreate.ruleset`), salvo en `off`.

**No hay flujo `invite`**: guardian no tiene invitaciones por email (las membresías se agregan a usuarios que ya existen), así que enviar `invite` es 400. El **aprovisionamiento JIT** tampoco: ya tiene sus reglas por fuente de identidad ([sección 6.1](#61-reglas-de-aprovisionamiento-jit)).

**Auditoría** (sin el email en claro: lleva `emailHash`, un HMAC con clave truncado a 16 hex, estable por tenant, que sirve para correlacionar): `EMAIL_RULES_FLOW_BLOCKED` (`enforce` rechazó), `EMAIL_RULES_FLOW_SHADOW` (`shadow` habría rechazado), `EMAIL_RULES_FLOW_CONFIG_ERROR` (ruleset inexistente o falla al evaluar) y `EMAIL_RULES_FLOWS_CHANGED` (alguien cambió la configuración). El detalle tiene `flow`, `resourceId` (el `code` del ruleset), `matchedBy` y `emailHash`; los textos están en es/en/pt.

```bash
curl -sS -X PUT "$ISSUER/v1/admin/tenants/$T/email-rules-flows" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"register":{"ruleset":"altas-publicas","mode":"shadow"}}'
```

> En el registro, un `enforce` y un alta aceptada tardan casi lo mismo, pero no es una garantía de tiempo constante: lo que la respuesta nunca revela es **si la cuenta existe**; que el email no pase las reglas puede inferirse por la ausencia del email de verificación, que es el comportamiento esperado.

## 22. Recursos (APIs) y permisos de aplicación (por tenant, oleada 18b)

Un integrador define **sus** permisos (no los de administración de guardian), los asigna a roles de su tenant y el access token los lleva según el recurso pedido. Un **recurso** es una API tuya: su `identifier` es el `aud` del token (RFC 8707 `resource`) y tiene un **catálogo** de permisos. Reutiliza lo que ya existía: los roles y sus asignaciones a usuarios (`/roles`, `PUT /users/:id/roles/:roleId`) y la allowlist de audiencias del cliente OAuth (`audiences`); lo nuevo es el catálogo por recurso y la asignación rol → permiso de recurso. Permisos de administración: `resources:read`, `resources:create`, `resources:update` y `resources:delete` (el catálogo da `resources:*` al rol `admin`). Todo cambio queda en la auditoría (`CONFIG_CREATED`, `CONFIG_UPDATED`, `CONFIG_DELETED`, `CONFIG_RESTORED` con el verbo `admin.resources.<verbo>`) y en la auditoría de datos (las tres tablas nuevas tienen las columnas y el trigger estándar).

| Método y ruta (`/v1/admin/tenants/:tenantId/resources`) | Permiso            | Notas                                                                                                 |
| ------------------------------------------------------- | ------------------ | ----------------------------------------------------------------------------------------------------- |
| `GET /`                                                 | `resources:read`   | Paginado; `permissionsCount` por recurso. `includeDeleted` exige `audit:read`                         |
| `POST /`                                                | `resources:create` | `{ identifier, name, description?, permissions?: [{ key, description? }] }`                           |
| `GET /:id`                                              | `resources:read`   | Con el catálogo completo                                                                              |
| `PATCH /:id`                                            | `resources:update` | `name`, `description`, `status` (`active` o `disabled`). El `identifier` **no** se cambia             |
| `DELETE /:id`                                           | `resources:delete` | Borrado lógico, **step-up**; quita las asignaciones del recurso                                       |
| `POST /:id/restore`                                     | `resources:update` | Vuelve `disabled` y sin asignaciones (409 si no estaba borrado o el identificador se reutilizó)       |
| `POST /:id/permissions`                                 | `resources:update` | `{ permissions: [{ key, description? }] }`                                                            |
| `PATCH /:id/permissions/:permissionId`                  | `resources:update` | `{ description }` (`{}` la borra)                                                                     |
| `DELETE /:id/permissions/:permissionId`                 | `resources:update` | **Step-up**; quita el permiso del catálogo y sus asignaciones                                         |
| `GET /:id/grants`                                       | `resources:read`   | `[{ roleId, roleName, permissions: [key] }]`: los roles con permisos de este recurso                  |
| `PUT /:id/roles/:roleId/permissions`                    | `resources:update` | `{ permissions: [key] }` **reemplaza** lo que el rol tiene de este recurso, **step-up** (MFA 15 m)    |
| `GET /:id/client-grants`                                | `resources:read`   | `[{ clientId, clientName, permissions: [key] }]`: los clientes M2M con permisos de este recurso (20e) |
| `PUT /:id/clients/:clientId/permissions`                | `resources:update` | `{ permissions: [key] }` **reemplaza** lo que el cliente M2M tiene de este recurso, **step-up** (20e) |

**Reglas.**

- `identifier`: URI absoluta o id sin espacios ni `*` (la misma regla que las audiencias de un cliente), único entre los recursos vivos del tenant (409; se puede reutilizar tras borrar).
- `key`: `^[a-z][a-z0-9_-]{0,40}(:[a-z0-9_*-]{1,40}){0,3}$` (1 a 4 segmentos), con `*` solo como último segmento entero (`orders:*`). Único por recurso entre los vivos. `description` es `{ "es"?, "en"?, "pt"? }`, cada texto de 1 a 200 caracteres.
- **Tope: 200 permisos por recurso.** Acota el tamaño del claim `permissions` sin truncar nunca nada en silencio: pasar el tope es **422** `RESOURCE_INVALID` con `permissions.limit`.
- Una clave en `PUT .../permissions` que no es del catálogo de ESE recurso es 422 (`permissions`): nunca se asignan permisos de otro recurso.
- Los roles sin permisos de recurso no aparecen en `grants`. Un rol borrado deja de dar permisos de inmediato.
- Errores: **422** `RESOURCE_INVALID` con `reasons` cerradas (`identifier`, `name`, `description`, `permissions`, `permissions.key`, `permissions.duplicate`, `permissions.description`, `permissions.limit`), sin eco de valores; 404 uniforme para un id ajeno (anti-BOLA); 409 por identificador repetido.

```bash
# 1) Registrar la API con su catálogo
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/resources" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"identifier":"https://api.example.com","name":"Orders API","permissions":[
        {"key":"orders:read","description":{"es":"Leer pedidos","en":"Read orders","pt":"Ler pedidos"}},
        {"key":"orders:write"},{"key":"orders:items:read"}]}'
# 201 {"id":"rs_...","identifier":"https://api.example.com","status":"active","permissionsCount":3,"permissions":[...]}

# 2) Asignar permisos del recurso a un rol que ya existe (reemplaza; pide MFA reciente)
curl -sS -X PUT "$ISSUER/v1/admin/tenants/$T/resources/$RESOURCE/roles/$ROLE/permissions" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"permissions":["orders:read","orders:items:read"]}'
# 200 {"roleId":"...","roleName":"orders-clerk","permissions":["orders:items:read","orders:read"]}

# 3) Habilitar el recurso en un cliente OAuth: sumarlo a sus audiencias (la allowlist del cliente).
#    Cambiar la allowlist de un cliente EXISTENTE queda auditado (CLIENT_RESOURCE_ALLOWLIST_CHANGED) solo si cambia.
curl -sS -X PATCH "$ISSUER/v1/admin/tenants/$T/clients/$CLIENT" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"audiences":["https://api.example.com"],"scopes":["openid","orders:read"]}'
```

**Permisos de un cliente M2M (20e).** Un cliente `client_credentials` tiene su **propia asignación** por recurso, igual que un rol: `PUT /v1/admin/tenants/$T/resources/$RESOURCE/clients/$CLIENT/permissions` con `{"permissions":["orders:read"]}` reemplaza lo que el cliente tiene de ese recurso (lista vacía = quita todo; **step-up**, auditoría `admin.resources.grant-client`). Reglas: el cliente (`$CLIENT` es su `id`, no el `client_id` del protocolo) debe existir en el tenant y estar vivo; para **asignar** algo (no para quitar) debe tener `client_credentials` en sus `grantTypes` (422 `client.grant`) y el `identifier` del recurso en sus `audiences` (422 `client.audience`); una clave fuera del catálogo del recurso es 422 `permissions`. Si después el recurso sale de la allowlist del cliente, el token ya no lo emite (`invalid_target`) y la asignación no se usa. `GET .../client-grants` lista los clientes con permisos del recurso. Tabla: `client_resource_permission` (migración `20270105000000_client_permissions`, con las columnas estándar y el trigger de auditoría de datos; borrado físico como `role_resource_permission`).

```bash
curl -sS -X PUT "$ISSUER/v1/admin/tenants/$T/resources/$RESOURCE/clients/$CLIENT/permissions" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"permissions":["orders:read"]}'
# 200 {"clientId":"...","clientName":"Facturador","permissions":["orders:read"]}
```

**Por qué no hay permisos directos a usuarios.** Un usuario recibe los permisos de recurso **solo a través de un rol** (un rol por persona, o los que haga falta). Es una decisión de diseño: la auditoría y la revisión periódica de accesos se hacen por rol («¿quién tiene el rol facturación?»), no persona por persona; una asignación directa se pierde en la revisión y no se hereda al cambiar de puesto. Un caso puntual se resuelve con un rol propio de una sola persona. Los clientes M2M sí tienen asignación propia porque no son personas y no pertenecen a ningún rol.

**Qué lleva el token** (detalle en [04a](04a-api-publica.md#post-oauth2token), flujo en [5.19](05-flujos.md#519-permisos-por-recurso-en-el-token) y ejemplo completo en [11.10](11-casos.md#1110-app-de-servicios-con-api-backoffice-y-móvil)): con `resource=<identifier>` o con la única audiencia del cliente, el access token lleva `aud` = el recurso y `permissions` = los permisos de los roles vigentes del usuario **∩** el catálogo de ESE recurso; nunca los de otro recurso. Un recurso `disabled` o borrado, o una audiencia sin recurso registrado, emite el token como siempre y **sin** el claim.

**Dónde está el límite (recortes).** (1) Si `aud` nombra más de un recurso registrado (un cliente con varias audiencias que no pide `resource`), no se emite `permissions`: pedí un `resource` por token. (2) No hay permisos directos de usuario sobre recursos: se asignan por rol (ver arriba por qué) (el patrón de permisos directos de administración tiene ABAC y maker-checker que acá no aplican). (3) M2M (`client_credentials`) no tiene asignación propia: `permissions` son los **scopes del cliente** que están en el catálogo del recurso (el cliente ya los tiene acotados a lo registrado). (4) Un cambio de roles o de asignaciones se nota en el siguiente access token: los ya emitidos viven a lo sumo 15 minutos.

## 23. Documentos legales y aceptación de términos (por tenant, oleada 19d)

Términos de servicio y política de privacidad **versionados** por tenant. Una versión publicada es **inmutable** (es la evidencia de lo que cada persona aceptó): cambiar algo es publicar otra. Tipos (catálogo cerrado): `terms` y `privacy`. Cada versión lleva: `content` (`{ es?, en?, pt? }`, cada idioma con `url` https y/o `text` de hasta 2000 caracteres, al menos uno), `required` (`true` por defecto: **bloquea el login** hasta aceptarla; `false`: solo informativa) y `effectiveFrom` (vigencia). La **versión vigente** de cada tipo es la más alta, viva, cuya vigencia ya empezó: publicar una con fecha futura la deja `scheduled` y sigue rigiendo la anterior hasta esa fecha. Cómo se exige en el login: [5.20](05-flujos.md#520-aceptación-de-términos-en-el-login) y [04a](04a-api-publica.md#get-v1interactionsidterms).

Permisos: `legal:read` (listar y ver conteos), `legal:create` (publicar), `legal:delete` (borrar y restaurar), `legal:users` (ver **quién** aceptó) y `legal:export` (CSV). La migración los reparte como `legal:*` a los roles `admin` de sistema que ya existen y el catálogo de permisos lo da a los tenants nuevos. Para un rol de cumplimiento que solo vea conteos, asigná únicamente `legal:read`.

| Método y ruta (`/v1/admin/tenants/:tenantId/legal/documents`) | Permiso        | Notas                                                                                                                      |
| ------------------------------------------------------------- | -------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `GET /`                                                       | `legal:read`   | Paginado; `acceptedCount` por versión (**solo el conteo**, sin identidades). `includeDeleted` exige `audit:read`           |
| `POST /`                                                      | `legal:create` | **Step-up** (MFA 15 m). `{ type, required?, effectiveFrom?, content }`. El número de versión lo asigna el servidor         |
| `GET /:id`                                                    | `legal:read`   | Detalle (también de una versión borrada). `state`: `current`, `scheduled`, `superseded` o `deleted`                        |
| `DELETE /:id`                                                 | `legal:delete` | Borrado lógico, **step-up**. La vigencia vuelve a la versión anterior viva; las aceptaciones se conservan                  |
| `POST /:id/restore`                                           | `legal:delete` | Restaura una versión borrada                                                                                               |
| `GET /:id/acceptances`                                        | `legal:users`  | Paginado: `{ userId, email, acceptedAt, via }` (`via`: `login` o `register`)                                               |
| `GET /:id/acceptances/export`                                 | `legal:export` | CSV (`text/csv`, UTF-8, fórmulas neutralizadas); **auditado** (`LEGAL_EXPORTED`). Tope 50 000 filas (`X-Export-Truncated`) |

**Reglas.**

- El número de versión es el máximo histórico del tipo + 1 y **no se reutiliza** aunque se borre una versión.
- `effectiveFrom` por defecto es ahora; no puede ser anterior a la vigencia de la última versión viva del mismo tipo ni más de 366 días a futuro (la vigencia solo avanza).
- Errores: **422** `LEGAL_INVALID` con `reasons` cerradas (`type`, `content`, `content.empty`, `content.lang`, `content.url`, `content.text`, `effectiveFrom`), sin eco de valores; 400 por campo o tipo desconocido; 404 uniforme para un id ajeno (anti-BOLA); 409 si dos publicaciones del mismo tipo chocan.
- Auditoría: `admin.legal.<verbo>` se clasifica como `CONFIG_CREATED`, `CONFIG_DELETED` o `CONFIG_RESTORED`; el CSV es `LEGAL_EXPORTED` y cada aceptación `LEGAL_ACCEPTED` (es/en/pt). Las dos tablas nuevas están en la base con trigger: `legal_document` con las columnas y el trigger estándar de auditoría de datos, y `legal_acceptance` **solo se inserta** (un trigger rechaza el `UPDATE`).

```bash
# 1) Publicar la versión 1 de los términos (obligatoria, vigente desde ahora; pide MFA reciente)
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/legal/documents" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"type":"terms","content":{"es":{"url":"https://example.com/terminos","text":"Resumen corto."},"en":{"url":"https://example.com/terms"}}}'
# 201 {"id":"ld_...","type":"terms","version":1,"required":true,"state":"current","acceptedCount":0,...}

# 2) Una versión nueva programada para dentro de dos semanas (hasta entonces rige la 1)
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/legal/documents" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"type":"terms","effectiveFrom":"2027-02-01T00:00:00Z","content":{"es":{"url":"https://example.com/terminos-v2"}}}'
# 201 {...,"version":2,"state":"scheduled",...}

# 3) Cuántas personas aceptaron cada versión (solo conteos)
curl -sS "$ISSUER/v1/admin/tenants/$T/legal/documents" -H "Authorization: Bearer $TOKEN"

# 4) Quién aceptó la versión 1, y el CSV (permisos legal:users y legal:export)
curl -sS "$ISSUER/v1/admin/tenants/$T/legal/documents/$DOC/acceptances" -H "Authorization: Bearer $TOKEN"
curl -sS "$ISSUER/v1/admin/tenants/$T/legal/documents/$DOC/acceptances/export" -H "Authorization: Bearer $TOKEN" -o terms-v1.csv
```

**Dónde está el límite (recortes).** (1) La aceptación guarda **solo** quién, qué versión, cuándo y por qué vía: **no** guarda IP ni User-Agent (mínimo dato personal; no existe un patrón de IP con HMAC fuera del captcha y atarlo a su llavero crearía una dependencia que no corresponde). (2) La aceptación se borra en cascada si se borra físicamente al usuario; el borrado lógico la conserva (es evidencia). (3) No hay "revocar aceptación" ni aceptación por API de administración en nombre de otra persona. (4) El texto corto es plano: no hay HTML ni markdown. (5) El evento es `consent.accepted` ([capítulo 14](14-eventos-webhooks.md)); la fuente de verdad es la tabla.

## 24. Discrepancias respecto del plan

- El device authorization grant (RFC 8628) se habilita por cliente con el grant `urn:ietf:params:oauth:grant-type:device_code` en `grantTypes`; no tiene permisos propios (lo administra `clients:*`).
- El catálogo de permisos incluye `sessions:*` sin rutas que lo exijan.
- Los permisos nuevos de la 14f llegan a los roles `admin` ya existentes por la migración `20261224000200_admin_permissions_grants` (sin re-seed): los de tenant (`trusted-issuers:*`, `webhooks:*`, `maker-checker:*`, `clients:*`) a todos; los de plataforma (`signing-keys:*`, `maintenance:purge`) solo a los `admin` de sistema que ya tienen un permiso de plataforma (`platform-settings:read` o `master-keys:read`). Ver la sección 3 y el [capítulo 13](13-migracion-1.0-a-1.1.md).

## 25. Atributos extensibles por tenant (oleada 22)

Campos propios del integrador, con esquema por tenant y entidad, sin tocar el esquema de guardian ni su código. El **concepto, los tres niveles, ejemplos y la tabla de riesgos** están en [15](15-extender-guardian.md); acá, la referencia de la API.

Permisos: `attributes:read` (listar y ver definiciones) y `attributes:write` (crear, editar, borrar y restaurar). El rol `admin` de todo tenant trae `attributes:*` (la migración `20270107000100_extensible_attributes` lo da a los ya existentes). Leer y escribir los **valores** usa los permisos de cada entidad (`users:update`, `roles:update`, `memberships:update`, `clients:update`, `resources:update`, `tenants:update`).

| Método y ruta (`/v1/admin/tenants/:tenantId/attribute-definitions`) | Permiso            | Notas                                                                                                                                           |
| ------------------------------------------------------------------- | ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /`                                                             | `attributes:read`  | Paginado; `entity` (filtro), `includeDeleted`                                                                                                   |
| `POST /`                                                            | `attributes:write` | 201. `{ entity, key, label, type, required?, defaultValue?, maxLength?, min?, max?, pattern?, options?, editableBy?, pii?, claim?, position? }` |
| `GET /:id`                                                          | `attributes:read`  | También de una definición borrada                                                                                                               |
| `PATCH /:id`                                                        | `attributes:write` | Todo opcional **salvo** `entity`, `key` y `type`, que no se aceptan (400); `null` quita lo opcional                                             |
| `DELETE /:id`                                                       | `attributes:write` | 204, borrado lógico. Libera la clave                                                                                                            |
| `POST /:id/restore`                                                 | `attributes:write` | 200; **409** si no estaba borrada o la clave ya la ocupa una definición viva                                                                    |

`AttributeDefinitionView`: `{ id, entity, key, label, type, required, defaultValue, maxLength, min, max, pattern, options, editableBy, pii, claim, position, deletedAt, createdAt }`. Todo está acotado por tenant (el `id` de otro tenant es 404) y cada cambio queda auditado (`admin.attributes.*`) y en la auditoría de datos (tabla `attribute_definition`, con borrado lógico y columnas estándar).

Errores. **422** `ATTRIBUTE_INVALID` con `reasons` cerradas: `entity`, `key`, `key.reserved`, `label`, `label.es|en|pt`, `type`, `required`, `pii`, `editableBy`, `editableBy.selfOnlyUser`, `maxLength`, `maxLength.notApplicable`, `min`, `max`, `min.greaterThanMax`, `min.notApplicable`, `max.notApplicable`, `pattern`, `pattern.notApplicable`, `options`, `options.notApplicable`, `claim`, `claim.name`, `claim.name.notAllowed` (no está en `GUARDIAN_MAPPED_CLAIMS_ALLOWED`), `claim.scope`, `defaultValue` y `attributes.tooMany` (más de 50 campos vivos en la entidad). **409** por clave repetida. Los valores inválidos en las demás rutas son **422** `ATTRIBUTES_INVALID` con razones por campo (tabla en [15.2.3](15-extender-guardian.md)).

Dónde viajan los valores (campo `attributes` de cada vista y de cada cuerpo): usuarios (`POST`, `PATCH`, importación), tenants (`PATCH`), membresías (`PUT`, `PATCH`), clientes OAuth (`POST`, `PATCH`), roles (`POST`, `PATCH`; los roles de sistema no se editan) y recursos (`POST`, `PATCH`). Las vistas devuelven **solo** las claves declaradas y vigentes. Ver también el filtro `attrKey` y `attrValue` de `GET .../users` y las reglas `map` con `set_attribute` (§6.2).

```bash
# Definir, escribir y leer un atributo de un rol
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/attribute-definitions" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"entity":"role","key":"criticality","label":{"es":"Criticidad","en":"Criticality","pt":"Criticidade"},"type":"integer","min":1,"max":5}'
curl -sS -X PATCH "$ISSUER/v1/admin/tenants/$T/roles/$ROLE" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"attributes":{"criticality":3}}'
```

Tras cambiar atributos de usuario o de membresía se emiten `user.updated` y `membership.changed` con los atributos; los roles, `role.changed`.
