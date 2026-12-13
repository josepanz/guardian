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

| Método    | Ruta                                                | Permiso                                           | Notas                                    |
| --------- | --------------------------------------------------- | ------------------------------------------------- | ---------------------------------------- |
| GET       | `/v1/admin/tenants`                                 | `tenants:read`                                    | `includeDeleted`                         |
| POST      | `/v1/admin/tenants`                                 | `tenants:create`                                  | SU, MC (201 o 202)                       |
| POST      | `/v1/admin/tenants/:deletedTenant/restore`          | `tenants:update`                                  | SU                                       |
| GET       | `/v1/admin/tenants/:tenantId`                       | `tenants:read`                                    |                                          |
| PATCH     | `/v1/admin/tenants/:tenantId`                       | `tenants:update`                                  | SU                                       |
| DELETE    | `/v1/admin/tenants/:tenantId`                       | `tenants:delete`                                  | 204, lógico                              |
| GET       | `.../memberships`                                   | `memberships:read`                                |                                          |
| PUT       | `.../memberships/:userId`                           | `memberships:create`                              | 204                                      |
| DELETE    | `.../memberships/:userId`                           | `memberships:delete`                              | 204                                      |
| GET       | `.../users`                                         | `users:read`                                      | `includeDeleted`                         |
| POST      | `.../users`                                         | `users:create`                                    | 201                                      |
| GET       | `.../users/:userId`                                 | `users:read`                                      |                                          |
| PATCH     | `.../users/:userId`                                 | `users:update`                                    |                                          |
| DELETE    | `.../users/:userId`                                 | `users:delete`                                    | 204, lógico                              |
| POST      | `.../users/:userId/restore`                         | `users:update`                                    | vuelve `disabled`                        |
| PUT       | `.../users/:userId/roles/:roleId`                   | `roles:assign`                                    | MC (200 o 202)                           |
| DELETE    | `.../users/:userId/roles/:roleId`                   | `roles:assign`                                    | 204                                      |
| POST      | `.../users/:userId/permissions`                     | `permissions:assign`                              | MC (201 o 202)                           |
| DELETE    | `.../users/:userId/permissions/:permissionId`       | `permissions:assign`                              | 204                                      |
| GET       | `.../roles`                                         | `roles:read`                                      | `includeDeleted`                         |
| POST      | `.../roles`                                         | `roles:create`                                    | 201                                      |
| GET       | `.../roles/:roleId`                                 | `roles:read`                                      |                                          |
| PATCH     | `.../roles/:roleId`                                 | `roles:update`                                    |                                          |
| PUT       | `.../roles/:roleId/permissions`                     | `roles:update`                                    | reemplaza el conjunto                    |
| POST      | `.../roles/:roleId/restore`                         | `roles:update`                                    |                                          |
| DELETE    | `.../roles/:roleId`                                 | `roles:delete`                                    | 204                                      |
| GET       | `.../identity-sources`                              | `identity-sources:read`                           | `includeDeleted`                         |
| POST      | `.../identity-sources`                              | `identity-sources:create`                         | SU, 201                                  |
| GET       | `.../identity-sources/:sourceId`                    | `identity-sources:read`                           |                                          |
| PATCH     | `.../identity-sources/:sourceId`                    | `identity-sources:update`                         | SU                                       |
| DELETE    | `.../identity-sources/:sourceId`                    | `identity-sources:delete`                         | 204                                      |
| GET       | `.../identity-sources/:sourceId/rules`              | `identity-sources:read`                           | `includeDeleted`                         |
| POST      | `.../identity-sources/:sourceId/rules`              | `identity-sources:update`                         | 201                                      |
| PATCH     | `.../identity-sources/:sourceId/rules/:ruleId`      | `identity-sources:update`                         |                                          |
| DELETE    | `.../identity-sources/:sourceId/rules/:ruleId`      | `identity-sources:update`                         | 204                                      |
| GET       | `.../consumers`                                     | `consumers:read`                                  | `includeDeleted`                         |
| POST      | `.../consumers`                                     | `consumers:create`                                | 201                                      |
| GET/PATCH | `.../consumers/:consumerId`                         | `consumers:read` / `consumers:update`             |                                          |
| DELETE    | `.../consumers/:consumerId`                         | `consumers:delete`                                | 204                                      |
| POST      | `.../consumers/:consumerId/restore`                 | `consumers:update`                                |                                          |
| GET       | `.../sources`                                       | `sources:read`                                    | `includeDeleted`                         |
| POST      | `.../sources`                                       | `sources:create`                                  | 201                                      |
| GET/PATCH | `.../sources/:sourceId`                             | `sources:read` / `sources:update`                 |                                          |
| DELETE    | `.../sources/:sourceId`                             | `sources:delete`                                  | 204                                      |
| POST      | `.../sources/:sourceId/restore`                     | `sources:update`                                  |                                          |
| GET       | `.../client-profiles`                               | `client-profiles:read`                            | `includeDeleted`                         |
| POST      | `.../client-profiles`                               | `client-profiles:create`                          | 201                                      |
| GET/PATCH | `.../client-profiles/:profileId`                    | `client-profiles:read` / `client-profiles:update` |                                          |
| DELETE    | `.../client-profiles/:profileId`                    | `client-profiles:delete`                          | 204                                      |
| GET       | `.../api-clients`                                   | `api-clients:read`                                | `status`, `consumerId`, `includeDeleted` |
| POST      | `.../api-clients`                                   | `api-clients:create`                              | 201, devuelve credenciales               |
| GET       | `.../api-clients/:clientId`                         | `api-clients:read`                                |                                          |
| PATCH     | `.../api-clients/:clientId`                         | `api-clients:update`                              |                                          |
| DELETE    | `.../api-clients/:clientId`                         | `api-clients:delete`                              | 204                                      |
| POST      | `.../api-clients/:clientId/restore`                 | `api-clients:update`                              |                                          |
| POST      | `.../api-clients/:clientId/status`                  | `api-clients:update`                              | activar, suspender, revocar              |
| POST      | `.../api-clients/:clientId/secret/regenerate`       | `api-clients:update`                              | `graceSeconds`                           |
| GET       | `.../api-clients/:clientId/credentials`             | `api-clients:read`                                |                                          |
| POST      | `.../api-clients/:clientId/credentials`             | `api-clients:update`                              | 201                                      |
| POST      | `.../api-clients/:clientId/credentials/:kid/rotate` | `api-clients:update`                              |                                          |
| POST      | `.../api-clients/:clientId/credentials/:kid/revoke` | `api-clients:update`                              | 204                                      |
| GET       | `.../captcha-sites`                                 | `captcha:read`                                    | `includeDeleted`                         |
| POST      | `.../captcha-sites`                                 | `captcha:create`                                  | 201, devuelve `secret`                   |
| GET/PATCH | `.../captcha-sites/:siteId`                         | `captcha:read` / `captcha:update`                 |                                          |
| DELETE    | `.../captcha-sites/:siteId`                         | `captcha:delete`                                  | 204                                      |
| POST      | `.../captcha-sites/:siteId/restore`                 | `captcha:update`                                  |                                          |
| POST      | `.../captcha-sites/:siteId/rotate-secret`           | `captcha:update`                                  |                                          |
| POST      | `.../captcha-sites/:siteId/rotate-sitekey`          | `captcha:update`                                  |                                          |
| GET       | `.../captcha-sites/:siteId/metrics`                 | `captcha:read`                                    | `hours` 1 a 720                          |
| GET       | `.../login-policy`                                  | `login-policy:read`                               |                                          |
| PUT       | `.../login-policy`                                  | `login-policy:update`                             | SU                                       |
| GET       | `.../branding`                                      | `branding:read`                                   |                                          |
| PUT       | `.../branding`                                      | `branding:update`                                 |                                          |
| GET       | `.../maker-checker`                                 | `maker-checker:read`                              | `status`                                 |
| POST      | `.../maker-checker/:requestId/approve`              | `maker-checker:approve`                           | el checker no puede ser el maker         |
| POST      | `.../maker-checker/:requestId/reject`               | `maker-checker:approve`                           |                                          |
| GET       | `.../notifications`                                 | `notifications:read`                              | ledger de envíos                         |
| GET       | `.../audit`                                         | `audit:read`                                      | `includeData` exige `data-audit:read`    |
| POST      | `.../audit/verify`                                  | `audit:verify`                                    |                                          |
| GET       | `.../data-audit`                                    | `data-audit:read`                                 |                                          |

### 2.2 Globales y de plataforma

| Método | Ruta                                           | Permiso                         | Notas                                          |
| ------ | ---------------------------------------------- | ------------------------------- | ---------------------------------------------- |
| GET    | `/v1/admin/permissions`                        | `permissions:read`              | catálogo global                                |
| POST   | `/v1/admin/permissions`                        | `permissions:create`            |                                                |
| PATCH  | `/v1/admin/permissions/:permissionId`          | `permissions:update`            |                                                |
| DELETE | `/v1/admin/permissions/:permissionId`          | `permissions:delete`            | 409 si está asignado                           |
| GET    | `/v1/admin/master-keys`                        | `master-keys:read`              |                                                |
| POST   | `/v1/admin/master-keys`                        | `master-keys:rotate`            | SU, MC, 202, solo `db`                         |
| POST   | `/v1/admin/master-keys/verify`                 | `master-keys:verify`            | SU                                             |
| POST   | `/v1/admin/master-keys/:version/retire`        | `master-keys:retire`            | SU, MC, 202, solo `db`                         |
| GET    | `/v1/admin/notification-providers`             | `notification-providers:read`   | incluye cadena efectiva                        |
| POST   | `/v1/admin/notification-providers`             | `notification-providers:create` | SU, MC (201 o 202)                             |
| GET    | `/v1/admin/notification-providers/:providerId` | `notification-providers:read`   |                                                |
| PATCH  | `/v1/admin/notification-providers/:providerId` | `notification-providers:update` | SU, MC (200 o 202)                             |
| PATCH  | `.../:providerId/status`                       | `notification-providers:update` |                                                |
| DELETE | `.../:providerId`                              | `notification-providers:delete` | 204                                            |
| POST   | `.../:providerId/test`                         | `notification-providers:test`   | 3 por minuto y proveedor                       |
| GET    | `/v1/admin/platform/login-policy`              | `platform-settings:read`        |                                                |
| PUT    | `/v1/admin/platform/login-policy`              | `platform-settings:update`      | SU                                             |
| PUT    | `/v1/admin/platform/branding`                  | `platform-settings:update`      | lectura: `GET /v1/platform/branding` (pública) |
| POST   | `/v1/admin/platform/data-audit/verify`         | `data-audit:verify`             |                                                |

### 2.3 Lo que no tiene endpoint de administración

Verificado por búsqueda de controllers: **no existen** rutas para gestionar clientes OAuth (`Client`), emisores de confianza (`TrustedIssuer`), endpoints de webhook (`WebhookEndpoint`), claves de firma (`signing-keys`) ni la purga. Se resuelven así:

- Clientes OAuth y emisores de confianza: se crean con el seed o por base de datos. Los clientes M2M de la API unificada (`api-clients`, sección 7) sí crean su cliente OAuth espejo cuando se habilita `client_credentials`.
- Claves de firma: rotación automática (`SIGNING_ROTATION_ENABLED`, `SIGNING_KEY_ROTATION_DAYS`) y JWKS público; ver la guía de operación.
- Purga, ancla de auditoría de datos, sincronización y re-cifrado de master keys: CLI `node dist/cli/maintenance.js <purge|data-audit-anchor|master-keys-sync|master-keys-reencrypt>` (CronJobs de Kubernetes) o los planificadores internos (`PURGE_ENABLED`, `GUARDIAN_DATA_AUDIT_ANCHOR_ENABLED`).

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
    T --> MC[maker-checker]
  end
  P[plataforma] --> MK[master-keys]
  P --> NP[notification-providers]
  P --> PS[login-policy y branding de plataforma]
  U -- roles y permisos --> R
```

## 3. Permisos y roles semilla

El catálogo vive en `src/modules/authz/permission-catalog.ts`. Formato `recurso:acción`; el comodín `recurso:*` cubre todas las acciones del recurso.

**`ADMIN_PERMISSIONS`**: lo recibe el rol `admin` de **todo** tenant nuevo (y del tenant demo del seed):

`tenants:*`, `users:*`, `roles:*`, `clients:*`, `api-clients:*`, `client-profiles:*`, `identity-sources:*`, `signing-keys:*`, `captcha:*`, `audit:read`, `audit:verify`, `data-audit:read`, `notifications:read`, `sessions:*`, `consumers:*`, `sources:*`, `memberships:*`, `permissions:*`, `maker-checker:*`, `login-policy:*`, `branding:*`.

**`PLATFORM_PERMISSIONS`**: solo el admin del tenant demo del seed; los tenants creados por API **no** los reciben (no deben ver claves ni proveedores globales):

`master-keys:read|rotate|retire|verify`, `notification-providers:read|create|update|delete|test`, `data-audit:verify`, `platform-settings:read|update`.

**Roles semilla.** Un solo rol de sistema: `admin` ("Administración total del tenant"), `system: true`, `privileged: true`. Los roles `system` no se pueden editar ni borrar (409). Además el seed crea perfiles de cliente (`bff`, `backoffice`, `integrator`, sección 8) y datos demo (`demo-spa`, `demo-m2m`, `demo-integrator`, usuario `admin@example.com`).

> Hallazgo: el catálogo declara `clients:*`, `signing-keys:*` y `sessions:*` pero no hay endpoints de administración que los usen (sección 2.3). Hoy son permisos reservados.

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
  "passkeyLogin": false
}
```

| Operación | Cuerpo                                                                                                                                                                                              |
| --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Crear     | `slug` (obligatorio, `^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`), `name` (1 a 120).                                                                                                                     |
| Modificar | `name` (1 a 120), `status` (`active` \| `suspended`), `mfa` (objeto: política MFA del tenant y de sus roles, se valida en el servicio), `passkeyLogin` (boolean: login sin contraseña con passkey). |

```bash
curl -sS -X POST "$ISSUER/v1/admin/tenants" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"slug":"acme-demo","name":"Acme Demo"}'
```

- **201** con el `TenantView` si el maker-checker no está activo. Al crear, el servidor arma en una transacción: fuente `internal`, rol `admin` (con `ADMIN_PERMISSIONS`) y a quien llama como primer miembro.
- **202** `{ "status": "pending", "requestId": "Mq5xC9bR3tY7nVd2KfLhS" }` si el maker-checker está activo (`MAKER_CHECKER_ENABLED` o `settings.makerChecker.enabled` en el tenant de origen). Otra persona debe aprobar (sección 14).
- Errores: 409 (slug duplicado), 401 (step-up).

`DELETE /v1/admin/tenants/:tenantId` es lógico (`status: deleted`). El guard no resuelve tenants borrados, por eso la restauración usa un parámetro distinto, `POST /v1/admin/tenants/:deletedTenant/restore` (permiso evaluado en el tenant de origen de quien llama, que además debe ser miembro del borrado): 200 con el tenant `active`, 404 si es ajeno o inexistente, 409 si no estaba borrado.

`GET /v1/admin/tenants` lista los tenants visibles para quien llama (`limit`, `cursor`, `includeDeleted`).

### 4.2 Membresías

`GET .../memberships` devuelve `{ items: [{ userId, email, displayName, home }], nextCursor }`; `home: true` si el usuario pertenece de origen a ese tenant. `PUT .../memberships/:userId` (204) suma a una persona de otro tenant: quien llama debe pertenecer también al tenant de origen de esa persona (si no, 404, para no enumerar usuarios ajenos). `DELETE .../memberships/:userId` (204) la quita y limpia sus roles y permisos en ese tenant; no se puede quitar a uno mismo (409).

### 4.3 Catálogo de permisos (global)

`GET /v1/admin/permissions` (`includeDeleted`) devuelve `PermissionView`: `{ id, key, description, status, deletedAt }`.

| Operación | Cuerpo                                                                       |
| --------- | ---------------------------------------------------------------------------- |
| POST      | `key` (`^[a-z][a-z0-9-]*:([a-z][a-z0-9-]*\|\*)$`), `description` (máx. 200). |
| PATCH     | `description` (máx. 200), `status` (`active` \| `disabled`).                 |
| DELETE    | Lógico. **409** si el permiso está asignado a un rol o a un usuario.         |

## 5. Usuarios, roles y asignaciones

`UserView`: `{ id, email, displayName, status, deletedAt, emailVerified, createdAt, lastLoginAt }`. Nunca hashes ni campos internos.

| Operación | Cuerpo                                                                                                                                                                        |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| POST      | `email` (obligatorio, hasta 254, `local@dominio` sin espacios), `displayName` (máx. 100), `password` (máx. 512, opcional: si viene se valida con la política de contraseñas). |
| PATCH     | `displayName`, `status` (`active` \| `disabled`).                                                                                                                             |

```bash
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/users" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"email":"ana@example.com","displayName":"Ana","password":"una-clave-larga-de-ejemplo-9"}'
```

Errores: **409** (email duplicado; desactivarse o borrarse a uno mismo), **422** `PASSWORD_POLICY` con `reasons` (largo, contraseña filtrada si `HIBP_ENABLED`, etc.). Crear el usuario genera credencial y membresía en una transacción. Desactivar o borrar revoca sus sesiones. `restore` lo devuelve `disabled`.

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

| Campo                | Reglas                                                                                                                                                       |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `kind`               | `internal`, `oidc_federation`, `ldap`, `remote_verifier`, `trusted_issuer` (solo al crear).                                                                  |
| `name`               | 1 a 64.                                                                                                                                                      |
| `enabled`            | boolean. En PATCH, `status` (`active` \| `disabled`) equivale; si vienen los dos, manda `status`.                                                            |
| `priority`           | entero 0 a 10000.                                                                                                                                            |
| `config`             | objeto **no secreto**, hasta 8192 bytes serializado. Una clave que parezca secreto (`secret`, `password`, `credential`, `private`, `api_key`...) se rechaza. |
| `secret`             | 1 a 512. Se cifra con GEE-1; nunca se devuelve (`hasSecret`).                                                                                                |
| `rotateSecret`       | PATCH, solo `remote_verifier`: genera una clave compartida nueva y la devuelve **una vez**.                                                                  |
| `federatedMfaPolicy` | `trust_idp_amr` \| `require_local_mfa` (solo significativa en `oidc_federation`).                                                                            |

Claves de `config` por tipo (las que lee el código):

| Tipo                         | Obligatorias                                                                         | Opcionales                                                                                                    |
| ---------------------------- | ------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------- |
| `ldap`                       | `url` (`ldap:` o `ldaps:`), `baseDn`; `secret` si hay `bindDn`                       | `bindDn`, `startTls`, `loginAttribute`, `emailAttribute`, `nameAttribute`, `subjectAttribute`, `claimMapping` |
| `oidc_federation`            | `authorizationEndpoint`, `tokenEndpoint`, `issuer`, `clientId`, y `jwksUri` o `jwks` | `scope`, `tokenAuthMethod`, `emailClaim`, `nameClaim`, `allowedAlgs`, `trustUnverifiedEmail`, `claimMapping`  |
| `remote_verifier`            | `url` (https)                                                                        | `trustEmail`, `claimMapping`; el `secret` es la clave GRS-1 compartida (se genera si no se envía)             |
| `internal`, `trusted_issuer` | sin validación de `config`                                                           |                                                                                                               |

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

`SiteView`: `{ id, name, siteKey, allowedHosts, status, config, hasGatewaySecret, secretGraceUntil, siteKeyGraceUntil, createdAt, deletedAt }`. `siteKey` empieza con `gck_`; la secreta con `gcs`.

| Campo           | Reglas                                                                               |
| --------------- | ------------------------------------------------------------------------------------ |
| `name`          | 1 a 100                                                                              |
| `allowedHosts`  | 1 a 50 patrones de host (253 caracteres); arman también `frame-ancestors`, nunca `*` |
| `config`        | objeto (abajo); se valida y se completa con defaults                                 |
| `gatewaySecret` | 1 a 512; secreta del proveedor externo, cifrada, nunca devuelta (`hasGatewaySecret`) |
| `status`        | PATCH: `active` \| `suspended`                                                       |

`config`:

| Clave             | Valores                                                                                                                            |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `ladder`          | 1 a 8 escalones `{ minScore: 0..100, kind: pow\|arithmetic\|riddle\|slider\|gateway }`; el primero en `minScore: 0`, sin repetidos |
| `powBits`         | `{ min, max }` entre 1 y 24, `max >= min`                                                                                          |
| `riddles`         | banco de adivinanzas con prompts por idioma; las respuestas se guardan con HMAC                                                    |
| `enforcedActions` | acciones `^[a-z][a-z0-9_-]{0,31}$` que exigen captcha                                                                              |
| `bindIp`          | boolean                                                                                                                            |
| `slider`          | `{ tolerancePx: 1..50, trackWidth: 120..600 }`                                                                                     |
| `minSolveMs`      | por tipo (`pow`, `arithmetic`, `riddle`, `slider`): 0 a 60000                                                                      |
| `scoring`         | `{ perFailure: 1..100 }`                                                                                                           |
| `defaultLocale`   | dos letras minúsculas                                                                                                              |
| `gateway`         | `{ provider: turnstile\|hcaptcha\|recaptcha, siteKey, failover: boolean }`; el escalón `gateway` lo exige                          |

```bash
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/captcha-sites" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"formulario-contacto","allowedHosts":["www.example.com"],
       "config":{"enforcedActions":["contact"],"ladder":[{"minScore":0,"kind":"pow"},{"minScore":50,"kind":"slider"}]}}'
```

La respuesta (201) es el `SiteView` más `"secret": "gcs..."` (una sola vez). `POST .../rotate-secret` (200) devuelve lo mismo con secreta nueva y deja la anterior válida durante `secretGraceUntil`; `POST .../rotate-sitekey` (200) devuelve el `SiteView` con la nueva `siteKey` y la anterior vigente hasta `siteKeyGraceUntil`. `GET .../metrics?hours=24` (1 a 720) devuelve buckets por hora `[{ bucket, issued, solved, failed, redeemed }]`. Config inválida: **422** con la lista de problemas (`ladder: escalones inválidos (el primero en 0)`, etc.). Uso desde el cliente: [4a. API pública](04a-api-publica.md) y [5. Flujos](05-flujos.md), captcha.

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

| Ámbito     | Escritura                                  | Lectura                                                                                           | Permiso                             |
| ---------- | ------------------------------------------ | ------------------------------------------------------------------------------------------------- | ----------------------------------- |
| Tenant     | `PUT /v1/admin/tenants/:tenantId/branding` | `GET /v1/admin/tenants/:tenantId/branding` (documento) y pública `GET /v1/tenants/:slug/branding` | `branding:update` / `branding:read` |
| Plataforma | `PUT /v1/admin/platform/branding`          | pública `GET /v1/platform/branding`                                                               | `platform-settings:update`          |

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

Todas exigen **step-up**; aprobar `master-key.rotate` o `master-key.retire` exige además step-up reciente en quien aprueba.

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
| `lang`        | `es` \| `en` (idioma de `name` y `description`)                                                  |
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

Doble control para: crear tenants, asignar roles `privileged`, conceder permisos directos, crear o cambiar proveedores de notificación, rotar y retirar master keys. Se activa con `MAKER_CHECKER_ENABLED` (global) o `settings.makerChecker.enabled` del tenant (el del tenant tiene precedencia). Rotar y retirar master keys **siempre** pasan por aquí. Los pedidos vencen a los `MAKER_CHECKER_TTL_SECONDS` (default 86400).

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

## 15. Borrado lógico, activar y restaurar

| Entidad                      | Borrar (`DELETE`)        | Activar / inactivar                        | Restaurar                              |
| ---------------------------- | ------------------------ | ------------------------------------------ | -------------------------------------- |
| Tenant                       | lógico                   | `PATCH status` (`active`/`suspended`)      | `POST /tenants/:deletedTenant/restore` |
| Usuario                      | lógico, revoca sesiones  | `PATCH status` (`active`/`disabled`)       | `POST .../restore` (queda `disabled`)  |
| Rol                          | lógico                   | `PATCH status` (`active`/`disabled`)       | `POST .../restore` (sin asignaciones)  |
| Permiso                      | lógico, 409 si asignado  | `PATCH status` (`active`/`disabled`)       | no                                     |
| Fuente de identidad y reglas | lógico                   | `enabled` o `status` (`active`/`disabled`) | no                                     |
| Perfil de cliente            | lógico                   | `enabled` o `status`                       | no                                     |
| Consumer, source M2M         | lógico                   | `PATCH status` (`active`/`suspended`)      | `POST .../restore` (queda `suspended`) |
| API client                   | lógico                   | `POST .../status`                          | `POST .../restore` (queda `suspended`) |
| Sitio de captcha             | lógico                   | `PATCH status` (`active`/`suspended`)      | `POST .../restore` (queda `suspended`) |
| Proveedor de notificación    | lógico, descarta secreto | `PATCH .../status`                         | no                                     |

Los índices únicos son parciales (`WHERE deleted_at IS NULL`), así que un nombre borrado se puede reutilizar. Las tablas de vínculo (`role_permission`, `user_role`, membresías) se borran físicamente, pero el trigger de auditoría de datos lo registra (sección 13.2).

## 16. Discrepancias respecto del plan

- No hay endpoints de administración para clientes OAuth, emisores de confianza, webhooks ni claves de firma (sección 2.3); el WORKPLAN los menciona como capacidades, pero hoy se gestionan por seed o base de datos.
- El catálogo de permisos incluye `clients:*`, `signing-keys:*` y `sessions:*` sin rutas que los exijan.
- La lectura del branding de plataforma para administración es la pública `GET /v1/platform/branding`; no existe un `GET /v1/admin/platform/branding`.
