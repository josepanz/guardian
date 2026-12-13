# @josepanz/guardian-auth-server

Servidor de autorización OAuth 2.1 / OIDC de guardian (NestJS, Prisma, PostgreSQL; Redis opcional). Emite tokens firmados para cualquier fuente de usuarios: la propia base, un IdP OIDC, LDAP, un verificador remoto del integrador o tokens de terceros por token exchange. Es una aplicación (`private`), no una librería publicada: se despliega como imagen (ver [`deploy/`](../../../deploy/docker/auth-server.Dockerfile) y [`docs/OPERATIONS.md`](../../../docs/OPERATIONS.md)).

## Capacidades

- Grants: `authorization_code` con PKCE S256 (PAR, DPoP y `private_key_jwt`), `client_credentials`, `refresh_token` con rotación y detección de reuso (revoca la familia), token exchange y `jwt-bearer`. `implicit` y `password` están prohibidos.
- BFF por cookies para las UIs propias (`__Host-gdn_bff`, `__Host-gdn_at`, `__Secure-gdn_rt`).
- Credenciales de API Clients: API keys GAK-1 rotativas, Basic, firma GRS-1 y verificación remota (`/v1/credentials/*`).
- MFA (TOTP, OTP por email o SMS, WebAuthn y passkeys, códigos de recuperación), federación y captcha propio (GCT-1).
- Administración multi-tenant con roles, permisos, doble control (maker-checker) y auditoría con hash encadenado.

## Correr

Con Docker (perfiles `core` y `full`): ver el [README raíz](../../../README.md#puesta-en-marcha-para-desarrollo).

Sin Docker, desde `node/` y con un PostgreSQL propio:

```bash
cp apps/auth-server/.env.template apps/auth-server/.env   # completar GUARDIAN_DATABASE_URL, ISSUER_URL y la master key
pnpm install
pnpm --filter @josepanz/guardian-auth-server build
pnpm --filter @josepanz/guardian-auth-server exec prisma migrate deploy
node apps/auth-server/dist/main.js
```

Comandos del paquete:

| Comando                                                         | Qué hace                                           |
| --------------------------------------------------------------- | -------------------------------------------------- |
| `pnpm --filter @josepanz/guardian-auth-server build`            | Compila a `dist/`                                  |
| `pnpm --filter @josepanz/guardian-auth-server test`             | Tests unitarios con cobertura (umbral 80/70/80/80) |
| `pnpm --filter @josepanz/guardian-auth-server test:integration` | Integración contra Postgres y Redis reales         |
| `pnpm --filter @josepanz/guardian-auth-server prisma:validate`  | Valida el esquema Prisma                           |
| `pnpm --filter @josepanz/guardian-auth-server db:seed`          | Datos demo (ver Seed)                              |
| `node dist/cli/maintenance.js purge`                            | Purga de filas vencidas (pensado para CronJob)     |
| `node dist/cli/maintenance.js master-keys-sync`                 | Refleja en la base los estados de master key       |

## Migraciones

Están en [`prisma/migrations/`](prisma/migrations) y se aplican con `prisma migrate deploy` (en compose y Kubernetes lo hace el job `migrate`; **nunca en el arranque del server**). Usá la conexión directa a la base, no un pooler. La migración `audit_append_only` vuelve inmutable la tabla de auditoría.

## Seed

`prisma db seed` es idempotente (upsert en una transacción) y crea el tenant `demo`, un administrador, roles y permisos, clientes de ejemplo (`demo-spa`, `demo-m2m`, `demo-integrator`) y los clientes BFF `guardian-console` y `guardian-account`. Variables: `SEED_ADMIN_EMAIL` y `SEED_ADMIN_PASSWORD` (en producción es obligatoria: 12 a 128 caracteres).

## Variables de entorno

La plantilla completa y comentada es [`.env.template`](.env.template) y la validación (Joi) está en [`src/core/config/env.schema.ts`](src/core/config/env.schema.ts): una variable inválida falla el arranque. Las principales:

| Grupo                | Variables                                                                                                                                                                                                                                |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Proceso              | `NODE_ENV`, `LOG_LEVEL`, `HOST`, `PORT`, `ISSUER_URL` (https en producción)                                                                                                                                                              |
| Datos                | `GUARDIAN_DATABASE_URL` (obligatoria), `GUARDIAN_REDIS_URL` (opcional; sin ella el rate limit es por pod)                                                                                                                                |
| HTTP                 | `BODY_LIMIT_BYTES`, `TRUSTED_PROXIES`, `CORS_ALLOWED_ORIGINS`, `THROTTLE_TTL_SECONDS`, `THROTTLE_LIMIT`                                                                                                                                  |
| Master key (GKD-1)   | `MASTER_KEY_PROVIDER` (`env`, `file`, `pkcs11`, `db`), `MASTER_KEY_FILES`, `GUARDIAN_ROOT_V1`, `GUARDIAN_ROOT_STATES`; con `db`: `GUARDIAN_KEK_FILES`, `GUARDIAN_KEK_V<n>`, `GUARDIAN_MASTER_KEY_BOOTSTRAP`, `MASTER_KEY_RELOAD_SECONDS` |
| Firma de tokens      | `SIGNING_ALG` (`ES256` o `RS256`), `SIGNING_KEY_ROTATION_DAYS`, `ACCESS_TOKEN_MAX_TTL_SECONDS`, `JWKS_CACHE_SECONDS`                                                                                                                     |
| OAuth y UIs          | `LOGIN_UI_URL`, `ADMIN_CONSOLE_URL`, `INTERACTION_TTL_SECONDS`, `AUTH_CODE_TTL_SECONDS`, `COOKIE_SAME_SITE`                                                                                                                              |
| Cuentas y políticas  | `LOGIN_MAX_FAILED_ATTEMPTS`, `PASSWORD_MAX_AGE_DAYS`, `HIBP_ENABLED`, `SSO_ENABLED`, `MAKER_CHECKER_ENABLED`                                                                                                                             |
| Salida               | `OUTBOUND_ALLOWED_HOSTS`, `OUTBOUND_TIMEOUT_MS`, `OUTBOUND_MAX_RESPONSE_BYTES`                                                                                                                                                           |
| API Clients          | `CLIENT_API_AUDIENCE`, `ADMIN_API_AUDIENCE`, `SELF_API_AUDIENCE`, `API_KEY_PREFIX`, `API_KEY_ENV`, `GRS_SKEW_SECONDS`                                                                                                                    |
| MFA y notificaciones | `MFA_DEFAULT_MODE`, `WEBAUTHN_RP_ID`, `WEBAUTHN_ORIGINS`, `NOTIFY_SMS_PROVIDERS`, `NOTIFY_EMAIL_PROVIDERS`, proveedores (Twilio, Infobip, SNS, SMTP, SES, SendGrid)                                                                      |
| Captcha              | `CAPTCHA_TOKEN_TTL_SECONDS`, `CAPTCHA_CHALLENGE_TTL_SECONDS`, límites `CAPTCHA_*_RATE_LIMIT`                                                                                                                                             |
| Branding             | `GUARDIAN_BRANDING_FONT_ORIGINS` (orígenes https permitidos para la hoja de estilos de la fuente; vacío = ninguna)                                                                                                                       |
| Auditoría de datos   | `GUARDIAN_DATA_AUDIT_RETENTION_DAYS` (365), `GUARDIAN_DATA_AUDIT_ANCHOR_ENABLED`, `GUARDIAN_DATA_AUDIT_ANCHOR_INTERVAL_SECONDS`                                                                                                          |
| Telemetría           | `OTEL_ENABLED`, `OTEL_SERVICE_NAME`, `OTEL_EXPORTER_OTLP_ENDPOINT`                                                                                                                                                                       |

Los secretos nunca se commitean: en Kubernetes vienen de un gestor externo (ver [`docs/OPERATIONS.md`](../../../docs/OPERATIONS.md)).

## Endpoints principales

| Grupo              | Rutas                                                                                                                                                                                                                                                           |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Descubrimiento     | `GET /.well-known/openid-configuration`, `GET /.well-known/oauth-authorization-server`, `GET /.well-known/jwks.json`                                                                                                                                            |
| OAuth 2.1          | `GET /oauth2/authorize`, `POST /oauth2/token`, `POST /oauth2/introspect`, `POST /oauth2/revoke`, `POST /oauth2/par`, `GET` y `POST /oauth2/logout`, `GET` y `POST /userinfo`                                                                                    |
| Interacciones (UI) | `/v1/interactions/:id` (login, passkey, federación, consentimiento) y `/v1/interactions/:id/mfa/*`                                                                                                                                                              |
| BFF y sesión       | `GET /v1/bff/login`, `GET /v1/bff/callback`, `GET /v1/session/csrf`                                                                                                                                                                                             |
| Registro y cuenta  | `/v1/tenants/:slug/{register,verify-email,password-reset/*}`, `GET /v1/tenants/:slug/branding`, `/v1/me/*` (factores, sesiones, contraseña), `GET /v1/platform/branding` (público)                                                                              |
| Federación         | `GET /v1/federation/callback`                                                                                                                                                                                                                                   |
| API Clients        | `GET /v1/client/whoami`, `POST /v1/credentials/verify`, `GET /v1/credentials/status`, `GET /v1/credentials/revocations` y `/revocations/stream` (SSE)                                                                                                           |
| Captcha            | `/captcha/v1/{issue,solve,redeem,siteverify}`, `GET /captcha/v1/api.js`, `GET /captcha/v1/frame`, `GET /v1/tenants/:slug/captcha`                                                                                                                               |
| Administración     | `/v1/admin/*`: tenants, users, roles, memberships, permissions, api-clients, consumers, sources, identity-sources, client-profiles, captcha-sites, login-policy, branding, master-keys, notification-providers, notifications, audit, data-audit, maker-checker |
| Salud              | `GET /health/live`, `GET /health/ready`                                                                                                                                                                                                                         |

**Borrado lógico y estado.** En administración, `DELETE` de roles, permisos, fuentes de identidad (y sus reglas), perfiles de cliente, usuarios y API clients marca `status`/`deleted_at` en vez de borrar; los nombres se reutilizan (únicos parciales). Los listados excluyen lo borrado salvo `?includeDeleted=true` (exige `audit:read`). `PATCH` con `status` (`active` | `disabled`) activa e inactiva, y `POST …/:id/restore` restaura usuarios, roles, API clients, consumers, sources M2M, sitios de captcha y tenants (vuelven `suspended`, salvo los tenants, que vuelven `active`; el tenant se restaura con `POST /v1/admin/tenants/:id/restore`, que no se opera por `:tenantId` porque el guard no resuelve tenants borrados). Un permiso asignado no se borra (409). Cada mutación queda en `data_audit_log` con el usuario, el trace id, la IP y el motivo opcional del encabezado `X-Change-Reason`.

**Configuración operativa por API (oleada 14b).** Todo lo que sigue es compatible hacia atrás: lo que sale de variables de entorno sigue rigiendo cuando la base no dice nada.

- **Política de login.** `GET/PUT /v1/admin/tenants/:tenantId/login-policy` (`maxFailedAttempts`, `lockoutSeconds`, `lockoutMaxSeconds`; permisos `login-policy:*`) y `GET/PUT /v1/admin/platform/login-policy` (política por IP; permisos `platform-settings:*`). Mismos rangos que el `env.schema`; fuera de rango o con tope menor que la base, 422 con razones cerradas. El PUT reemplaza el documento y exige step-up. La caché es corta (30 s) y se invalida en cada cambio (compartida por Redis si hay).
- **Proveedores de notificación.** `/v1/admin/notification-providers` (CRUD con borrado lógico, `PATCH :id/status`, `POST :id/test`; permisos de plataforma `notification-providers:*`). La cadena por canal sale de la base por prioridad y, si no hay ninguno activo, de `NOTIFY_*`. Los secretos son de solo escritura: se envuelven en GKB-1 con la master key, la API devuelve `secretConfigured` y nunca el valor, y no entran en `data_audit_log`. Crear o cambiar un secreto pasa por maker-checker si el tenant del operador lo tiene activo (202).
- **Branding.** `GET/PUT /v1/admin/tenants/:tenantId/branding`, `PUT /v1/admin/platform/branding` y los públicos `GET /v1/tenants/:slug/branding` y `GET /v1/platform/branding` (`?screen=<screenId>` agrega los tokens de la pantalla mezclados sobre el global). Tokens, `SCREEN_IDS` y reglas (contraste AA, https, orígenes de fuente) en `src/modules/tenants/branding-schema.ts`. Los textos de notificación del tenant se escapan siempre.
- **Eventos de seguridad.** Cada evento lleva un código del catálogo cerrado `AUDIT_CODES`, un detalle tipado y el trace id, sellados en la cadena (`ac2`, [AUDIT-CHAIN](../../../spec/AUDIT-CHAIN.md) §2.1; los eventos viejos verifican igual). `GET /v1/admin/tenants/:tenantId/audit` filtra por `code`, `actor`, `from`/`to` y `traceId`, devuelve `name` y `description` en `es` o `en` (`?lang=`) y, con `includeData=true` (exige además `data-audit:read`), los cambios de datos de la misma traza.

## Más información

- [Arquitectura](../../../docs/ARCHITECTURE.md), [operación](../../../docs/OPERATIONS.md), [modelo de seguridad](../../../docs/SECURITY-MODEL.md), [mapeo ASVS](../../../docs/ASVS-MAPPING.md) y [modelo de amenazas](../../../docs/THREAT-MODEL.md)
- Especificaciones: [TOKENS](../../../spec/TOKENS.md), [CREDENTIAL-VERIFY](../../../spec/CREDENTIAL-VERIFY.md), [REMOTE-VERIFIER](../../../spec/REMOTE-VERIFIER.md)
- UIs: [login-ui](../login-ui/README.md) y [admin-console](../admin-console/README.md)
- [Guía para asistentes de código](../../../AGENTS.md)
