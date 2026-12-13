# ASVS-MAPPING — OWASP ASVS 5.0, nivel 2

Mapa de los requisitos de ASVS 5.0 (L2) que aplican a guardian contra el **archivo** que los implementa y el **test** que los prueba. Se organiza por capítulo y por tema de requisito (no se copia la numeración fina de cada ítem para no dar una precisión que el documento no verifica). Las rutas son relativas a la raíz del repo.

Convenciones:

- **Cumple**: hay implementación y al menos un test.
- **N/A**: no aplica, con el motivo.
- **Pendiente / decisión**: abierto, ver el final del documento.
- `AS` = `node/apps/auth-server`, `LU` = `node/apps/login-ui`, `AC` = `node/apps/admin-console`, `CORE` = `node/packages/core`, `E2E` = `node/e2e/tests`.

## V1 Codificación y sanitización

| Requisito                                         | Estado | Implementación                                                                                      | Test                                                                                  |
| ------------------------------------------------- | ------ | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| Salida contextual (sin HTML inyectado en las UIs) | Cumple | React escapa por defecto; sin `dangerouslySetInnerHTML` ni `innerHTML` en `LU` y `AC`               | `LU/src/static-guards.test.ts`, `AC/src/static-guards.test.ts`                        |
| Sin evaluación dinámica de código                 | Cumple | Sin `eval` ni `new Function` en las UIs; CSP sin `unsafe-eval`                                      | `AC/src/static-guards.test.ts`, `LU/src/csp.test.ts`                                  |
| Inyección LDAP / regex (ReDoS)                    | Cumple | Escape del filtro LDAP; reglas JIT con RE2                                                          | `AS/test/e2e/identity-sources.e2e-spec.ts`, `AS/src/modules/jit/rule-matcher.spec.ts` |
| Inyección SQL                                     | Cumple | Solo Prisma (consultas parametrizadas); sin SQL crudo salvo el trigger de auditoría de la migración | `AS/test/integration/migrations.int-spec.ts`                                          |

## V2 Validación y lógica de negocio

| Requisito                                                       | Estado | Implementación                                                                                                                | Test                                                                             |
| --------------------------------------------------------------- | ------ | ----------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| Validación de entrada con lista blanca                          | Cumple | `ValidationPipe({ whitelist, forbidNonWhitelisted })` en `AS/src/bootstrap/configure-app.ts`; DTO con `class-validator`       | `AS/test/e2e/errors-and-headers.e2e-spec.ts`                                     |
| Límite de tamaño de cuerpo                                      | Cumple | `BODY_LIMIT_BYTES` en `configure-app.ts`                                                                                      | `AS/test/e2e/errors-and-headers.e2e-spec.ts`                                     |
| Límites anti-automatización (rate limit, captcha)               | Cumple | `ThrottlerGuard` global y `STRICT` en login, MFA, reset y `/v1/me` (`AS/src/api/strict-throttle.ts`); captcha propio          | `AS/test/e2e/captcha.e2e-spec.ts`, `AS/src/modules/captcha/risk.service.spec.ts` |
| Operaciones de negocio de un solo uso (códigos, OTP, challenge) | Cumple | `updateMany`/`deleteMany` atómicos; challenge de WebAuthn de un solo uso (`AS/src/modules/mfa/webauthn-challenge.service.ts`) | `AS/test/e2e/me.e2e-spec.ts`, `AS/test/e2e/passkey-login.e2e-spec.ts`            |
| Doble control en cambios sensibles                              | Cumple | Maker-checker (`AS/src/modules/admin/maker-checker.service.ts`); consola en "Aprobaciones"                                    | `AS/test/e2e/admin-maker-checker.e2e-spec.ts`, `AC/src/platform.test.tsx`        |

## V3 Seguridad del front-end web

| Requisito                                                         | Estado | Implementación                                                                                                                                  | Test                                                                                                       |
| ----------------------------------------------------------------- | ------ | ----------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| CSP estricta sin `unsafe-inline` ni `unsafe-eval`                 | Cumple | `LU/csp.ts`, `AC/csp.ts` y `deploy/docker/nginx/security-headers.conf.template` (cabecera armada al arrancar, orígenes validados)               | `LU/src/csp.test.ts`, `AC/src/static-guards.test.ts`, `E2E/login.spec.ts`                                  |
| Cabeceras de seguridad (nosniff, referrer, COOP, frame-ancestors) | Cumple | helmet en `AS/src/bootstrap/configure-app.ts`; nginx en `deploy/docker/nginx/security-headers.conf.template`                                    | `AS/test/e2e/errors-and-headers.e2e-spec.ts`                                                               |
| Sin secretos ni tokens en el almacenamiento del navegador         | Cumple | Sesión BFF por cookies HttpOnly; `eslint` prohíbe `localStorage`/`sessionStorage` en las UIs                                                    | `LU/src/static-guards.test.ts`, `AC/src/static-guards.test.ts`, `E2E/account.spec.ts`, `E2E/admin.spec.ts` |
| Protección CSRF y de origen                                       | Cumple | Double-submit firmado + `Origin`/`Sec-Fetch-Site` (`AS/src/modules/session/csrf.service.ts`, guard `AS/src/modules/authz/permissions.guard.ts`) | `AS/test/e2e/bff-session.e2e-spec.ts`, `CORE/test/bff.test.ts`                                             |
| Clickjacking                                                      | Cumple | `frame-ancestors 'none'` (helmet y nginx); captcha con `frame-ancestors` por sitio                                                              | `AS/test/e2e/captcha.e2e-spec.ts`                                                                          |
| Accesibilidad y foco (no es ASVS, defensa de uso)                 | Cumple | `Layout`, `Alert` con regiones vivas                                                                                                            | `LU/src/App.test.tsx`, `AC/src/app.test.tsx`                                                               |

## V4 API y servicios web

| Requisito                                               | Estado | Implementación                                                                                      | Test                                                                                 |
| ------------------------------------------------------- | ------ | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| Autenticación y autorización explícitas por ruta        | Cumple | Guard global con deny por defecto; `@Public`, `@RequirePermissions`, `@ClientAuth` o `@SelfService` | `AS/test/e2e/route-permissions.e2e-spec.ts` (anti-BFLA, recorre todas las rutas)     |
| CORS por lista blanca, nunca reflejado con credenciales | Cumple | `AS/src/common/http/cors.middleware.ts`, `CORE/src/cookies.ts` (`corsHeaders`)                      | `AS/src/common/http/cors.middleware.spec.ts`                                         |
| Errores genéricos hacia afuera                          | Cumple | `AS/src/common/filters/all-exceptions.filter.ts` (RFC 9457, `traceId`)                              | `AS/src/common/filters/all-exceptions.filter.spec.ts`                                |
| Firma y anti-replay de requests de integradores         | Cumple | GRS-1 (`CORE/src/grs.ts`, `spec/GRS-1.md`)                                                          | `CORE/test/grs.vectors.test.ts`, `AS/test/e2e/grs1-inbound-and-webhooks.e2e-spec.ts` |
| Feed de revocaciones sin buffering ni datos sensibles   | Cumple | `AS/src/api/credentials.controller.ts` (SSE + polling)                                              | `AS/test/integration/sse-two-replicas.int-spec.ts`                                   |

## V5 Manejo de archivos

| Requisito                                     | Estado | Motivo                                                                                                                                                  |
| --------------------------------------------- | ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Subida, descarga y almacenamiento de archivos | N/A    | guardian no recibe archivos. El único contenido binario es el logo de branding, que es una URL https configurada por el admin (no se sube ni se sirve). |

## V6 Autenticación

| Requisito                                                                                | Estado | Implementación                                                                                           | Test                                                                                          |
| ---------------------------------------------------------------------------------------- | ------ | -------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| Contraseñas: longitud 12-128, sin composición forzada, lista de filtradas                | Cumple | `AS/src/modules/users/password-policy.service.ts`, `common-passwords.ts`; HIBP k-anonymity opcional      | `AS/src/modules/users/password-policy.service.spec.ts`                                        |
| Hash con Argon2id y rehash transparente                                                  | Cumple | `CORE/src/argon.ts`, `CORE/src/password.ts`; `AS/src/modules/identity/internal-identity.source.ts`       | `AS/src/modules/identity/internal-identity.rehash.spec.ts`                                    |
| Sin enumeración de cuentas (señuelo, respuestas idénticas)                               | Cumple | `internal-identity.source.ts` (hash señuelo), `AS/src/modules/users/account.service.ts`                  | `AS/test/e2e/account.e2e-spec.ts`, `AS/src/modules/identity/internal-identity.source.spec.ts` |
| Bloqueo progresivo por cuenta y por IP                                                   | Cumple | `internal-identity.source.ts`, `AS/src/modules/users/login-ip-guard.service.ts`                          | `AS/test/e2e/oauth-authorize.e2e-spec.ts`                                                     |
| Cambio de contraseña con prueba de la actual, step-up y revocación del resto de sesiones | Cumple | `AS/src/modules/users/self-service.service.ts` (`changePassword`)                                        | `AS/test/e2e/me.e2e-spec.ts`, `E2E/account.spec.ts`                                           |
| Recuperación de contraseña de un solo uso, que invalida sesiones                         | Cumple | `AS/src/modules/users/account.service.ts`, `user-token.service.ts`                                       | `AS/test/e2e/account.e2e-spec.ts`                                                             |
| MFA: TOTP, OTP por email/SMS, WebAuthn y códigos de recuperación                         | Cumple | `AS/src/modules/mfa/*`, `AS/src/modules/interaction/mfa-flow.service.ts`                                 | `AS/test/e2e/mfa.e2e-spec.ts`, `AS/src/modules/mfa/totp.service.spec.ts`                      |
| Resistencia al phishing (passkeys, `acr` 3)                                              | Cumple | `AS/src/modules/mfa/webauthn.service.ts` (verificación de usuario obligatoria, contador que solo avanza) | `AS/test/e2e/mfa.e2e-spec.ts`, `E2E/passkey.spec.ts`                                          |
| Passkey como primer factor, habilitable por tenant                                       | Cumple | `AS/src/modules/interaction/passkey-login.service.ts`, `AS/src/modules/tenants/auth-settings.ts`         | `AS/test/e2e/passkey-login.e2e-spec.ts`, `E2E/passkey.spec.ts`                                |
| MFA en login federado por política de la fuente                                          | Cumple | `AS/src/modules/mfa/federated-mfa.ts`, `AS/src/modules/federation/federation.service.ts`                 | `AS/src/modules/mfa/federated-mfa.spec.ts`, `AS/test/e2e/identity-sources.e2e-spec.ts`        |
| Enrolar y quitar factores exige reautenticación y MFA previo                             | Cumple | `self-service.service.ts` (`requireReauth`), `AS/src/common/auth/step-up.ts`                             | `AS/test/e2e/me.e2e-spec.ts`, `AS/src/common/auth/step-up.spec.ts`                            |
| Secretos de factores cifrados en reposo                                                  | Cumple | GEE-1 (`CORE/src/gee.ts`, `AS/src/modules/mfa/secret-box.service.ts`)                                    | `CORE/test/gee.vectors.test.ts`                                                               |

## V7 Gestión de sesiones

| Requisito                                                       | Estado | Implementación                                                                | Test                                                         |
| --------------------------------------------------------------- | ------ | ----------------------------------------------------------------------------- | ------------------------------------------------------------ |
| Cookies `__Host-`/`__Secure-`, `HttpOnly`, `Secure`, `SameSite` | Cumple | `CORE/src/cookies.ts`, `AS/src/modules/session/session-cookies.service.ts`    | `E2E/account.spec.ts`, `AS/test/e2e/bff-session.e2e-spec.ts` |
| Ciclo de vida: TTL absoluto, revocación en cascada              | Cumple | `AS/src/modules/session/session.service.ts`                                   | `AS/test/e2e/sso.e2e-spec.ts`                                |
| El usuario ve y revoca sus sesiones; cerrar las demás           | Cumple | `AS/src/modules/users/self-service.service.ts`, `AS/src/api/me.controller.ts` | `AS/test/e2e/me.e2e-spec.ts`, `E2E/account.spec.ts`          |
| Logout que invalida la sesión en el servidor                    | Cumple | `AS/src/modules/oauth/logout.service.ts`                                      | `AS/test/e2e/oauth-advanced.e2e-spec.ts`                     |
| Refresh token rotado con detección atómica de reuso             | Cumple | `AS/src/modules/grants/refresh-token.grant.ts`                                | `AS/test/e2e/oauth-token.e2e-spec.ts`                        |
| El `state` y el verificador PKCE del BFF no pasan por JS        | Cumple | `AS/src/modules/session/bff-login.service.ts` (cookie HttpOnly de 10 minutos) | `AS/test/e2e/bff-session.e2e-spec.ts`                        |

## V8 Autorización

| Requisito                                                               | Estado | Implementación                                                                                  | Test                                                              |
| ----------------------------------------------------------------------- | ------ | ----------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| Permiso obligatorio por ruta (anti-BFLA)                                | Cumple | `AS/src/modules/authz/permissions.guard.ts`                                                     | `AS/test/e2e/route-permissions.e2e-spec.ts`                       |
| Aislamiento por tenant; "no existe" = "no es tuyo" (anti-BOLA)          | Cumple | Guard (membresía) y servicios acotados por `tenantId`                                           | `AS/test/e2e/admin-api.e2e-spec.ts`, `AS/test/e2e/me.e2e-spec.ts` |
| Autoservicio acotado al sujeto del token                                | Cumple | `@SelfService()` sin parámetros de usuario en la ruta; audiencia propia                         | `AS/test/e2e/route-permissions.e2e-spec.ts` (bloque autoservicio) |
| RBAC con comodín y vencimiento; ABAC (`tenantId`, `ownerId`, `ipRange`) | Cumple | `AS/src/modules/authz/authorization.service.ts`, `permission-matcher.ts`, `policy-evaluator.ts` | `AS/src/modules/authz/*.spec.ts`                                  |
| Anti-escalada de privilegios, roles privilegiados con maker-checker     | Cumple | `AS/src/modules/admin/admin-roles.service.ts`                                                   | `AS/test/e2e/admin-maker-checker.e2e-spec.ts`                     |
| Operaciones de plataforma separadas de las del tenant                   | Cumple | `PLATFORM_PERMISSIONS` solo para el operador (`AS/src/modules/authz/permission-catalog.ts`)     | `AS/test/e2e/admin-platform.e2e-spec.ts`                          |
| La UI no es la autoridad                                                | Cumple | Los permisos de la consola solo ocultan menús; el servidor decide                               | `AC/src/app.test.tsx`                                             |

## V9 Tokens autocontenidos

| Requisito                                                    | Estado | Implementación                                                                          | Test                                                             |
| ------------------------------------------------------------ | ------ | --------------------------------------------------------------------------------------- | ---------------------------------------------------------------- |
| Firma ES256/RS256/EdDSA, nunca `none` ni simétricos          | Cumple | `CORE/src/jwt.ts`, `CORE/src/access/*`, `AS/src/modules/tokens/token-issuer.service.ts` | `CORE/test/jwt-jose.test.ts`, `CORE/test/tokens.vectors.test.ts` |
| Validación de `iss`, `aud`, `exp`, `nbf`, `typ` y `kid`      | Cumple | `AS/src/modules/tokens/access-token-verifier.service.ts`                                | `AS/test/e2e/oauth-token.e2e-spec.ts`                            |
| Audiencias separadas (administración, autoservicio, cliente) | Cumple | `adminApi`, `selfApi`, `clientApi` en `AS/src/core/config/env.schema.ts`                | `AS/test/e2e/route-permissions.e2e-spec.ts`                      |
| Rotación de claves de firma sin ventana de fallo             | Cumple | `AS/src/modules/signing-keys/signing-keys.service.ts`                                   | `AS/src/modules/signing-keys/signing-keys.service.spec.ts`       |
| Revocación de tokens y sesiones                              | Cumple | `AS/src/modules/oauth/revocation.service.ts`, `session.service.ts`                      | `AS/test/e2e/oauth-advanced.e2e-spec.ts`                         |

## V10 OAuth y OIDC

| Requisito                                                                 | Estado | Implementación                                                                       | Test                                                       |
| ------------------------------------------------------------------------- | ------ | ------------------------------------------------------------------------------------ | ---------------------------------------------------------- |
| Authorization code con PKCE S256 obligatorio; sin implicit ni password    | Cumple | `AS/src/modules/grants/authorization-code.grant.ts`, `token-endpoint.service.ts`     | `AS/test/e2e/oauth-token.e2e-spec.ts`                      |
| `redirect_uri` exacto, `state`, `nonce`, `iss` en la respuesta            | Cumple | `AS/src/modules/interaction/authorize-request.service.ts`                            | `AS/test/e2e/oauth-authorize.e2e-spec.ts`                  |
| Consentimiento por cliente y scopes                                       | Cumple | `AS/src/modules/interaction/interaction.service.ts`                                  | `AS/test/e2e/oauth-authorize.e2e-spec.ts`                  |
| Step-up `insufficient_user_authentication` (RFC 9470)                     | Cumple | `AS/src/common/auth/step-up.ts`, guard de permisos                                   | `AS/test/e2e/admin-api.e2e-spec.ts`, `E2E/account.spec.ts` |
| DPoP, PAR, mTLS, `private_key_jwt`                                        | Cumple | `AS/src/modules/tokens/dpop.service.ts`, `AS/src/modules/interaction/par.service.ts` | `AS/test/e2e/oauth-advanced.e2e-spec.ts`                   |
| El BFF canjea el código en el servidor; el SPA no ve código ni tokens     | Cumple | `AS/src/api/bff.controller.ts`                                                       | `AS/test/e2e/bff-session.e2e-spec.ts`, `E2E/admin.spec.ts` |
| Federación: `state`, `nonce`, PKCE, algoritmos permitidos, error genérico | Cumple | `AS/src/modules/federation/federation.service.ts`                                    | `AS/test/e2e/identity-sources.e2e-spec.ts`                 |

## V11 Criptografía

| Requisito                                                     | Estado | Implementación                                                                           | Test                                                      |
| ------------------------------------------------------------- | ------ | ---------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| Solo primitivas estándar; derivación con contexto             | Cumple | GKD-1 (`CORE/src/gkd.ts`, `spec/GKD-1.md`); HKDF/HMAC/AES-GCM/ECDSA/Ed25519/Argon2id     | `CORE/test/gkd.vectors.test.ts`                           |
| Cifrado en reposo con AAD (contexto y registro)               | Cumple | GEE-1 (`CORE/src/gee.ts`)                                                                | `CORE/test/gee.vectors.test.ts`                           |
| Gestión de claves: versiones, KCV, ceremonia, split knowledge | Cumple | `CORE/src/masterkey.ts`, `CORE/src/ceremony.ts`, `CORE/src/sss.ts`, `docs/OPERATIONS.md` | `CORE/test/sss.vectors.test.ts`, `CORE/test/keys.test.ts` |
| Comparaciones en tiempo constante, CSPRNG                     | Cumple | `timingSafeEqual` en `CORE` y `AS/src/modules/session/bff-login.service.ts`              | `CORE/test/properties.test.ts`                            |
| Agilidad y perfiles post-cuánticos                            | Cumple | `CORE/src/pq-profiles.ts`, `spec/PQ-PROFILES.md`                                         | `CORE/test/pq.vectors.test.ts`                            |
| Paridad Node y Java byte a byte                               | Cumple | Vectores compartidos en `spec/vectors`                                                   | `.github/workflows/ci-spec.yml`, tests de vectores        |

## V12 Comunicación segura

| Requisito                                            | Estado | Implementación                                                                                                                                        | Test                                                                                          |
| ---------------------------------------------------- | ------ | ----------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| TLS y HSTS en producción                             | Cumple | HSTS en `configure-app.ts`; TLS lo termina el ingress (`deploy/k8s/base/ingress.example.yaml`); URLs https exigidas en producción por `env.schema.ts` | `AS/src/core/config/env.schema.spec.ts`                                                       |
| Salida a red solo hacia hosts permitidos (anti-SSRF) | Cumple | `AS/src/modules/outbound/outbound.service.ts` (allowlist, timeout, tope de respuesta, circuit breaker)                                                | `AS/src/modules/outbound/circuit-breaker.spec.ts`, `AS/test/e2e/identity-sources.e2e-spec.ts` |
| Aislamiento de red del despliegue                    | Cumple | NetworkPolicy default-deny en `deploy/k8s/base/networkpolicy.yaml`                                                                                    | `.github/workflows/ci-deploy.yml`                                                             |

## V13 Configuración

| Requisito                                                      | Estado | Implementación                                                                         | Test                                          |
| -------------------------------------------------------------- | ------ | -------------------------------------------------------------------------------------- | --------------------------------------------- |
| Fallo cerrado ante configuración ausente o inválida            | Cumple | `AS/src/core/config/env.schema.ts` (arranque falla con la lista de problemas)          | `AS/src/core/config/env.schema.spec.ts`       |
| Sin secretos en el repo ni en la imagen                        | Cumple | `.env.example` con placeholders; gitleaks con regla GAK-1                              | `.github/workflows/security.yml`              |
| Kill-switches visibles                                         | Cumple | Warning al arrancar (`startup-warnings.ts`)                                            | `AS/src/core/config/startup-warnings.spec.ts` |
| Contenedor endurecido (no-root, solo lectura, sin capacidades) | Cumple | `deploy/docker/*.Dockerfile`, `docker-compose.yml`, `deploy/k8s/base/auth-server.yaml` | `.github/workflows/ci-deploy.yml`             |
| Dependencias y cadena de suministro                            | Cumple | Dependabot, `pnpm audit`, Trivy, SBOM y firma en `release.yml`                         | `.github/workflows/security.yml`              |

## V14 Protección de datos

| Requisito                                          | Estado | Implementación                                                                                         | Test                                                          |
| -------------------------------------------------- | ------ | ------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------- |
| Datos sensibles cifrados o con hash con clave      | Cumple | Secretos de client y API keys: HMAC con clave; TOTP, fuentes y proveedores: GEE-1                      | `AS/test/e2e/api-client-lifecycle.e2e-spec.ts`                |
| Secretos que se muestran una sola vez              | Cumple | Alta y rotación devuelven el secreto solo en esa respuesta; `SecretOnce` en `AC/src/components/ui.tsx` | `AC/src/clients.test.tsx`, `E2E/admin.spec.ts`                |
| Minimización de PII (enmascarado en ledger y logs) | Cumple | `AS/src/modules/notifications/recipient.ts`, logger JSON sin PII                                       | `AS/src/common/logging/json-logger.spec.ts`                   |
| Sin material de clave hacia la consola             | Cumple | Master keys: solo versión, estado y KCV (`AS/src/modules/admin/admin-platform.service.ts`)             | `AS/test/e2e/admin-platform.e2e-spec.ts`, `E2E/admin.spec.ts` |
| Respuestas con `Cache-Control: no-store`           | Cumple | `configure-app.ts`                                                                                     | `AS/test/e2e/errors-and-headers.e2e-spec.ts`                  |

## V15 Código seguro y arquitectura

| Requisito                                     | Estado | Implementación                                                 | Test                             |
| --------------------------------------------- | ------ | -------------------------------------------------------------- | -------------------------------- |
| TypeScript estricto, sin `any`; lint de tipos | Cumple | `node/eslint.config.mjs` (`strictTypeChecked`)                 | `pnpm lint` en `ci-node.yml`     |
| Capas y fronteras entre paquetes              | Cumple | Reglas `no-restricted-imports` (api → modules → core)          | `pnpm lint`                      |
| Cobertura con umbral                          | Cumple | `vitest.config` de cada paquete (ver `docs/SECURITY-MODEL.md`) | `pnpm test` en `ci-node.yml`     |
| Análisis estático y de dependencias           | Cumple | CodeQL, Semgrep, OWASP Dependency-Check                        | `.github/workflows/security.yml` |

## V16 Registro de eventos y manejo de errores

| Requisito                                                                 | Estado | Implementación                                                                                   | Test                                                                                  |
| ------------------------------------------------------------------------- | ------ | ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------- |
| Auditoría de eventos de seguridad, append-only y encadenada               | Cumple | `AS/src/modules/audit/audit.service.ts`, trigger en `…_audit_append_only`, `spec/AUDIT-CHAIN.md` | `AS/src/modules/audit/audit.service.spec.ts`, `CORE/test/audit-chain.vectors.test.ts` |
| Verificación de la cadena desde la consola, con detección de manipulación | Cumple | `AdminPlatformService.verifyAudit`, `AC/src/pages/AuditPage.tsx`                                 | `AS/test/e2e/admin-platform.e2e-spec.ts`, `E2E/admin.spec.ts`                         |
| Logs estructurados sin secretos ni PII, con `traceId`                     | Cumple | `AS/src/common/logging/json-logger.ts`                                                           | `AS/src/common/logging/json-logger.spec.ts`                                           |
| Errores genéricos al cliente                                              | Cumple | `all-exceptions.filter.ts`                                                                       | `all-exceptions.filter.spec.ts`                                                       |
| Aviso al usuario de cambios de factor, contraseña y logins                | Cumple | Plantillas `factor-changed`, `password-changed`, `login-alert`                                   | `AS/src/modules/notifications/templates.spec.ts`                                      |

## V17 WebRTC

N/A: guardian no usa WebRTC.

## Pendiente / decisión

- La numeración fina de ASVS 5.0 (`v5.0.0-X.Y.Z`) no se copia ítem por ítem: el mapa es por tema. Si una auditoría lo pide, se expande esta tabla sin cambiar el código.
- **Cadena de suministro de la imagen base (V13):** el runtime del auth-server es distroless `cc-debian13` (trixie) fijado por digest; `trivy` en `security.yml` falla ante HIGH/CRITICAL con parche y `.trivyignore` solo admite excepciones con vencimiento.
- **Cuentas federadas sin factor local (V6):** con `trust_idp_amr` se confía en el `amr` declarado por el IdP; es una decisión por fuente y queda auditable, pero depende de que el IdP sea confiable.
- **Cookies compartidas en `localhost` (V7):** en desarrollo, login-ui y admin-console comparten host y por eso la cookie `__Host-gdn_at` del último login pisa a la otra. En producción son orígenes distintos.
