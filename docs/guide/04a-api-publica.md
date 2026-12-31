# 4a. API pública del auth-server

Este capítulo documenta cada endpoint **no administrativo** del auth-server, tal como lo exponen los controllers de `node/apps/auth-server/src/api`. La API de administración (`/v1/admin/*`) está en [04b-api-administracion.md](04b-api-administracion.md); los diagramas de secuencia de cada flujo, en [05-flujos.md](05-flujos.md); las variables que cambian el comportamiento (TTL, límites, audiencias), en [03-configuracion.md](03-configuracion.md).

En los ejemplos, `https://auth.example.com` es el `ISSUER_URL`. No hay prefijo global: las rutas son exactamente las que figuran abajo.

## 1. Mapa de endpoints por actor

```mermaid
flowchart LR
  RP["Aplicación cliente / BFF"] -->|authorize, token, par, introspect, revoke| OAUTH["/oauth2/*"]
  DEV["Dispositivo sin navegador"] -->|device_authorization, token con device_code| OAUTH
  RP -->|discovery, JWKS| DISC["/.well-known/*"]
  RP -->|userinfo| UI["/userinfo"]
  SPA["SPA con BFF"] -->|login, callback| BFF["/v1/bff/*"]
  SPA -->|csrf| SES["/v1/session/csrf"]
  SPA -->|perfil, factores, sesiones| ME["/v1/me/*"]
  LUI["login-ui"] -->|login, MFA, passkey, consent| INT["/v1/interactions/:id/*"]
  APP["App móvil propia"] -->|login sin navegador| NAT["/v1/native/login/*"]
  LUI -->|código del dispositivo| DVER["/v1/device/verify"]
  LUI -->|registro, reset| ACC["/v1/tenants/:slug/*"]
  LUI -->|branding, política de captcha| PUB["branding y captcha del tenant"]
  IDP["IdP externo"] -->|redirect| FED["/v1/federation/callback"]
  M2M["Consumer M2M / resource server"] -->|whoami, verify, status, revocaciones| CLI["/v1/client, /v1/credentials/*"]
  M2M -->|evaluate email| EMR["/v1/email-rules/evaluate"]
  WID["Widget de captcha / backend del sitio"] -->|issue, solve, redeem, siteverify| CAP["/captcha/v1/*"]
  ORQ["Orquestador"] -->|live, ready| HEALTH["/health/*"]
```

## 2. Tabla resumen

La columna **Auth** usa estos términos:

- **Pública**: `@Public()`. No hay sesión; la protección es la del propio protocolo (cliente, PKCE, `interaction_id`, `state`, secreta del sitio) más rate limit.
- **Cliente OAuth**: autenticación de cliente en el endpoint (`client_secret_basic`, `client_secret_post`, `private_key_jwt` o `gak1_api_key`). Los clientes públicos (`none`) no pueden introspectar.
- **Interacción + CSRF**: `interaction_id` opaco en la ruta, cabecera `X-CSRF-Token` firmada y ligada a ese id, y `Origin`/`Sec-Fetch-Site` válidos.
- **Origin**: solo `Origin`/`Sec-Fetch-Site` válidos (sin CSRF, porque todavía no hay sesión).
- **Self-service**: `@SelfService()`; el guard global autentica al usuario (token de la audiencia propia `SELF_API_AUDIENCE`, o cookie BFF con CSRF + Origin). No lleva permiso RBAC porque actúa siempre sobre el propio usuario.
- **API Client**: `@ClientAuth()` (cualquiera de los modos `basic`, `api_key`, `client_credentials` o `signed` que el cliente tenga habilitados) más el scope indicado.

| Método    | Ruta                                                                | Auth                                               |
| --------- | ------------------------------------------------------------------- | -------------------------------------------------- |
| GET       | `/.well-known/openid-configuration`                                 | Pública                                            |
| GET       | `/.well-known/oauth-authorization-server`                           | Pública                                            |
| GET       | `/.well-known/jwks.json`                                            | Pública                                            |
| GET       | `/oauth2/authorize`                                                 | Pública (PKCE S256)                                |
| GET       | `/oauth2/authorize/resume`                                          | Pública (`interaction_id`)                         |
| POST      | `/oauth2/token`                                                     | Cliente OAuth (o `none` en públicos)               |
| POST      | `/oauth2/introspect`                                                | Cliente OAuth confidencial                         |
| POST      | `/oauth2/revoke`                                                    | Cliente OAuth                                      |
| POST      | `/oauth2/par`                                                       | Cliente OAuth                                      |
| POST      | `/oauth2/device_authorization`                                      | Cliente OAuth (con el grant habilitado)            |
| POST      | `/v1/device/verify`                                                 | Origin                                             |
| GET       | `/oauth2/logout`                                                    | Pública (`id_token_hint`)                          |
| POST      | `/oauth2/logout`                                                    | Cookie BFF + CSRF + Origin                         |
| GET, POST | `/userinfo`                                                         | Access token (Bearer, DPoP o cookie BFF)           |
| GET       | `/v1/interactions/:id`                                              | Pública (`interaction_id`)                         |
| POST      | `/v1/interactions/:id/login`                                        | Interacción + CSRF + captcha si el tenant lo exige |
| POST      | `/v1/interactions/:id/passkey/options`                              | Interacción + CSRF                                 |
| POST      | `/v1/interactions/:id/passkey/verify`                               | Interacción + CSRF                                 |
| POST      | `/v1/interactions/:id/federate`                                     | Interacción + CSRF                                 |
| POST      | `/v1/native/login/start`                                            | Pública (cliente nativo de confianza)              |
| POST      | `/v1/native/login/:flow/password`                                   | `flow_id` + `client_id` + captcha si lo exige      |
| POST      | `/v1/native/login/:flow/mfa`                                        | `flow_id` + `client_id`                            |
| POST      | `/v1/native/login/:flow/terms` y `/terms/decline`                   | `flow_id` + `client_id`                            |
| POST      | `/v1/native/login/:flow/federated`                                  | `flow_id` + `client_id` + `id_token` del IdP       |
| POST      | `/v1/interactions/:id/consent`                                      | Interacción + CSRF                                 |
| GET       | `/v1/interactions/:id/terms`                                        | Pública (`interaction_id`, ya autenticada)         |
| POST      | `/v1/interactions/:id/terms`                                        | Interacción + CSRF                                 |
| POST      | `/v1/interactions/:id/terms/decline`                                | Interacción + CSRF                                 |
| GET       | `/v1/interactions/:id/mfa`                                          | Pública (`interaction_id`)                         |
| POST      | `/v1/interactions/:id/mfa/otp/send`                                 | Interacción + CSRF                                 |
| POST      | `/v1/interactions/:id/mfa/verify`                                   | Interacción + CSRF                                 |
| POST      | `/v1/interactions/:id/mfa/webauthn/options`                         | Interacción + CSRF                                 |
| POST      | `/v1/interactions/:id/mfa/webauthn/verify`                          | Interacción + CSRF                                 |
| POST      | `/v1/interactions/:id/mfa/enroll/totp`                              | Interacción + CSRF                                 |
| POST      | `/v1/interactions/:id/mfa/enroll/totp/confirm`                      | Interacción + CSRF                                 |
| POST      | `/v1/interactions/:id/mfa/enroll/otp`                               | Interacción + CSRF                                 |
| POST      | `/v1/interactions/:id/mfa/enroll/otp/confirm`                       | Interacción + CSRF                                 |
| POST      | `/v1/interactions/:id/mfa/enroll/webauthn/options`                  | Interacción + CSRF                                 |
| POST      | `/v1/interactions/:id/mfa/enroll/webauthn/verify`                   | Interacción + CSRF                                 |
| GET       | `/v1/federation/start`                                              | Pública (`interaction_id` opaco; fija la cookie)   |
| GET       | `/v1/federation/callback`                                           | Pública (`state` + cookie de binding)              |
| POST      | `/v1/federation/apple/notifications/:source`                        | Pública (JWS firmado por Apple)                    |
| GET       | `/v1/tenants/:slug/legal`                                           | Pública (solo con el registro habilitado)          |
| POST      | `/v1/tenants/:slug/register`                                        | Origin + captcha si el tenant lo exige             |
| POST      | `/v1/tenants/:slug/verify-email`                                    | Origin                                             |
| POST      | `/v1/tenants/:slug/password-reset/request`                          | Origin + captcha si el tenant lo exige             |
| POST      | `/v1/tenants/:slug/password-reset/confirm`                          | Origin                                             |
| GET       | `/v1/bff/login`                                                     | Pública                                            |
| GET       | `/v1/bff/callback`                                                  | Pública (cookie `__Host-gdn_bff` + `state`)        |
| GET       | `/v1/session/csrf`                                                  | Cookie de acceso BFF                               |
| GET       | `/v1/me`                                                            | Self-service                                       |
| GET       | `/v1/me/legal`                                                      | Self-service                                       |
| PATCH     | `/v1/me`                                                            | Self-service                                       |
| POST      | `/v1/me/factors/totp`, `/v1/me/factors/totp/confirm`                | Self-service                                       |
| POST      | `/v1/me/factors/otp`, `/v1/me/factors/otp/confirm`                  | Self-service                                       |
| POST      | `/v1/me/factors/webauthn/options`, `/v1/me/factors/webauthn/verify` | Self-service                                       |
| DELETE    | `/v1/me/factors/:factorId`                                          | Self-service                                       |
| POST      | `/v1/me/recovery-codes`                                             | Self-service                                       |
| GET       | `/v1/me/sessions`                                                   | Self-service                                       |
| POST      | `/v1/me/sessions/revoke-others`                                     | Self-service                                       |
| DELETE    | `/v1/me/sessions/:sessionId`                                        | Self-service                                       |
| POST      | `/v1/me/password`                                                   | Self-service                                       |
| GET       | `/v1/client/whoami`                                                 | API Client                                         |
| POST      | `/v1/credentials/verify`                                            | API Client, scope `credentials:verify`             |
| POST      | `/v1/email-rules/evaluate`                                          | API Client, scope `email-rules:evaluate`           |
| GET       | `/v1/credentials/status`                                            | API Client, scope `credentials:read`               |
| GET       | `/v1/credentials/revocations`                                       | API Client, scope `credentials:read`               |
| GET       | `/v1/credentials/revocations/stream`                                | API Client, scope `credentials:read`               |
| POST      | `/captcha/v1/issue`                                                 | Pública (sitekey + host)                           |
| POST      | `/captcha/v1/solve`                                                 | Pública (sitekey)                                  |
| POST      | `/captcha/v1/redeem`                                                | Pública (sitekey)                                  |
| POST      | `/captcha/v1/siteverify`                                            | Secreta del sitio en el cuerpo                     |
| GET       | `/captcha/v1/api.js`                                                | Pública                                            |
| GET       | `/captcha/v1/frame`                                                 | Pública (sitekey + origen permitido)               |
| GET       | `/v1/tenants/:slug/captcha`                                         | Pública                                            |
| GET       | `/v1/tenants/:slug/branding`                                        | Pública                                            |
| GET       | `/v1/platform/branding`                                             | Pública                                            |
| POST      | `/v1/native/attestation/challenge`                                  | Pública (cliente con el grant de atestación)       |
| GET       | `/health/live`, `/health/ready`                                     | Pública, sin rate limit                            |

> **Nota.** `/oauth2/device_authorization` (device authorization grant, RFC 8628) **está implementado**: lo atiende el controller OAuth, el discovery lo anuncia en `device_authorization_endpoint` y en `grant_types_supported`, y cada cliente lo habilita en sus `grantTypes` (ver [POST /oauth2/device_authorization](#post-oauth2device_authorization) y [POST /v1/device/verify](#post-v1deviceverify)). Los grants que atiende `/oauth2/token` son `authorization_code`, `client_credentials`, `refresh_token`, `urn:ietf:params:oauth:grant-type:token-exchange`, `urn:ietf:params:oauth:grant-type:jwt-bearer`, `urn:ietf:params:oauth:grant-type:device_code` y `urn:guardian:grant-type:app-attestation`. `implicit` y `password` se rechazan siempre.

## 3. Convenciones comunes

### 3.1 Formato de errores

Un filtro global convierte toda excepción en una respuesta genérica: nunca se devuelve stack, texto de una excepción, SQL ni un mensaje de un IdP externo. El motivo interno va al log y a la auditoría, no a la respuesta.

**Errores de protocolo OAuth** (`OAuthError`): JSON `{error, error_description}` con una descripción fija por código, más `Pragma: no-cache`.

| `error`                              | HTTP | Cuándo                                                                                                              |
| ------------------------------------ | ---- | ------------------------------------------------------------------------------------------------------------------- |
| `invalid_request`                    | 400  | Parámetro ausente, repetido o mal formado                                                                           |
| `invalid_client`                     | 401  | Autenticación de cliente fallida, cliente o tenant inactivo (mismo error y mismo tiempo exista o no el `client_id`) |
| `invalid_grant`                      | 400  | Código, refresh token o aserción inválidos, vencidos o ya usados                                                    |
| `unauthorized_client`                | 400  | El cliente no tiene habilitado ese grant, o es público y el grant exige confidencial                                |
| `unsupported_grant_type`             | 400  | `grant_type` desconocido, `implicit` o `password`                                                                   |
| `invalid_scope`                      | 400  | Scope no registrado para el cliente o ampliado en un refresh                                                        |
| `invalid_target`                     | 400  | Audiencia o recurso inválidos                                                                                       |
| `invalid_token`                      | 401  | Token inválido; trae `WWW-Authenticate`                                                                             |
| `invalid_dpop_proof`                 | 400  | Prueba DPoP inválida                                                                                                |
| `access_denied`                      | 403  | Acceso denegado                                                                                                     |
| `login_required`, `consent_required` | 400  | Con `prompt=none` y sin sesión o sin consentimiento                                                                 |
| `insufficient_scope`                 | 403  | Falta un scope                                                                                                      |
| `insufficient_user_authentication`   | 401  | Step-up (ver sección 8)                                                                                             |
| `temporarily_unavailable`            | 503  | Servicio no disponible                                                                                              |
| `server_error`                       | 500  | Error interno                                                                                                       |

```json
{
  "error": "invalid_grant",
  "error_description": "La concesión es inválida, expiró o ya fue usada."
}
```

**Resto de la API** (RFC 9457): `Content-Type: application/problem+json`.

```json
{
  "type": "about:blank",
  "title": "Solicitud inválida",
  "status": 400,
  "traceId": "4f1c0c2e9d8b4a7f"
}
```

Los estados públicos son 400, 401, 403, 404, 405, 409, 413, 415, 422, 429 y 503; todo lo demás sale como 500. Un 401 lleva `WWW-Authenticate: Bearer realm="guardian"`, un 429 lleva `Retry-After` (segundos) y una violación de política (422) agrega `code` y `reasons`. En rutas `/oauth2/*` un error que no es `OAuthError` sale como `{error, error_description:"Error"}`.

### 3.2 Validación y límites

- El cuerpo se valida con `class-validator` en modo `whitelist` + `forbidNonWhitelisted`: **un campo no declarado es 400**.
- Se aceptan `application/json` y `application/x-www-form-urlencoded`. El tamaño máximo es `BODY_LIMIT_BYTES` (413 si se supera).
- Rate limit global por IP (`THROTTLE_LIMIT` por `THROTTLE_TTL_SECONDS`). Los formularios y las rutas "estrictas" usan `FORM_THROTTLE_LIMIT`; el captcha, los suyos por familia. Exceder devuelve 429 con `Retry-After`. `/health/*` queda fuera del límite.
- Todas las respuestas llevan `Cache-Control: no-store`, salvo las que declaran otra cosa (discovery, JWKS, branding, `api.js`).
- CORS por allowlist (`CORS_ALLOWED_ORIGINS`); el endpoint de token refleja solo los `allowedOrigins` registrados del cliente.

### 3.3 CSRF de las pantallas hospedadas

`GET /v1/interactions/:id` devuelve un `csrfToken` firmado y ligado a ese `id`. Todas las operaciones que cambian estado deben enviarlo en `X-CSRF-Token` y mandar un `Origin` (o `Sec-Fetch-Site` válido); si no, **403** con cuerpo `problem+json` genérico (el código interno, p. ej. `INVALID_CSRF`, solo va al log). El orden de los guards es CSRF/Origin primero y captcha después, para que un CSRF vencido no queme el token de un solo uso del captcha.

---

## 4. Descubrimiento y claves

### GET /.well-known/openid-configuration y /.well-known/oauth-authorization-server

Públicos, `Cache-Control: public, max-age=300`. El segundo es el RFC 8414 (sin los campos exclusivos de OIDC). Anuncian solo lo implementado.

**`ui_locales`:** lista separada por espacios en orden de preferencia (`pt-BR fr en`); se compara la parte primaria de cada etiqueta contra la lista cerrada `es`/`en`/`pt` (máx. 256 caracteres). El primero soportado se guarda con la interacción y se agrega como `lang` a las redirecciones a login-ui (`/login?interaction_id=…&lang=pt`); si ninguno está soportado, no se agrega nada y login-ui usa su propia detección. Un idioma elegido a mano en la pantalla prevalece sobre el del navegador pero no sobre el `lang` explícito de la URL.

```bash
curl -s https://auth.example.com/.well-known/openid-configuration
```

```json
{
  "issuer": "https://auth.example.com",
  "jwks_uri": "https://auth.example.com/.well-known/jwks.json",
  "authorization_endpoint": "https://auth.example.com/oauth2/authorize",
  "token_endpoint": "https://auth.example.com/oauth2/token",
  "introspection_endpoint": "https://auth.example.com/oauth2/introspect",
  "revocation_endpoint": "https://auth.example.com/oauth2/revoke",
  "pushed_authorization_request_endpoint": "https://auth.example.com/oauth2/par",
  "device_authorization_endpoint": "https://auth.example.com/oauth2/device_authorization",
  "userinfo_endpoint": "https://auth.example.com/userinfo",
  "end_session_endpoint": "https://auth.example.com/oauth2/logout",
  "response_types_supported": ["code"],
  "response_modes_supported": ["query"],
  "grant_types_supported": [
    "authorization_code",
    "client_credentials",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:token-exchange",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "urn:ietf:params:oauth:grant-type:device_code",
    "urn:guardian:grant-type:app-attestation"
  ],
  "token_endpoint_auth_methods_supported": [
    "none",
    "client_secret_basic",
    "client_secret_post",
    "private_key_jwt",
    "gak1_api_key"
  ],
  "code_challenge_methods_supported": ["S256"],
  "dpop_signing_alg_values_supported": ["ES256", "EdDSA"],
  "scopes_supported": ["openid", "profile", "email"],
  "authorization_response_iss_parameter_supported": true,
  "subject_types_supported": ["public"],
  "acr_values_supported": ["urn:guardian:acr:1", "urn:guardian:acr:2", "urn:guardian:acr:3"],
  "id_token_signing_alg_values_supported": ["ES256"]
}
```

`id_token_signing_alg_values_supported` lista lo que la JWKS publica: con algún tenant o cliente en perfil `hybrid` o `pq` suma `ML-DSA-65` (ver [Perfil de firma de los tokens](#perfil-de-firma-de-los-tokens)). `device_authorization_endpoint` y el grant `device_code` se anuncian siempre; cada cliente lo habilita en sus `grantTypes`.

(Se omitieron por brevedad los campos de algoritmos de firma de autenticación de cliente, los métodos de introspección y revocación, y `claims_supported`.) Errores: ninguno propio; 429 por rate limit.

### GET /.well-known/jwks.json

Claves públicas de firma vigentes y en rotación. `Cache-Control: public, max-age=<JWKS_CACHE_SECONDS>`. Un verificador que no encuentra un `kid` debe volver a pedirla, así una rotación se propaga sin esperar a que venza la caché.

```bash
curl -s https://auth.example.com/.well-known/jwks.json
```

```json
{
  "keys": [
    {
      "kty": "EC",
      "crv": "P-256",
      "use": "sig",
      "alg": "ES256",
      "kid": "k-2026-12-01",
      "x": "...",
      "y": "..."
    }
  ]
}
```

Con un perfil `hybrid` o `pq` en uso, la JWKS suma una clave `AKP` (ML-DSA-65, draft JOSE para ML-DSA) junto a la `EC`. Solo lleva la parte pública (`pub`, 1952 bytes en `b64u`); la privada es una semilla de 32 bytes que vive solo como bloque GKB-1:

```json
{
  "kty": "AKP",
  "alg": "ML-DSA-65",
  "use": "sig",
  "kid": "k-pq-2026-12-01",
  "pub": "..."
}
```

Un despliegue que solo usa `classic` (el default) **nunca** publica claves `AKP`. Las claves PQ rotan igual que las clásicas (pre-publicación en dos tiempos). Un verificador que no conoce `AKP` debe ignorarla: `jose` lo hace, y el core Java y los adapters de esta versión también (ver [8](08-librerias-java.md) y [9](09-librerias-node.md)).

---

## 5. OAuth 2.1

Los flujos completos (secuencias) están en [05-flujos.md](05-flujos.md). Acá, el contrato de cada endpoint.

### GET /oauth2/authorize

Inicia authorization code con **PKCE S256 obligatorio**. Siempre responde `302`; los errores del cliente o del `redirect_uri` (cliente desconocido, `redirect_uri` no registrado) salen como **400 JSON y nunca redirigen**; el resto de los errores redirigen al `redirect_uri` ya validado con `?error=…&state=…&iss=…`.

| Parámetro                                 | Obligatorio   | Detalle                                                                           |
| ----------------------------------------- | ------------- | --------------------------------------------------------------------------------- |
| `client_id`                               | Sí            | Cliente activo. El tenant se deduce del cliente                                   |
| `redirect_uri`                            | Según cliente | Debe estar registrado; si el cliente tiene uno solo, puede omitirse               |
| `response_type`                           | Sí            | Solo `code` (otros: `unsupported_response_type`)                                  |
| `code_challenge`, `code_challenge_method` | Sí            | `S256` únicamente                                                                 |
| `scope`                                   | No            | Subconjunto de los scopes del cliente; si falta, los del cliente                  |
| `state`, `nonce`                          | No            | `state` se devuelve; `nonce` se liga al id_token                                  |
| `prompt`                                  | No            | `none`, `login`, `consent`, `select_account` (`none` no se combina con otros)     |
| `max_age`                                 | No            | Entero; exige autenticación más reciente                                          |
| `acr_values`                              | No            | `urn:guardian:acr:1`, `:2` o `:3`                                                 |
| `ui_locales`                              | No            | Idiomas preferidos (OIDC Core §3.1.2.1); el primero en `es`/`en`/`pt` se propaga  |
| `resource` / `audience`                   | No            | Audiencia del access token (RFC 8707); un recurso registrado agrega `permissions` |
| `dpop_jkt`                                | No            | Thumbprint DPoP de 43 caracteres base64url                                        |
| `request_uri`                             | No            | Referencia obtenida en `/oauth2/par`                                              |

```bash
curl -si "https://auth.example.com/oauth2/authorize?response_type=code&client_id=spa-demo&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&scope=openid%20profile&state=xyz&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
# HTTP/1.1 302 Found
# Location: <LOGIN_UI_URL> con el interaction_id
```

El navegador sigue a login-ui, que usa `/v1/interactions/:id/*` (sección 6). Si ya hay sesión SSO válida y el pedido lo permite, redirige directo con el `code`:

```
302 Location: https://app.example.com/cb?code=<codigo>&state=xyz&iss=https%3A%2F%2Fauth.example.com
```

Errores redirigidos: `invalid_request`, `unauthorized_client`, `invalid_scope`, `login_required`, `consent_required`, `unsupported_response_type`.

**Cookie de la interacción (oleada 20d).** Si la respuesta crea una interacción de navegador (a login-ui, a `/consent` o a `resume` por SSO), trae `Set-Cookie: __Secure-gd_ix_<id corto>=<valor>; Path=/; Max-Age=<INTERACTION_TTL_SECONDS>; Secure; HttpOnly; SameSite=Lax`. Todos los pasos posteriores (`/v1/interactions/:id/*`, `GET /v1/federation/start`, `GET /oauth2/authorize/resume`) exigen esa cookie; sin ella, `404` igual que una interacción vencida. Ver [5.3](05-flujos.md#binding-de-la-interacción-al-navegador-oleada-20d).

### GET /oauth2/authorize/resume

Cierra una interacción ya completada y redirige al `redirect_uri` con el código. Lo invoca el navegador con la `resumeUrl` que devuelve la interacción. Query: `interaction_id` (obligatorio). Responde `302`; con un id inexistente o vencido, 400 `invalid_request`/404.

### POST /oauth2/token

`Content-Type: application/x-www-form-urlencoded` (también JSON). Autenticación del cliente por `Authorization: Basic`, `client_id` + `client_secret` en el cuerpo, `client_assertion` (`private_key_jwt`) o `X-API-Key` (`gak1_api_key`); un cliente público envía solo `client_id`. Opcional `DPoP: <proof>` (obligatorio si el cliente tiene `dpopRequired`).

Pasos: valida `grant_type`, autentica al cliente, verifica que el cliente tenga ese grant (`unauthorized_client` si no) y delega en el handler. Todo se audita (`token.issue`).

**Respuesta (cliente normal), 200:**

```json
{
  "access_token": "eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9...",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "openid profile",
  "refresh_token": "grt1_...",
  "id_token": "eyJ..."
}
```

`token_type` es `DPoP` si el token quedó ligado a una prueba DPoP. `id_token` solo si hay `openid`; `refresh_token` solo si el cliente tiene el grant `refresh_token`; `issued_token_type` aparece en token exchange. Con `Cache-Control: no-store`.

**Respuesta de un cliente BFF (`cookieSession`):** los tokens **no** van en el cuerpo sino en `Set-Cookie` HttpOnly (`__Host-gdn_at`, `__Secure-gdn_rt`), y el cuerpo trae un token CSRF ligado a la sesión:

```json
{ "token_type": "Bearer", "expires_in": 900, "scope": "openid profile", "csrf_token": "v1.xxxxx" }
```

Por grant:

| `grant_type`                                      | Parámetros                                                                                                                                                                                                                               | Notas y errores propios                                                                                                                                                                                                            |
| ------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `authorization_code`                              | `code`, `code_verifier` (obligatorios), `redirect_uri`                                                                                                                                                                                   | El código es de un solo uso: reutilizarlo revoca la sesión y responde `invalid_grant`                                                                                                                                              |
| `client_credentials`                              | `scope`, `resource`/`audience`                                                                                                                                                                                                           | Solo clientes confidenciales (`unauthorized_client` si no). `sub` = `client_id`                                                                                                                                                    |
| `refresh_token`                                   | `refresh_token`, `scope` (opcional; no puede ampliarse: `invalid_scope`)                                                                                                                                                                 | Rotación con detección de reúso: reutilizar uno viejo revoca la familia. En un cliente `cookieSession` el token viene de la cookie, se exige `X-CSRF-Token` y `Origin`, y mandar `refresh_token` en el cuerpo da `invalid_request` |
| `urn:ietf:params:oauth:grant-type:token-exchange` | `subject_token`, `subject_token_type` (`urn:ietf:params:oauth:token-type:access_token` o `:jwt`), `requested_token_type` (solo access_token), `scope`, `resource`/`audience` (repetibles, hasta 10 en total, todo o nada), `actor_token` | Solo confidenciales. El subject puede ser un token propio o de un `trusted_issuer` registrado; emite un token con `act` (delegación). El scope no puede ampliarse                                                                  |
| `urn:ietf:params:oauth:grant-type:device_code`    | `device_code` (obligatorio), `client_id` (y la autenticación del cliente si es confidencial)                                                                                                                                             | RFC 8628: `authorization_pending`, `slow_down`, `expired_token` y `access_denied` (todos 400); un solo canje. Ver [POST /oauth2/device_authorization](#post-oauth2device_authorization)                                            |
| `urn:ietf:params:oauth:grant-type:jwt-bearer`     | `assertion`, `scope`, `resource`/`audience`                                                                                                                                                                                              | Solo confidenciales. La aserción se valida contra un `trusted_issuer`; el `jti` es de un solo uso (reúso: `invalid_grant`)                                                                                                         |
| `urn:guardian:grant-type:app-attestation`         | `client_id`, `challenge`, `platform`; `integrity_token` (android) o `key_id` + `attestation_object`/`assertion` (ios); `client_data_hash`, `scope`, `resource`/`audience`                                                                | Solo clientes nativos (públicos) con atestación en `shadow` o `enforce`. Sin refresh ni id_token. Ver [Token por atestación de la app](#token-por-atestación-de-la-app)                                                            |

```bash
# client_credentials con client_secret_basic
curl -s https://auth.example.com/oauth2/token \
  -u "svc-reports:gcs1_EXAMPLE_NOT_A_REAL_SECRET" \
  -d grant_type=client_credentials -d scope="reports:read"

# authorization_code con PKCE (cliente público)
curl -s https://auth.example.com/oauth2/token \
  -d grant_type=authorization_code -d client_id=spa-demo \
  -d code=EXAMPLE_CODE -d code_verifier=EXAMPLE_VERIFIER \
  -d redirect_uri=https://app.example.com/cb

# refresh
curl -s https://auth.example.com/oauth2/token \
  -d grant_type=refresh_token -d client_id=spa-demo -d refresh_token=grt1_EXAMPLE

# token exchange
curl -s https://auth.example.com/oauth2/token -u "svc-gateway:gcs1_EXAMPLE_NOT_A_REAL_SECRET" \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token=EXAMPLE_JWT \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d audience=https://api.example.com
```

Errores: `invalid_request` (falta `grant_type` u otro obligatorio, 400), `unsupported_grant_type` (400), `invalid_client` (401), `unauthorized_client` (400), `invalid_grant` (400), `invalid_scope` (400), `invalid_target` (400), `invalid_dpop_proof` (400), y con `app-attestation` `temporarily_unavailable` (503, el verificador no responde; 429 + `Retry-After` por el freno de atestación por IP o por fallos del cliente); solo con `device_code`: `authorization_pending`, `slow_down`, `expired_token` y `access_denied` (400), 429.

#### Recursos y el claim `permissions`

Un tenant puede registrar sus APIs como **recursos** con su catálogo de permisos ([04b, sección 22](04b-api-administracion.md#22-recursos-apis-y-permisos-de-aplicación-por-tenant-oleada-18b)). Cuando el access token se emite para un recurso registrado, lleva ese recurso en `aud` y, además, el claim `permissions` (arreglo de cadenas, ordenado, sin repetidos):

```json
{
  "iss": "https://auth.example.com",
  "sub": "usr_EXAMPLE",
  "aud": ["https://api.example.com"],
  "client_id": "mobile-app",
  "scope": "orders:read orders:write",
  "permissions": ["orders:read", "orders:write"]
}
```

- **Qué recurso.** El del parámetro `resource` (RFC 8707) o `audience`, que debe estar en las `audiences` del cliente (la allowlist: si no, `invalid_target`, 400). Sin parámetro se usan las audiencias del cliente: si tiene **un solo** recurso registrado, es ese; si tiene **varios**, no se emite `permissions` (pedí un `resource` por token; nunca se mezclan permisos de dos APIs).
- **Qué permisos (usuario).** La intersección entre los permisos de los **roles vigentes** del usuario (no vencidos, activos, no borrados) y el catálogo **vivo** de ESE recurso. Si el `scope` pedido nombra permisos del catálogo, el claim se acota a esos: un cliente puede pedir menos de lo que el usuario tiene, nunca más. Como todo `scope` pedido debe estar en los `scopes` del cliente, declará ahí los permisos que la app puede pedir.
- **Qué permisos (M2M, 20e).** En `client_credentials` no hay usuario: `permissions` son los **asignados al cliente** (`PUT .../resources/:id/clients/:clientId/permissions`, [04b](04b-api-administracion.md#22-recursos-apis-y-permisos-de-aplicación-por-tenant-oleada-18b)) que están en el catálogo vivo de ESE recurso, y solo si el recurso está en las `audiences` del cliente. Sin asignación el claim sale vacío: **tener el scope ya no basta** (antes se leían los scopes como permisos; si tenías clientes así, asignales los permisos). El `scope` pedido solo acota. **No hay permisos directos a usuarios**: un usuario recibe lo de su rol.
- **Sin recurso registrado**, recurso `disabled` o borrado, o de otro tenant: el token sale como siempre y sin `permissions`.
- **Tope.** Un recurso tiene como máximo 200 permisos, así que `permissions` nunca pasa de 200 entradas. El claim es **reservado**: ningún atributo mapeado (`map`) puede forjarlo.
- **Frescura.** Se recalcula en cada emisión, también en `refresh_token`: un cambio de roles se nota en el siguiente access token (a lo sumo 15 minutos).
- La API valida `aud` y `permissions` con las librerías ([9](09-librerias-node.md#permisos-de-recurso-requireresourcepermissions) y [8](08-librerias-java.md)) o sin ellas ([11.10](11-casos.md#1110-app-de-servicios-con-api-backoffice-y-móvil)).

#### Perfil de firma de los tokens

El access token y el ID token se firman según el **perfil** del cliente (o, si no tiene, el del tenant; por defecto `classic`). Es el registro de `spec/PQ-PROFILES.md`:

| Perfil    | Access token (`typ: at+jwt`) e ID token                                                                  | Se verifica con                                   |
| --------- | -------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| `classic` | JWS compacto ES256                                                                                       | Cualquier librería JOSE                           |
| `hybrid`  | JWS compacto ES256 con `pqk` y `pqs` (firma ML-DSA-65) en el header; un verificador clásico valida ES256 | ES256 **y** ML-DSA-65 si el verificador conoce PQ |
| `pq`      | JWS compacto con `alg: "ML-DSA-65"`                                                                      | ML-DSA-65 (el verificador debe conocerlo)         |

- Un token `hybrid` pesa ≈ 6 KB y uno `pq` ≈ 4,5 KB: revisá el límite de cabeceras de tus proxies (el servidor y las librerías aceptan `Authorization` de hasta 16 KB).
- **Fallo cerrado:** `pq` exige un verificador PQ y `hybrid` exige las dos firmas cuando el verificador conoce PQ. El servidor verifica sus propios tokens (introspección, userinfo) con el perfil del cliente del token: un ES256 pelado contra un cliente `hybrid` o `pq` no es un token activo.
- Cambiar el perfil de un cliente o tenant invalida sus access tokens vigentes (duran a lo sumo 15 minutos): hay que volver a emitir.
- Los clientes de sesión BFF (`cookieSession`) quedan en `classic`: un token PQ no entra en la cookie de 4 KB.
- `hybrid` firma ES256 con la clave clásica: exige `SIGNING_ALG=ES256`.
- Cómo se configura: [04b, perfil de firma](04b-api-administracion.md). Cómo se verifica en tu API: [9](09-librerias-node.md) y [8](08-librerias-java.md).

### POST /oauth2/device_authorization

Device authorization grant (RFC 8628) para dispositivos sin navegador o con entrada limitada (TV, consola, CLI). El cliente se autentica como en `/oauth2/token` (un cliente público manda solo `client_id`) y **debe tener habilitado** el grant `urn:ietf:params:oauth:grant-type:device_code` en sus `grantTypes` (`unauthorized_client` si no). Cuerpo (form): `scope` y `resource`/`audience` opcionales, acotados a lo registrado en el cliente (`invalid_scope`, `invalid_target`).

```bash
curl -s https://auth.example.com/oauth2/device_authorization -d client_id=tv-demo -d scope="openid reports:read"
```

```json
{
  "device_code": "EXAMPLE_DEVICE_CODE_43_CHARS_OPAQUE_SECRET",
  "user_code": "WDJB-MJHT",
  "verification_uri": "https://login.example.com/device",
  "verification_uri_complete": "https://login.example.com/device?user_code=WDJB-MJHT",
  "expires_in": 900,
  "interval": 5
}
```

- `device_code`: secreto de 256 bits para el polling; en la base solo queda su HMAC.
- `user_code`: 8 caracteres del alfabeto `BCDFGHJKLMNPQRSTVWXZ` (sin vocales, dígitos ni letras confundibles), que se muestra como `WDJB-MJHT` y se acepta en minúsculas y sin guiones. También se guarda solo como HMAC.
- `verification_uri` es la pantalla `device` de login-ui; `verification_uri_complete` trae el código precargado (para un QR).
- `expires_in` sale de `DEVICE_CODE_TTL_SECONDS` (900) e `interval` de `DEVICE_POLL_INTERVAL_SECONDS` (5).
- Con `Cache-Control: no-store`. Rate limit por IP (`FORM_THROTTLE_LIMIT`). Todo queda auditado (`DEVICE_AUTHORIZATION_STARTED`).

**Polling** (`POST /oauth2/token`, `grant_type=urn:ietf:params:oauth:grant-type:device_code`):

| Respuesta                                   | Cuándo                                                                                                                                                              |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 400 `authorization_pending`                 | La persona todavía no terminó. Seguir consultando cada `interval` segundos.                                                                                         |
| 400 `slow_down`                             | Se consultó antes del intervalo: el servidor lo sube 5 segundos (y lo recuerda). Usar el intervalo nuevo.                                                           |
| 400 `access_denied`                         | La persona rechazó la autorización.                                                                                                                                 |
| 400 `expired_token`                         | Pasó `expires_in`. Empezar de nuevo.                                                                                                                                |
| 400 `invalid_grant`                         | `device_code` desconocido, de otro cliente o ya canjeado (un solo canje, atómico), o la sesión que aprobó ya no está activa (revocada, vencida o usuario inactivo). |
| 200 con los tokens de la sesión del usuario | Aprobado. El mismo cuerpo que `authorization_code`: access token, `refresh_token` si el cliente lo tiene y `id_token` con `openid`.                                 |

### POST /v1/device/verify

La consume la pantalla `device` de login-ui. Cuerpo JSON: `{ "userCode": "wdjb mjht" }`. Exige `Origin` (o `Sec-Fetch-Site`) de las UIs propias; no hay CSRF porque todavía no hay interacción. Normaliza el código (mayúsculas, sin espacios, guiones ni guiones bajos) y, si es válido, abre una interacción de login: responde `200 { "interactionId": "..." }` y la UI navega a `/login?interaction_id=…`. Esa interacción sigue el flujo normal (contraseña, MFA, passkey, federación) y **siempre** termina en consentimiento (no hay SSO ni consentimiento previo que valga); `GET /v1/interactions/:id` devuelve `device: true` para que la pantalla lo aclare. Al terminar, el `resume` no emite un código: aprueba la autorización y vuelve a `/device?result=approved` (o `/device?error=access_denied` si la persona rechazó).

Protecciones (RFC 8628 §5):

- **Un solo ingreso:** el `user_code` se consume al ingresarlo; un segundo ingreso (aunque sea el mismo usuario) da 404.
- **Límite de intentos por IP:** cada código inexistente, vencido, mal formado o ya usado suma al bloqueo progresivo por IP (los mismos `LOGIN_IP_*`: por defecto 20 fallos en 15 minutos y luego bloqueo con backoff); bloqueada, responde 429 con `Retry-After` incluso con el código correcto (`DEVICE_USER_CODE_LOCKED`).
- **Anti-enumeración:** inexistente, vencido, ya usado, de un cliente sin el grant o de un tenant inactivo dan el mismo 404.
- Rate limit por IP (`FORM_THROTTLE_LIMIT`) y vida corta del código (`DEVICE_CODE_TTL_SECONDS`).

Errores: 400 (cuerpo inválido), 403 (`Origin`), 404, 429.

### POST /oauth2/introspect

RFC 7662. Exige autenticación del cliente **confidencial** (un cliente `none` recibe `invalid_client`). Cuerpo: `token` (obligatorio), más las credenciales de cliente. Acepta access tokens propios y refresh tokens (`grt1_…`). Aislamiento por tenant: un token desconocido, vencido, revocado o de otro tenant responde igual `{"active": false}`.

```bash
curl -s https://auth.example.com/oauth2/introspect -u "svc-api:gcs1_EXAMPLE_NOT_A_REAL_SECRET" -d token=EXAMPLE_ACCESS_TOKEN
```

```json
{
  "active": true,
  "scope": "orders:read",
  "client_id": "spa-demo",
  "token_type": "Bearer",
  "exp": 1790000900,
  "iat": 1790000000,
  "nbf": 1790000000,
  "sub": "usr_EXAMPLE",
  "aud": ["https://api.example.com"],
  "iss": "https://auth.example.com",
  "jti": "EXAMPLE_JTI",
  "sid": "ses_EXAMPLE"
}
```

Si el token está ligado a DPoP agrega `cnf: {"jkt": "..."}` y `token_type: "DPoP"`; en token exchange, `act`; si el access token lleva el claim `permissions` (recurso registrado, ver más abajo), la introspección lo devuelve tal cual.

### POST /oauth2/revoke

RFC 7009. Cuerpo: `token` (obligatorio) y credenciales de cliente (los públicos pueden enviar solo `client_id`). Responde `200` con `{}` aunque el token no exista (no filtra existencia). Revocar un refresh token revoca su familia.

```bash
curl -s https://auth.example.com/oauth2/revoke -d client_id=spa-demo -d token=grt1_EXAMPLE
```

### POST /oauth2/par

Pushed Authorization Request (RFC 9126). Cliente **autenticado**; cuerpo con los mismos parámetros que `/oauth2/authorize`. Responde `201`:

```json
{ "request_uri": "urn:ietf:params:oauth:request_uri:EXAMPLE", "expires_in": 90 }
```

Después se usa `/oauth2/authorize?client_id=…&request_uri=…`. TTL: `PAR_TTL_SECONDS`.

### GET /userinfo y POST /userinfo

OIDC Core §5.3. El access token viaja en `Authorization: Bearer <t>`, `Authorization: DPoP <t>` (con `DPoP: <proof>` con `ath` y el mismo `jkt`) o, en modo BFF, por la cookie `__Host-gdn_at`. Requiere `openid` en el scope y audiencia = issuer.

```bash
curl -s https://auth.example.com/userinfo -H "Authorization: Bearer EXAMPLE_ACCESS_TOKEN"
```

```json
{ "sub": "usr_EXAMPLE", "email": "ana@example.com", "email_verified": true, "name": "Ana Pérez" }
```

`email` y `email_verified` solo con el scope `email`; `name` solo con `profile`. Los atributos extensibles que declaran un `claim` salen bajo el objeto `ext` si el token trae el scope del campo (y el nombre está en `GUARDIAN_MAPPED_CLAIMS_ALLOWED`): `{ "ext": { "dept": "ventas" } }`; nunca como claims de primer nivel ([15.2.5](15-extender-guardian.md)). Errores: 401 `invalid_token` con `WWW-Authenticate: Bearer realm="guardian"`, o `DPoP error="invalid_token"` / `DPoP error="invalid_dpop_proof"`.

### GET /oauth2/logout (RP-initiated)

Query: `id_token_hint` (firma propia, issuer y `aud` = `client_id`), `client_id`, `post_logout_redirect_uri`, `state`. Con hint válido revoca la sesión y redirige a `post_logout_redirect_uri` **solo si está registrado** para el cliente; sin hint no hay efectos. Siempre `302`.

### POST /oauth2/logout (BFF)

Cierre de sesión del SPA con BFF: usa la cookie de acceso y exige `X-CSRF-Token` y `Origin` válido. Responde `204` y limpia las cookies. Errores: 403 (CSRF/Origin), 401 (`invalid_token`) sin cookie.

```bash
curl -si -X POST https://auth.example.com/oauth2/logout \
  -H "Origin: https://app.example.com" -H "X-CSRF-Token: v1.xxxxx" --cookie "__Host-gdn_at=EXAMPLE"
```

---

## 6. Interacción de login-ui

La consume login-ui (ver [06-pantallas.md](06-pantallas.md)). El `interaction_id` opaco es la credencial de la pantalla: inexistente y vencido dan el mismo **404**. TTL: `INTERACTION_TTL_SECONDS`. Estas rutas **nunca devuelven códigos ni tokens**: el final del flujo es una navegación a `/oauth2/authorize/resume`.

### GET /v1/interactions/:id

Describe el paso actual.

```bash
curl -s https://auth.example.com/v1/interactions/INTERACTION_ID
```

```json
{
  "step": "login",
  "stepUp": false,
  "tenant": { "slug": "acme", "name": "Acme" },
  "client": { "name": "Portal" },
  "scopes": ["openid", "profile"],
  "federation": [{ "id": "src_EXAMPLE", "name": "IdP corporativo" }],
  "passkeyLogin": true,
  "device": false,
  "csrfToken": "v1.xxxxx"
}
```

`device` es `true` en la interacción de un dispositivo (device grant): la pantalla de consentimiento lo aclara. `step` es `login`, `mfa`, `enroll` o `consent`. `federation` son los botones "continuar con…" (fuentes `oidc_federation` habilitadas). Error: 404.

### POST /v1/interactions/:id/login

Cuerpo: `email` (email, máx. 254) y `password` (1 a 128). Cabeceras: `X-CSRF-Token`, `Origin`, y `X-Captcha-Token` si el tenant exige captcha para la acción `login` (sección 10). Aplica lockout y rate limit por cuenta e IP.

```bash
curl -s https://auth.example.com/v1/interactions/INTERACTION_ID/login \
  -H "Content-Type: application/json" -H "Origin: https://login.example.com" \
  -H "X-CSRF-Token: v1.xxxxx" -H "X-Captcha-Token: EXAMPLE_CAPTCHA_TOKEN" \
  -d '{"email":"ana@example.com","password":"EXAMPLE-password-1"}'
```

Respuesta `200`, el siguiente paso (y `Set-Cookie` SSO si el login se cerró):

```json
{ "next": "mfa" }
```

`next` es `mfa`, `terms`, `notice`, `consent`, `resume` (con `resumeUrl`) o `redirect` (con `redirectUrl`). `terms` aparece **solo después de una autenticación exitosa** y solo si el tenant tiene un documento legal obligatorio vigente que esa persona todavía no aceptó (ver `GET /v1/interactions/:id/terms`); va antes de `notice` y de `consent`. `notice` aparece **solo después de una autenticación exitosa** (también tras el segundo factor, la passkey o la federación) y solo si hay un aviso no bloqueante que mostrar (contraseña por vencer, nombre faltante); ver `GET /v1/interactions/:id/notices`. Errores: 400 (validación), 403 (CSRF, Origin o captcha), 404, 429. Credenciales incorrectas, cuenta bloqueada o inexistente dan la misma respuesta genérica.

### GET /v1/interactions/:id/terms

Documentos legales **obligatorios y vigentes** que la persona recién autenticada todavía no aceptó (la versión vigente de cada tipo es la más alta, viva, cuya vigencia ya empezó). Igual que `notices`, solo existe con la interacción ya autenticada: antes, o con un id inexistente o vencido, responde **404** y no se revela nada. Rate limit estricto. El paso de la interacción (`step` de `GET /v1/interactions/:id`) pasa a ser `terms`.

```bash
curl -s https://auth.example.com/v1/interactions/INTERACTION_ID/terms
```

```json
{
  "documents": [
    {
      "id": "Hq7yXc2VnT0aPbLm9RkWe",
      "type": "terms",
      "version": 3,
      "required": true,
      "effectiveFrom": "2027-01-10T00:00:00.000Z",
      "content": {
        "es": { "url": "https://example.com/terminos", "text": "Resumen corto" },
        "en": { "url": "https://example.com/terms" }
      }
    }
  ]
}
```

`content` es `{ es?, en?, pt? }` con `{ url?, text? }` por idioma (`url` siempre `https`; `text` hasta 2000 caracteres): la UI lo muestra como **texto** y elige el idioma activo con respaldo a otro disponible.

### POST /v1/interactions/:id/terms

Cuerpo `{ "accepted": ["<id público del documento>", ...] }` (hasta 10 ids). Los ids deben cubrir **todo** lo pendiente: si falta alguno, **422** `TERMS_REQUIRED` con `reasons: ["documents"]` y no se registra nada. Registra la aceptación de lo que faltaba (una fila por documento, en la misma transacción que el evento `consent.accepted` del outbox) y devuelve el siguiente paso, `{ "next": "consent" }` o `{ "next": "resume", "resumeUrl": "..." }`. Reintentar o un doble envío no duplica nada (ya no falta aceptar). Errores: 400, 403 (CSRF u Origin), 404, 422.

### POST /v1/interactions/:id/terms/decline

Sin cuerpo. Rechazar los términos **cancela la interacción**: revoca la sesión de cliente creada, la interacción pasa a `completed` y responde `{ "next": "redirect", "redirectUrl": "<redirect_uri>?error=access_denied&state=..." }` (error OAuth estándar, igual que denegar el consentimiento; en el device grant marca la autorización como `denied`). No registra aceptación ni evento.

**Garantías.** (1) `GET /oauth2/authorize/resume` **reverifica** lo pendiente antes de emitir el código: si la UI se saltea la pantalla, no hay código (`invalid_request`, razón `TERMS_NOT_ACCEPTED`). (2) Con una sesión SSO, `prompt=none` y términos pendientes responde `consent_required` al `redirect_uri`: nunca hay aceptación implícita. (3) El mismo paso corre tras el login federado (Google, Apple, OIDC genérico), el segundo factor, la passkey y el JIT, porque todos cierran el login por el mismo punto.

### GET /v1/interactions/:id/notices

Avisos **no bloqueantes** del usuario que acaba de autenticarse en esta interacción, y el paso al que seguir con "Más tarde". Solo existe con la interacción ya autenticada: antes de eso (o con un id inexistente o vencido) responde **404**, así que nada sobre el estado de una cuenta se revela a quien no se autenticó. Rate limit estricto. Sin CSRF (es una lectura).

```bash
curl -s https://auth.example.com/v1/interactions/INTERACTION_ID/notices
```

```json
{
  "passwordExpiresAt": "2026-03-11T12:00:00.000Z",
  "passwordDaysRemaining": 10,
  "passwordExpiryWarning": true,
  "missingName": false,
  "continue": { "next": "consent" }
}
```

| Campo                   | Significado                                                                                                                                 |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `passwordExpiresAt`     | Vencimiento de la contraseña local (ISO 8601). Ausente si las contraseñas no vencen o la cuenta no tiene contraseña local (federada, LDAP). |
| `passwordDaysRemaining` | Días enteros que quedan (redondeo hacia arriba, mínimo 0). Acompaña a `passwordExpiresAt`.                                                  |
| `passwordExpiryWarning` | `true` si `PASSWORD_EXPIRY_WARNING_DAYS` > 0 y quedan esos días o menos.                                                                    |
| `missingName`           | `true` si el usuario no tiene nombre para mostrar.                                                                                          |
| `continue`              | El paso que sigue si el usuario elige "Más tarde": `{ "next": "consent" }` o `{ "next": "resume", "resumeUrl": "..." }`.                    |

"Más tarde" no cambia nada en el servidor: la UI simplemente sigue `continue`. El aviso no se muestra al reutilizar una sesión SSO ni en un step-up (no son un inicio de sesión nuevo).

### POST /v1/interactions/:id/passkey/options y /passkey/verify

Passkey como primer factor (solo si `passkeyLogin` es `true`). `options` no lleva cuerpo y devuelve las opciones WebAuthn de una credencial descubrible; `verify` recibe `{ "response": { ...resultado de navigator.credentials.get... } }` y devuelve `{ "next": ... }` como el login. Rate limit estricto. Errores: 400, 403, 404, 429.

### POST /v1/interactions/:id/federate

Cuerpo `{ "sourceId": "src_EXAMPLE" }` (1 a 64 caracteres). Devuelve a dónde navegar:

```json
{
  "next": "redirect",
  "redirectUrl": "https://auth.example.com/v1/federation/start?interaction_id=...&source=src_EXAMPLE"
}
```

`redirectUrl` apunta a `GET /v1/federation/start` en el **origen del issuer** (no al IdP): el cliente debe **navegar** ahí (navegación de nivel superior, no `fetch`), porque ese endpoint fija la cookie de binding del `state` en el origen del callback. Esta llamada solo valida la interacción y la fuente (404 si no corresponden). El IdP vuelve a `/v1/federation/callback`.

### GET /v1/federation/start

Query: `interaction_id` y `source` (el `sourceId` público). Crea la transacción de federación de una interacción pendiente, fija la cookie `__Secure-gd_fed_<id>` (`HttpOnly; Secure; SameSite=None; Path=/v1/federation/callback; Max-Age=600`) y responde `302` al `authorization_endpoint` del IdP (con `state`, `nonce` y PKCE S256). No lleva CSRF: el `interaction_id` opaco es la credencial y la cookie queda en el navegador que la recorre. `404` si la interacción no está pendiente, la fuente no existe, no es del tenant o está deshabilitada. Respuesta `Cache-Control: no-store`.

```bash
curl -si "https://auth.example.com/v1/federation/start?interaction_id=EXAMPLE&source=src_EXAMPLE"
# HTTP/1.1 302 Found
# Set-Cookie: __Secure-gd_fed_AbC123xYz987=EXAMPLE; Path=/v1/federation/callback; Max-Age=600; Secure; HttpOnly; SameSite=None
# Location: https://idp.example.org/authorize?response_type=code&state=...
```

### POST /v1/interactions/:id/consent

Cuerpo `{ "approve": true }`. Devuelve `{ "next": "consent" }` o `{ "next": "resume", "resumeUrl": "<issuer>/oauth2/authorize/resume?interaction_id=..." }`; con `approve: false` el flujo termina en `access_denied` hacia el cliente.

### Segundo factor: /v1/interactions/:id/mfa/*

Rate limit estricto (`FORM_THROTTLE_LIMIT`). Mismas protecciones que el login, salvo `GET` (solo `interaction_id`).

| Método y ruta                       | Cuerpo                                                        | Respuesta                                                                |
| ----------------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------------------ |
| GET `/mfa`                          | n/a                                                           | `{mode, mustEnroll, methods, recovery, enrollable, credentials, stepUp}` |
| POST `/mfa/otp/send`                | `{factorId}` (`^[A-Za-z0-9_-]{1,64}$`)                        | `204`. Envía un OTP por SMS o email al factor                            |
| POST `/mfa/verify`                  | `{method: "totp"\|"otp"\|"recovery", code (1-32), factorId?}` | `{next, recoveryCodes?}`                                                 |
| POST `/mfa/webauthn/options`        | n/a                                                           | Opciones WebAuthn de autenticación                                       |
| POST `/mfa/webauthn/verify`         | `{response, label? (máx. 50)}`                                | `{next}`                                                                 |
| POST `/mfa/enroll/totp`             | n/a                                                           | `{factorId, otpauthUri, secret}` (el secreto se muestra una sola vez)    |
| POST `/mfa/enroll/totp/confirm`     | `{factorId, code}`                                            | `{next, recoveryCodes?}`                                                 |
| POST `/mfa/enroll/otp`              | `{type: "email"\|"sms", phone? (máx. 32)}`                    | `{factorId, destination}` (destino enmascarado)                          |
| POST `/mfa/enroll/otp/confirm`      | `{factorId, code}`                                            | `{next, recoveryCodes?}`                                                 |
| POST `/mfa/enroll/webauthn/options` | n/a                                                           | Opciones WebAuthn de registro                                            |
| POST `/mfa/enroll/webauthn/verify`  | `{response, label?}`                                          | `{next, recoveryCodes?}`                                                 |

Los códigos de recuperación (`recoveryCodes`) se devuelven **una sola vez**, al enrolar el primer factor. Un `verify` correcto devuelve `{ "next": "consent" }` o `{ "next": "resume", "resumeUrl": "..." }` y fija la cookie SSO.

```bash
curl -s https://auth.example.com/v1/interactions/INTERACTION_ID/mfa/verify \
  -H "Content-Type: application/json" -H "Origin: https://login.example.com" -H "X-CSRF-Token: v1.xxxxx" \
  -d '{"method":"totp","code":"123456"}'
```

Errores: 400 (validación o código incorrecto, genérico), 403, 404, 429.

### POST /v1/federation/apple/notifications/:source

Notificaciones server-to-server de «Sign in with Apple» (oleada 20d). `:source` es el id público de la fuente `apple`. Cuerpo: `{"payload": "<JWS>"}` (hasta 8 KiB). Pública: la autenticidad la da la firma de Apple (JWKS de la fuente), el `iss`, la `aud` (Services ID, `audiences` o `nativeClientIds`) y un `iat` de las últimas 24 h. Es idempotente (`jti` o hash del JWS). Acciones y garantías en [5.8](05-flujos.md#notificaciones-server-to-server-de-apple-oleada-20d); la URL que se carga en Apple Developer, en [12.9](12-operacion.md#notificaciones-de-apple-dónde-configurar-la-url).

| Código | Cuándo                                                                                     |
| ------ | ------------------------------------------------------------------------------------------ |
| 200    | Firma válida (también `sub` inexistente o tipo desconocido); respuesta `{}`                |
| 400    | Cuerpo sin `payload` válido, firma inválida, `iss`/`aud` equivocados, `iat` viejo o futuro |
| 404    | La fuente no existe, está deshabilitada o no es de Apple                                   |
| 429    | Límite por IP superado                                                                     |

```bash
curl -si -X POST https://auth.example.com/v1/federation/apple/notifications/src_EXAMPLE \
  -H 'Content-Type: application/json' \
  -d '{"payload":"eyJhbGciOiJFUzI1NiIsImtpZCI6IkVYQU1QTEUifQ.eyJpc3MiOiJodHRwczovL2FwcGxlaWQuYXBwbGUuY29tIn0.EXAMPLE"}'
# HTTP/1.1 200 OK
# {}
```

Contenido de `events` (texto JSON dentro del JWS): `{"type":"consent-revoked","sub":"001234.abcdef.5678","event_time":1767225600000}`.

### GET /v1/federation/callback

Navegación del navegador desde el IdP. Query: `code`, `state`, `error` (el resto se ignora). No lleva Origin ni CSRF: la protección es el `state` de un solo uso y el **binding al navegador**: el callback exige la cookie `__Secure-gd_fed_<id>` que fijó `GET /v1/federation/start` (login CSRF, RFC 6749 §10.12); sin ella, o con la de otra transacción, falla en genérico (`/error` de login-ui) sin canjear el código ni fijar la sesión, y borra la cookie (`Max-Age=0`). **Siempre `302`** a login-ui o a `/oauth2/authorize/resume`; si el login se completó, fija la cookie SSO. Los errores del IdP nunca se reenvían.

### Login nativo sin navegador: /v1/native/login/*

API JSON para que una **app móvil propia** inicie sesión sin abrir el navegador. **No es ROPC**: no existe `grant_type=password` (`POST /oauth2/token` lo rechaza con `unsupported_grant_type`). Toda la secuencia termina en un **authorization code atado a PKCE** que la app canjea en `POST /oauth2/token` con el grant `authorization_code` de siempre; por eso valen igual refresh con rotación, DPoP, claims, MFA por cliente, términos y auditoría. Es la misma interacción que `/oauth2/authorize` (misma validación de `redirect_uri`, scope, `acr_values` y PKCE) con otro transporte.

**Cuándo usarla.** Solo para apps **propias y de confianza** (cliente `applicationType: native` **y** `trustedFirstParty: true`, sin `requireConsent`). Para todo lo demás, el flujo estándar con el navegador del sistema (RFC 8252, AppAuth) sigue siendo la opción por defecto: ver [10.9.5](./10-modos-de-integracion.md#1095-login-nativo-sin-navegador-solo-apps-propias). Cualquier otro cliente recibe `403 unauthorized_client` (auditado como `native.login.start`); un cliente inexistente o inactivo recibe lo mismo, para no enumerar clientes.

```mermaid
sequenceDiagram
    participant App as App móvil
    participant AS as auth-server
    participant IdP as SDK de Google o Apple
    App->>App: genera code_verifier y code_challenge S256
    App->>AS: POST /v1/native/login/start
    AS-->>App: flow_id, captcha, federation y federation_nonce
    alt contraseña
        App->>AS: POST /v1/native/login/FLOW/password
    else Google o Apple
        App->>IdP: iniciar sesión con federation_nonce
        IdP-->>App: id_token
        App->>AS: POST /v1/native/login/FLOW/federated
    end
    opt segundo factor
        AS-->>App: next mfa con los factores
        App->>AS: POST /v1/native/login/FLOW/mfa
    end
    opt términos pendientes
        AS-->>App: next terms con los documentos
        App->>AS: POST /v1/native/login/FLOW/terms
    end
    AS-->>App: next done con code y state
    App->>AS: POST /oauth2/token con code y code_verifier
    AS-->>App: access, refresh e id token
```

**Seguridad.** El `flow_id` es el id opaco de la interacción (256 bits CSPRNG; en la base solo su HMAC), vale lo que `OAUTH_INTERACTION_TTL_SECONDS` y **solo con el `client_id` que lo creó**: todo paso lleva `client_id`, y un flujo inexistente, vencido, de otro cliente o de navegador es `404` indistinguible. **No hay cookies** (no se fija SSO ni se lee ninguna), así que CSRF no aplica —no hay sesión ambiente que otro sitio pueda usar— y CORS tampoco (son llamadas de una app, no de una página). Rate limit estricto por IP (`FORM_THROTTLE_LIMIT`); además, **5 intentos fallidos** en un paso (contraseña, id_token o segundo factor) cierran el flujo y hay que empezar de nuevo. La contraseña pasa por el mismo camino que la pantalla de login: captcha con su escalada, bloqueo por IP, política de login, rehash y auditoría (con `origin: "native"` en el detalle de `LOGIN_*` y `MFA_*`). Los errores son genéricos: contraseña mala y cuenta inexistente dan la misma respuesta.

**Errores.** Cuerpo `{ "error", "error_description" }` con texto fijo (nunca texto del IdP):

| `error`                   | HTTP      | Cuándo                                                                                                                                                                        |
| ------------------------- | --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `invalid_request`         | 400       | Falta un campo, PKCE ausente o `plain`, `redirect_uri` no registrada, `prompt=consent`, campos desconocidos. Con flujo inexistente, 404.                                      |
| `unauthorized_client`     | 403       | El cliente no es nativo de confianza, está inactivo, no existe, exige consentimiento o el tenant está inactivo.                                                               |
| `login_required`          | 400       | `prompt=none` (no hay sesión de navegador que reutilizar).                                                                                                                    |
| `invalid_grant`           | 401       | Contraseña, código MFA o `id_token` inválidos (mismo mensaje en todos los casos).                                                                                             |
| `captcha_required`        | 403       | El tenant exige captcha en `login` y falta el token, o es inválido o ya se usó.                                                                                               |
| `mfa_enrollment_required` | 403       | La cuenta debe **registrar** un factor (QR, passkey): se hace con el flujo de navegador.                                                                                      |
| `access_denied`           | 403       | Rechazó los términos.                                                                                                                                                         |
| `attestation_failed`      | 403       | El cliente está en `enforce` y la prueba de la app falta o no verifica (el motivo detallado solo queda en la auditoría).                                                      |
| `temporarily_unavailable` | 429 o 503 | 429: rate limit o bloqueo por IP (con `Retry-After`). 503: la atestación Android no se pudo verificar (Google caído o sin cuenta de servicio) y el cliente está en `enforce`. |

#### POST /v1/native/login/start

```bash
curl -sS https://auth.example.com/v1/native/login/start \
  -H "Content-Type: application/json" \
  -d '{"client_id":"cl_EXAMPLE","redirect_uri":"com.example.app:/oauth2redirect",
       "scope":"openid profile email","code_challenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
       "code_challenge_method":"S256","state":"st-1","nonce":"n-1"}'
```

Cuerpo: `client_id` y `redirect_uri` (exacta, o loopback con puerto variable), `code_challenge` (43 a 128) y `code_challenge_method` (**solo `S256`**) son obligatorios; `scope`, `state`, `nonce`, `acr_values` y `prompt` (`login`; `none` da `login_required`; `consent` y `select_account` no existen sin pantallas) son opcionales; `ui_locales` se acepta y se ignora (solo aplica al `/authorize` de navegador).

```json
{
  "flow_id": "kP3x...EXAMPLE",
  "expires_in": 600,
  "next": "password",
  "captcha": { "header": "X-Captcha-Token", "actions": { "login": { "site_key": "sk_EXAMPLE" } } },
  "federation": [
    {
      "source": "src_EXAMPLE",
      "kind": "google",
      "name": "Google",
      "native_client_ids": ["1234-ios.apps.example.com"]
    }
  ],
  "attestation": { "required": true, "challenge": "q1Zr...EXAMPLE" },
  "federation_nonce": "Zm9v...EXAMPLE"
}
```

`attestation` indica si hace falta probar la integridad de la app y con qué desafío (ver [Atestación de app](#atestación-de-app-play-integrity-y-app-attest)); con el cliente en `off` es `{ "required": false }` y sin desafío. `next` es siempre `password` (un paso "identify" previo revelaría si la cuenta existe). `captcha.actions` está vacío si el tenant no exige captcha; si lo exige, la app obtiene el token con el widget o el API de captcha de [la sección 10](#10-captcha) y lo manda en `X-Captcha-Token` (un solo uso). `federation` lista solo las fuentes de Google, Apple u OIDC con `nativeClientIds`; `federation_nonce` es el nonce de **este flujo** que la app pasa al SDK del IdP.

#### POST /v1/native/login/:flow/password

```bash
curl -sS https://auth.example.com/v1/native/login/FLOW_ID/password \
  -H "Content-Type: application/json" -H "X-Captcha-Token: gct1.EXAMPLE" \
  -d '{"client_id":"cl_EXAMPLE","username":"ana@example.com","password":"correct horse battery staple"}'
```

`username` es el correo (1 a 254); `password`, 1 a 128 caracteres (`MAX_PASSWORD_LENGTH`). Respuestas `200` (el campo `next` dice qué sigue):

```json
{ "next": "done", "code": "AbC...EXAMPLE", "state": "st-1", "iss": "https://auth.example.com" }
{ "next": "mfa", "mfa": { "factors": [{ "id": "f_EXAMPLE", "type": "totp", "label": null, "destination": null }], "recovery": true } }
{ "next": "terms", "documents": [{ "id": "doc_EXAMPLE", "type": "terms", "version": 3, "required": true, "effectiveFrom": "2027-01-01T00:00:00.000Z", "content": { "es": { "url": "https://example.com/terminos" } } }] }
```

#### POST /v1/native/login/:flow/mfa

`{ "client_id", "action": "verify", "method": "totp"|"otp"|"recovery", "code", "factor_id"? }` comprueba el código y responde como `password` (`done` o `terms`). `{ "client_id", "action": "send_otp", "factor_id" }` envía el código por email o SMS con el envío existente y responde `{ "sent": true }`. **WebAuthn no se ofrece** en el flujo nativo (necesita el origen de una página web; los factores `webauthn` no aparecen en `factors`) y **no se puede enrolar** un factor: con `mustEnroll` la respuesta es `403 mfa_enrollment_required` y la app debe usar el flujo de navegador. Un código inválido es `401 invalid_grant`; 5 fallos cierran el flujo.

#### POST /v1/native/login/:flow/terms y /terms/decline

`{ "client_id", "accept": [{ "id": "doc_EXAMPLE", "version": 3 }] }` debe cubrir **todos** los documentos pendientes con su versión vigente (si cambió mientras la app lo mostraba, `400`: se vuelve a pedir). Responde `done`. `/terms/decline` (`{ "client_id" }`) cancela el flujo con `403 access_denied`.

#### POST /v1/native/login/:flow/federated

La app obtiene el `id_token` con el SDK nativo de Google o Apple y lo entrega. Al SDK le pasa el nonce del flujo: con **Google**, `federation_nonce` tal cual (el IdP lo copia literal al `id_token`); con **Apple**, el **SHA-256 en hexadecimal** de `federation_nonce` (Apple copia al `id_token` lo que recibe, y guardian compara contra ese hash). Un nonce que no corresponde al flujo se rechaza:

```bash
curl -sS https://auth.example.com/v1/native/login/FLOW_ID/federated \
  -H "Content-Type: application/json" \
  -d '{"client_id":"cl_EXAMPLE","source":"src_EXAMPLE","id_token":"eyJ...EXAMPLE",
       "user":{"name":{"firstName":"Ada","lastName":"Lovelace"}}}'
```

`user` es solo de Apple y solo del primer login (no verificado: completa un nombre vacío). `nonce` es opcional; si viene, debe ser el `federation_nonce` del flujo. El servidor verifica **firma** (JWKS del emisor de la fuente, nunca `none` ni simétricos), **`iss`** (el de la fuente; Google también `accounts.google.com`), **`aud` ∈ `nativeClientIds`** de la fuente (los client IDs de iOS y Android; el client web no sirve), `exp`/`iat`/`nbf` con el skew configurado, **`nonce`** (Google: literal; Apple: SHA-256 hexadecimal del `federation_nonce`) y `hd` si la fuente restringe dominios de Workspace. El `id_token` se acepta **una sola vez** (su hash entra al almacén anti-replay hasta su `exp`). Después corre la **misma lógica que el callback web** (`FederationService.loginWithClaims`): JIT con las reglas de la fuente, vínculo por email verificado si `linkByVerifiedEmail`, MFA local según la política y auditoría. Respuesta como `password`.

La lista `nativeClientIds` se carga en la config de la fuente con la API de administración existente (4b, fuentes de identidad) o en la consola (Fuentes → campo _Client IDs de las apps móviles propias_); sin ella la fuente no acepta `id_token`s nativos:

```bash
curl -sS -X PATCH "$AS/v1/admin/tenants/$T/identity-sources/$SRC" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"config":{"clientId":"WEB_CLIENT.apps.example.com","nativeClientIds":["1234-ios.apps.example.com","5678-android.apps.example.com"]}}'
```

#### Atestación de app: Play Integrity y App Attest

Capa opcional **por cliente nativo** que comprueba que las credenciales las manda la **app oficial, sin modificar, en un dispositivo reconocido**: Play Integrity en Android y App Attest en iOS. Se configura con `attestation` en el cliente OAuth ([4b](04b-api-administracion.md), consola: _Clientes OAuth → Credenciales → Atestación de app_). Modos, como en el captcha:

| Modo      | Efecto                                                                                                                                                                                |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `off`     | Valor por defecto. No se anuncia ni se exige nada y no se audita.                                                                                                                     |
| `shadow`  | Se verifica y se **audita** el resultado (`APP_ATTESTATION_VERIFIED` o `APP_ATTESTATION_FAILED`), pero el login **sigue**. Úsalo primero para medir cuántas apps legítimas fallarían. |
| `enforce` | Prueba ausente o inválida: `403 { "error": "attestation_failed" }` genérico. Si Google no responde: `503 temporarily_unavailable` (fail-closed).                                      |

```mermaid
sequenceDiagram
    participant App as App móvil
    participant AS as auth-server
    participant OS as Play Integrity o App Attest
    participant G as API de Google
    App->>AS: POST start
    AS-->>App: flow_id y attestation con el desafío del flujo
    App->>OS: pedir prueba con el desafío como nonce
    OS-->>App: integrity_token o attestation y assertion
    App->>AS: POST password o federated con la prueba
    alt Android
        AS->>G: decodeIntegrityToken con la cuenta de servicio
        G-->>AS: veredicto
    else iOS
        AS->>AS: verificar cadena x5c, nonce y contador localmente
    end
    AS-->>App: next o 403 attestation_failed
```

**Desafío.** `start` devuelve `attestation.challenge`: un HMAC del `flow_id` con la master key (sin estado, vale solo para ese flujo y sobrevive a una rotación de master key). La app lo usa como `nonce` de Play Integrity o como `clientData` de App Attest. La **prueba es de un solo uso**: el token de Play Integrity se consume (anti-replay) y una aserción de App Attest exige un contador estrictamente creciente. Como el desafío es del flujo, un reintento de contraseña dentro del mismo flujo puede reusar el desafío pero **no** la misma prueba.

**Dónde va la prueba.** En el paso de credenciales (`/password` o `/federated`), como campo `attestation` del cuerpo o como cabecera `Guardian-App-Attestation` (JSON, o JSON en base64url):

```json
{ "platform": "android", "integrity_token": "eyJ...EXAMPLE" }
{ "platform": "ios", "key_id": "base64-de-la-clave", "attestation_object": "base64..." }
{ "platform": "ios", "key_id": "base64-de-la-clave", "assertion": "base64..." }
```

En iOS se manda **exactamente una** de `attestation_object` (la primera vez que se usa una clave) o `assertion` (las siguientes); `client_data_hash` es opcional y, si viene, debe ser el SHA-256 del desafío (el servidor lo calcula él mismo).

**Android (Play Integrity).** El servidor entrega el token a `POST https://playintegrity.googleapis.com/v1/{packageName}:decodeIntegrityToken` con una **cuenta de servicio** de Google (variable `PLAY_INTEGRITY_SERVICE_ACCOUNT_FILE` o `_JSON`, [3](03-configuracion.md); el token de acceso OAuth2 se firma RS256 y se cachea hasta que vence) y valida el veredicto: `requestPackageName` igual al `packageName` del cliente, `nonce` igual al desafío, marca de tiempo de **5 minutos** como máximo, `appRecognitionVerdict = PLAY_RECOGNIZED` si `requirePlayRecognized`, huella del certificado de firma dentro de `certSha256` y `deviceRecognitionVerdict` con el nivel pedido (`basic` < `device` < `strong`). Las llamadas a Google salen por el cliente saliente con allowlist: agregá `oauth2.googleapis.com` y `playintegrity.googleapis.com` a `OUTBOUND_ALLOWED_HOSTS`.

**iOS (App Attest).** Todo se verifica **localmente**, sin servicios de Apple en línea. _Attestation_: formato `apple-appattest`; la cadena `x5c` llega a la raíz **Apple App Attestation Root CA** (embebida en el servidor, con su huella verificada por un test); el `nonce` de la extensión `1.2.840.113635.100.8.2` del certificado hoja es `SHA256(authData ‖ SHA256(desafío))`; `SHA256(clave pública)` es el `credentialId` y el `key_id`; `rpIdHash` es `SHA256("<teamId>.<bundleId>")`; contador 0; `aaguid` de producción o de desarrollo según el `environment` del cliente. La clave **pública**, su `key_id` y el contador se guardan en la tabla `app_attest_key` por cliente. _Assertion_: firma ECDSA sobre `SHA256(authenticatorData ‖ SHA256(desafío))`, `rpIdHash` y contador **mayor** que el guardado (la actualización es atómica: de dos aserciones con el mismo contador gana una). Una clave ya registrada no se registra de nuevo (`IOS_KEY_EXISTS`): tras mandar la attestation una vez, la app usa aserciones.

**Auditoría.** Cada verificación en `shadow` y `enforce` deja `APP_ATTESTATION_VERIFIED` o `APP_ATTESTATION_FAILED` con `clientId`, `mode`, `origin: native` y un **código de motivo** (nunca el token ni la clave): `ATTEST_MISSING`, `ATTEST_MALFORMED`, `ANDROID_PACKAGE`, `ANDROID_NONCE`, `ANDROID_STALE`, `ANDROID_NOT_RECOGNIZED`, `ANDROID_CERT`, `ANDROID_DEVICE_INTEGRITY`, `ANDROID_TOKEN`, `ANDROID_REPLAY`, `ANDROID_NO_SERVICE_ACCOUNT`, `OUTBOUND_*`, `ATTEST_NONCE`, `ATTEST_RPID`, `ATTEST_COUNTER`, `ATTEST_AAGUID`, `ATTEST_KEY_MISMATCH`, `ATTEST_KEY_ID`, `CHAIN_*`, `IOS_KEY_EXISTS`, `IOS_KEY_UNKNOWN`, `ASSERT_SIGNATURE`, `ASSERT_COUNTER`. Un intento rechazado en `enforce` cuenta como intento fallido del flujo (5 cierran el flujo y limitan las llamadas a Google por flujo); un 503 no cuenta.

> **Límites honestos.** La atestación **sube el costo** de un atacante que usa un cliente falso, un emulador o una app reempaquetada, pero **no lo hace imposible**: un dispositivo comprometido con un verdicto válido, un servicio de "farm" de dispositivos reales o una app legítima manejada por un script siguen pasando. Es una señal más junto a la contraseña, el captcha y el MFA, no un reemplazo. Play Integrity necesita una **cuenta de servicio** de Google configurada y tiene **cuota** diaria en el proyecto de Google Cloud; si se agota, en `enforce` el login nativo Android responde 503. App Attest no existe en todos los dispositivos ni en simuladores (la app debe tener un camino alternativo si `DCAppAttestService.isSupported` es falso, y en `enforce` ese dispositivo no podrá entrar). Empezá en `shadow`, mirá la auditoría y recién después pasá a `enforce`.

#### Token por atestación de la app

Para que una app oficial llame a una API **sin usuario** (catálogo, configuración, alta) sin llevar un secreto en el binario. El cliente debe ser **nativo**, tener `urn:guardian:grant-type:app-attestation` en `grantTypes` (ninguno lo tiene por defecto) y `attestation.mode` en `shadow` o `enforce`. Flujo completo en [5.21](05-flujos.md#521-grant-de-atestación-de-app).

`POST /v1/native/attestation/challenge` (JSON):

```json
{ "client_id": "cl_EXAMPLE" }
```

```json
{ "challenge": "aBc...70_caracteres_base64url", "expires_in": 120 }
```

El desafío va ligado al cliente, vence a los 120 s y sirve **una sola vez**: cada intento de canje que llega a verificar la prueba lo consume, también si la prueba es mala. Todo cliente que no pueda usar el grant (inexistente, web, sin el grant, atestación apagada, inactivo) recibe el mismo `403 unauthorized_client`.

```bash
curl -sS https://auth.example.com/oauth2/token \
  -d grant_type=urn:guardian:grant-type:app-attestation \
  -d client_id=cl_EXAMPLE -d challenge=aBc...EXAMPLE \
  -d platform=android --data-urlencode integrity_token=EXAMPLE_TOKEN \
  -d scope=catalog:read
# iOS: -d platform=ios --data-urlencode key_id=... y --data-urlencode attestation_object=... (primera vez)
#      o --data-urlencode assertion=... (siguientes)
```

```json
{ "access_token": "eyJ...", "token_type": "Bearer", "expires_in": 600, "scope": "catalog:read" }
```

| Caso                                                         | Respuesta                                     |
| ------------------------------------------------------------ | --------------------------------------------- |
| Cliente desconocido o no público                             | 401 `invalid_client`                          |
| Sin el grant, no nativo o atestación en `off`                | 400 `unauthorized_client`                     |
| Falta `challenge` o `platform`, o `platform` desconocida     | 400 `invalid_request`                         |
| Desafío vencido, reusado, alterado o de otro cliente         | 400 `invalid_grant`                           |
| Prueba ausente, mal formada o inválida (`enforce`)           | 400 `invalid_grant`                           |
| Play Integrity no responde o no está configurado (`enforce`) | 503 `temporarily_unavailable`                 |
| `scope` fuera de los del cliente / audiencia no registrada   | 400 `invalid_scope` / `invalid_target`        |
| Límite por IP o por cliente                                  | 429 `temporarily_unavailable` + `Retry-After` |

> **Límites y DPoP.** Por IP cuentan todos los intentos (`APP_ATTESTATION_IP_RATE_LIMIT`). Por cliente solo cuentan los canjes rechazados (`APP_ATTESTATION_CLIENT_FAILURE_LIMIT`, 60/min): agotado ese cupo, el 429 va solo a las IPs que fallaron en la ventana, y las IPs limpias siguen verificando. `APP_ATTESTATION_CLIENT_RATE_LIMIT` es un tope duro opcional de todos los intentos (0 = apagado, el default). Con la cabecera `DPoP` el token sale ligado (`token_type: DPoP`, `cnf.jkt`), igual que en los otros grants.

> **`shadow` no prueba nada.** En `shadow` el token se emite aunque la verificación falle (o no haya prueba), con `att_verdict: "fail"`. Sirve para medir antes de pasar a `enforce`. Una API que quiera confiar en el token tiene que exigir `att_verdict === "pass"` o no otorgar nada sensible mientras el cliente esté en `shadow`.

#### Canje del code

```bash
curl -sS https://auth.example.com/oauth2/token \
  -d grant_type=authorization_code -d client_id=cl_EXAMPLE \
  -d code=AbC...EXAMPLE -d redirect_uri=com.example.app:/oauth2redirect \
  -d code_verifier=VERIFIER_DE_LA_APP
```

El descubrimiento (`/.well-known/openid-configuration`) **no** publica este endpoint: no es parte de ningún estándar y el repo no define extensiones propias en la metadata; la app lo conoce por configuración.

### Registro, verificación y reset: /v1/tenants/:slug/*

`:slug` es el slug del tenant. Requieren `Origin`/`Sec-Fetch-Site` válidos y rate limit estricto. Las respuestas son idénticas exista o no la cuenta (anti-enumeración).

| Ruta                           | Cuerpo                                                                                                                                                                     | Respuesta                                                                                                                                                                                                                                                  |
| ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| GET `/register-fields`         | n/a                                                                                                                                                                        | `{ fields }`: campos extensibles `editableBy: self` **obligatorios** que pide el alta (404 si el registro está apagado)                                                                                                                                    |
| GET `/legal`                   | n/a                                                                                                                                                                        | `{ "documents": [...] }` vigentes (mismo formato que `terms`, bloqueantes e informativos). **404** si el registro está apagado                                                                                                                             |
| POST `/register`               | `email` (máx. 254), `password` (máx. 512), `displayName?` (máx. 100), `acceptedDocuments?` (ids públicos, hasta 10), `attributes?` (atributos `editableBy: self`, cap. 15) | `202 {}`. Captcha de acción `register` si el tenant lo exige. Con documentos obligatorios vigentes, **422** `TERMS_REQUIRED` (`reasons: ["documents"]`) si `acceptedDocuments` no los cubre todos; se exige igual exista o no la cuenta (anti-enumeración) |
| POST `/verify-email`           | `token` (16 a 128)                                                                                                                                                         | `204`                                                                                                                                                                                                                                                      |
| POST `/password-reset/request` | `email`                                                                                                                                                                    | `202 {}`. Captcha de acción `reset` si el tenant lo exige. El token y el correo se emiten fuera de la respuesta (el tiempo no revela si la cuenta existe)                                                                                                  |
| POST `/password-reset/confirm` | `token` (16 a 128), `password` (máx. 512)                                                                                                                                  | `204`                                                                                                                                                                                                                                                      |

La contraseña nueva se valida contra la política (largo, HIBP si `HIBP_ENABLED`): si no cumple, **422** con `{code, reasons}`. TTL de los tokens: `EMAIL_VERIFICATION_TTL_SECONDS` y `PASSWORD_RESET_TTL_SECONDS`.

```bash
curl -s https://auth.example.com/v1/tenants/acme/register \
  -H "Content-Type: application/json" -H "Origin: https://login.example.com" -H "X-Captcha-Token: EXAMPLE" \
  -d '{"email":"ana@example.com","password":"EXAMPLE-password-1","displayName":"Ana"}'
```

---

## 7. Sesión y BFF

Patrón BFF: los tokens nunca pasan por JavaScript. Detalle en [05-flujos.md](05-flujos.md).

### GET /v1/bff/login

Inicia el login de un SPA con BFF; es una navegación de primer nivel (GET). Query:

| Parámetro               | Detalle                                                                                                           |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `client_id`             | Cliente **público** con `cookieSession` y grant `authorization_code` (si no, `invalid_client`)                    |
| `return_to`             | Ruta interna a la que volver: empieza con una sola `/` y tiene hasta 512 caracteres (`^/(?!/)…`); por defecto `/` |
| `acr_values`, `max_age` | Opcionales, para step-up (`^[A-Za-z0-9:._ -]{1,256}$` y entero de hasta 6 dígitos)                                |

Un `redirect_uri` registrado del cliente debe tener path `/v1/bff/callback` y coincidir con el host de la request. Genera `state` y verificador PKCE, los guarda en la cookie `__Host-gdn_bff` (HttpOnly, SameSite=Lax, 600 s) y responde `302` a `/oauth2/authorize`. Errores: 400 `invalid_request`, 401 `invalid_client`, 429.

### GET /v1/bff/callback

Recibe `code` y `state`, valida `state` contra la cookie, canjea el código con el verificador guardado y fija las cookies HttpOnly `__Host-gdn_at` (acceso) y `__Secure-gdn_rt` (refresh). Redirige `302` a `return_to` (o a una ruta de error si falló). Rate limit estricto.

### GET /v1/session/csrf

Entrega el token CSRF de la sesión actual. La cookie de acceso es HttpOnly, así que el SPA no puede leerla; pide acá el token y lo guarda **solo en memoria** para el header `X-CSRF-Token`. Acepta también un access token **vencido** con firma válida y sesión viva (si no, el SPA no podría renovar justo un token vencido).

```bash
curl -s https://auth.example.com/v1/session/csrf --cookie "__Host-gdn_at=EXAMPLE"
# {"csrfToken":"v1.xxxxx"}
```

Errores: 401 `invalid_token` (sin cookie, token inválido o sin `sid`). Las mutaciones por cookie (`/oauth2/token` con refresh, `/oauth2/logout`, `/v1/me/*`) exigen `X-CSRF-Token` y `Origin`.

---

## 8. Cuenta propia: /v1/me/*

"Mi cuenta" de login-ui. Todas son self-service: el guard global autentica al usuario (Bearer con audiencia `SELF_API_AUDIENCE`, por defecto `<issuer>/v1/me`, o cookie BFF con CSRF + Origin) y la ruta actúa sobre ese usuario; **no hay `:userId`**. Las mutaciones tienen rate limit estricto.

Las operaciones de factores exigen reautenticación reciente (ventana de 600 s) y el cambio de contraseña, de 300 s. Si la sesión no alcanza, la respuesta es el step-up de RFC 9470:

```
HTTP/1.1 401
WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="urn:guardian:acr:2", max_age="300"

{"error":"insufficient_user_authentication","error_description":"Se requiere una autenticación más fuerte o más reciente."}
```

(Los parámetros del desafío dependen de la operación: `acr_values` y `max_age` indican lo que hay que pedir.) El cliente reinicia `/oauth2/authorize` (o `/v1/bff/login`) con esos valores.

| Método y ruta                          | Cuerpo                                     | Respuesta                                                |
| -------------------------------------- | ------------------------------------------ | -------------------------------------------------------- |
| GET `/v1/me`                           | n/a                                        | Perfil (abajo)                                           |
| PATCH `/v1/me`                         | `{displayName}` (1 a 100 caracteres)       | `{displayName}` (normalizado)                            |
| PATCH `/v1/me/attributes`              | `{attributes}` (solo `editableBy: self`)   | `{fields, values}` (abajo)                               |
| GET `/v1/me/legal`                     | n/a                                        | Términos aceptados y pendientes (abajo)                  |
| POST `/v1/me/factors/totp`             | n/a                                        | `{factorId, otpauthUri, secret}`                         |
| POST `/v1/me/factors/totp/confirm`     | `{factorId, code}`                         | `{recoveryCodes?}`                                       |
| POST `/v1/me/factors/otp`              | `{type: "email"\|"sms", phone?}`           | `{factorId, destination}`                                |
| POST `/v1/me/factors/otp/confirm`      | `{factorId, code}`                         | `{recoveryCodes?}`                                       |
| POST `/v1/me/factors/webauthn/options` | n/a                                        | Opciones WebAuthn                                        |
| POST `/v1/me/factors/webauthn/verify`  | `{response, label?}`                       | `{recoveryCodes?}`                                       |
| DELETE `/v1/me/factors/:factorId`      | n/a                                        | `204`                                                    |
| POST `/v1/me/recovery-codes`           | n/a                                        | `{recoveryCodes: [...]}` (regenera; se muestran una vez) |
| GET `/v1/me/sessions`                  | n/a                                        | `{items: [...]}`                                         |
| POST `/v1/me/sessions/revoke-others`   | n/a                                        | `{revoked: n}`                                           |
| DELETE `/v1/me/sessions/:sessionId`    | n/a                                        | `204` (si era la actual, limpia las cookies)             |
| POST `/v1/me/password`                 | `{currentPassword, newPassword}` (1 a 512) | `204`                                                    |

```bash
curl -s https://auth.example.com/v1/me -H "Authorization: Bearer EXAMPLE_ACCESS_TOKEN"
```

```json
{
  "subject": "usr_EXAMPLE",
  "email": "ana@example.com",
  "displayName": "Ana",
  "emailVerified": true,
  "hasPassword": true,
  "passwordExpiresAt": "2026-03-11T12:00:00.000Z",
  "passwordDaysRemaining": 10,
  "passwordExpiryWarning": true,
  "missingName": false,
  "tenant": { "id": "ten_EXAMPLE", "slug": "acme", "name": "Acme" },
  "permissions": ["orders:read"],
  "session": { "id": "ses_EXAMPLE", "acr": "urn:guardian:acr:2", "authTime": 1790000000 },
  "mfa": {
    "mode": "optional",
    "allowedFactors": ["totp", "otp", "webauthn"],
    "factors": [],
    "recoveryRemaining": 8,
    "passkeyLogin": true
  },
  "attributes": {
    "fields": [
      {
        "key": "nickname",
        "label": { "es": "Apodo", "en": "Nickname", "pt": "Apelido" },
        "type": "string",
        "required": false,
        "options": [],
        "maxLength": 12,
        "min": null,
        "max": null
      }
    ],
    "values": { "nickname": "ana" }
  }
}
```

`attributes` (oleada 22) lleva **solo** los campos extensibles que el tenant declaró `editableBy: self` y su valor; los de administración no se ven. Vacío si no hay ninguno. Es lo que lee `sessionAttributes` de `guardian-react`.

#### PATCH /v1/me/attributes: editar los datos adicionales

Cuerpo `{ "attributes": { "nickname": "anita", "pais": null } }`: parche (un campo con `null` se borra salvo que sea obligatorio). Responde `200 { fields, values }` con lo vigente. Solo acepta los campos `editableBy: self`: editar otro es **422** `ATTRIBUTES_INVALID` con la razón `<clave>.readonly`, una clave no declarada `<clave>.unknown`, y el resto de las razones cerradas por campo de [15.2.3](15-extender-guardian.md). Límite de tasa estricto; queda auditado (`me.attributes.update`) y emite `user.updated` con los atributos.

Vencimiento de la contraseña: `passwordExpiresAt` y `passwordDaysRemaining` aparecen solo si `PASSWORD_MAX_AGE_DAYS` > 0 y la cuenta tiene contraseña local; `passwordExpiryWarning` es `true` cuando además `PASSWORD_EXPIRY_WARNING_DAYS` > 0 y quedan esos días o menos (es lo que usa "Mi cuenta" para su banner). `missingName` es `true` si `displayName` es nulo o está en blanco.

#### GET /v1/me/legal: términos aceptados

Solo lectura (la aceptación se hace en el login). Devuelve qué versiones de los documentos legales aceptó **esta** persona y cuándo, y lo que le falta aceptar; no expone a nadie más.

```bash
curl -s https://auth.example.com/v1/me/legal -H "Authorization: Bearer EXAMPLE_ACCESS_TOKEN"
```

```json
{
  "accepted": [
    {
      "documentId": "Hq7yXc2VnT0aPbLm9RkWe",
      "type": "terms",
      "version": 1,
      "acceptedAt": "2027-01-02T03:04:05.000Z",
      "current": false
    }
  ],
  "pending": [
    {
      "id": "Wm2vK8pQrT4xYn6LcJdAe",
      "type": "terms",
      "version": 2,
      "required": true,
      "effectiveFrom": "2027-02-01T00:00:00.000Z",
      "content": { "es": { "url": "https://example.com/terminos" } }
    }
  ]
}
```

`current: false` indica que hay una versión más nueva vigente de ese tipo. `pending` son los obligatorios vigentes sin aceptar: se piden al iniciar sesión. **Claims:** la aceptación **no** agrega claims al `id_token` ni a `userinfo` (no existe un patrón de claims por tenant para esto y agregarlo filtraría el estado legal a todos los clientes); quien lo necesite consume el evento `consent.accepted` ([capítulo 14](14-eventos-webhooks.md)) o consulta la API de administración.

#### PATCH /v1/me: editar el nombre

Autoservicio del **nombre para mostrar**; el email **no** se edita desde acá (un campo desconocido, como `email`, da 400: `forbidNonWhitelisted`). Rate limit estricto; no exige step-up (no es una operación sensible).

```bash
curl -s -X PATCH https://auth.example.com/v1/me \
  -H "Authorization: Bearer EXAMPLE_ACCESS_TOKEN" -H "Content-Type: application/json" \
  -d '{"displayName":"  Ana   María  O'"'"'Neil-Pérez "}'
# {"displayName":"Ana María O'Neil-Pérez"}
```

El valor se normaliza (NFC, recorte y colapso de espacios) y se valida: de 1 a 100 caracteres, que empiecen con letra o número y contengan solo letras, marcas, números, espacios y `. , ' ’ _ -`. Sin caracteres de control, sin `<` `>` ni símbolos: da **400** si no cumple. El cambio queda auditado como `me.profile.update` (éxito o `DISPLAY_NAME_INVALID`) y en la auditoría de datos (la tabla `user` ya tiene el trigger).

> **JIT y nombre editado.** En las cuentas aprovisionadas por JIT (federación, LDAP, verificador remoto), el IdP aporta el nombre **solo al crear la cuenta**: los logins siguientes re-sincronizan los claims mapeados (reglas `map`) pero no `displayName`. Por eso el nombre editado en "Mi cuenta" se conserva. Si en el futuro se re-sincroniza el nombre desde el IdP en cada login, esa edición podría pisarse; hoy no hay un flag para eso porque no hace falta.

Cada elemento de `sessions.items`: `{id, client, createdAt, lastSeenAt, authTime, expiresAt, acr, amr, current}`. Errores: 401 (sin sesión o step-up), 403 (CSRF/Origin), 400 (validación, código incorrecto), 404 (factor o sesión ajena o inexistente), 422 (contraseña nueva que no cumple la política), 429.

---

## 9. Cliente M2M y credenciales

Los consumers (modelo "API Client") se administran por la API de administración ([04b-api-administracion.md](04b-api-administracion.md)). Estos endpoints los consume el propio cliente o un resource server que valida credenciales de otros.

### GET /v1/client/whoami

Cualquier modo habilitado (`basic`, `api_key`, `client_credentials`, `signed`). Sirve para comprobar con qué modo y scopes lo ve guardian.

```bash
curl -s https://auth.example.com/v1/client/whoami -H "x-api-key: gdn_live_EXAMPLE_NOT_A_REAL_KEY"
```

```json
{
  "clientId": "svc-reports",
  "tenantId": "ten_EXAMPLE",
  "mode": "api_key",
  "scopes": ["reports:read"],
  "profile": "integrator"
}
```

Errores: 401 (credencial ausente o inválida; misma respuesta e igual tiempo exista o no el cliente), 403 (IP fuera de `allowedIps`, modo no habilitado, perfil), 429 (rate limit del cliente, con `Retry-After`).

### POST /v1/credentials/verify

Verificación remota de credenciales: un resource server pregunta si una credencial presentada es válida, con la **misma cadena** que autentica a un API Client. Requiere el scope `credentials:verify`. Cuerpo según `type`; cualquier campo no listado es 400 (`UNKNOWN_FIELD`):

| `type`    | Campos                                                                                                   | Validación                                                  |
| --------- | -------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| `api_key` | `credential` (1 a 4096, sin caracteres de control)                                                       | Clave GAK-1                                                 |
| `basic`   | `credential` (1 a 4096)                                                                                  | `client_id:secret`                                          |
| `grs1`    | `kid` (`^[A-Za-z0-9._~-]{1,64}$`), `scheme`, `canonical` (1 a 8192), `signature` (base64url, hasta 4500) | Firma GRS-1                                                 |
| todos     | `client_ip?`                                                                                             | Literal IP (hasta 45 caracteres), para evaluar `allowedIps` |

```bash
curl -s https://auth.example.com/v1/credentials/verify \
  -H "Authorization: Bearer EXAMPLE_ACCESS_TOKEN" -H "Content-Type: application/json" \
  -d '{"type":"api_key","credential":"gdn_live_EXAMPLE_NOT_A_REAL_KEY","client_ip":"203.0.113.10"}'
```

```json
{
  "active": true,
  "type": "api_key",
  "client_id": "svc-reports",
  "sub": "svc-reports",
  "tenant": "ten_EXAMPLE",
  "scopes": ["reports:read"],
  "status": "active",
  "kid": "k_EXAMPLE",
  "profile": "integrator",
  "exp": 1790003600,
  "cache_ttl": 60
}
```

`cache_ttl` es cuánto puede cachear el resultado el resource server (segundos; tope `CLIENT_CACHE_SECONDS`). **Todo rechazo de la credencial es `200 {"active": false}`** (anti-enumeración); 400 solo para un pedido mal formado; 429 con `Retry-After` por el rate limit del cliente verificado o por agotar el presupuesto de rechazos del resource server; 503 si falla el store de nonces. La respuesta lleva `Cache-Control: no-store`.

### POST /v1/email-rules/evaluate

Pregunta si un email está permitido por un **ruleset de email** del tenant del cliente (p. ej. "¿puede registrarse esta dirección en mi sistema?"). Se autentica como API Client (Basic, API key, GRS-1 o Bearer `client_credentials`) con el scope **`email-rules:evaluate`**. El cliente solo ve los rulesets de **su** tenant: uno ajeno, inexistente o borrado es el mismo `404`; y si el ruleset define **dueños** (`ownerClients`), un cliente que no esté en la lista recibe también ese mismo `404` genérico. Los rulesets se administran en [4b, sección 21](04b-api-administracion.md#21-reglas-de-email-por-tenant) y en la pantalla de [reglas de email](06-pantallas.md#reglas-de-email--admin-email-rules).

Cuerpo (todo campo no listado es 400): `ruleset` (el `code` del ruleset, `^[a-z0-9]+(-[a-z0-9]+)*$`, hasta 64) y `email` (hasta 512 caracteres).

```bash
curl -s https://auth.example.com/v1/email-rules/evaluate \
  -u "svc-altas:EXAMPLE_SECRET" -H "Content-Type: application/json" \
  -d '{"ruleset":"alta-usuarios","email":"Ana.Perez@Example.COM"}'
```

```json
{
  "decision": "allow",
  "reason": "rule",
  "matchedBy": "rule",
  "ruleId": "r_EXAMPLE",
  "version": 7,
  "normalizedEmail": "Ana.Perez@example.com",
  "canonicalEmail": "Ana.Perez@example.com",
  "cacheTtl": 300
}
```

Con el ruleset en `aliasPolicy: "deny"` y el email `ana+promo@example.com`:

```json
{
  "decision": "deny",
  "reason": "alias-not-allowed",
  "matchedBy": "alias-policy",
  "version": 8,
  "normalizedEmail": "ana+promo@example.com",
  "canonicalEmail": "ana@example.com",
  "cacheTtl": 60
}
```

| Campo                               | Significado                                                                                                                                                                                                                     |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `decision`                          | `allow` o `deny`.                                                                                                                                                                                                               |
| `reason`                            | `rule` (decidió una regla), `default` (ninguna coincidió: rige el default del modo), `malformed` (el email no es válido), `ruleset-suspended` o `alias-not-allowed` (política de alias `deny`). Se conserva por compatibilidad. |
| `matchedBy`                         | Qué mecanismo decidió: `alias-policy`, `rule`, `default`, `malformed` o `ruleset-suspended`. Los clientes anteriores lo ignoran.                                                                                                |
| `normalizedEmail`, `canonicalEmail` | Dirección normalizada (dominio en minúsculas/punycode) y su **forma canónica** (parte local sin `+etiqueta`, sin tocar los puntos); `null` si el email es malformado. Contienen datos personales: no los registres.             |
| `ruleId`                            | Id público de la regla que decidió; solo con `reason: "rule"`. Es para diagnóstico interno: **no se lo muestres al usuario final**.                                                                                             |
| `version`                           | Sube con cada cambio del ruleset o de sus reglas: usala como clave de caché.                                                                                                                                                    |
| `cacheTtl`                          | Segundos que conviene cachear: 300 si es allow, 60 si es deny, 15 si el ruleset está suspendido.                                                                                                                                |

**Semántica.** (1) Si el ruleset está **suspendido** es un interruptor de emergencia: responde `allow` con `ruleset-suspended`, sin mirar el email. (2) El email se **normaliza**: recorte de bordes, exactamente un `@`, parte local de 1 a 64 octetos (no se modifica ni se pasa a minúsculas), total de hasta 254, dominio en minúsculas sin punto final, IDN convertido a punycode y sintaxis de hostname con al menos dos etiquetas; si no cumple, `deny` con `malformed`. (3) **Política de alias**: con `aliasPolicy: "deny"`, un email cuya parte local tiene `+` se rechaza (`alias-not-allowed`, `matchedBy: "alias-policy"`) **antes** de evaluar las reglas; con `allow` (el default de los rulesets existentes) no pasa nada especial. (4) Candidatas: reglas activas, no borradas y vigentes (`[validFrom, validUntil)`). (5) Orden: prioridad ascendente, a igual prioridad `deny` antes que `allow`, luego id. (6) La **primera coincidencia** decide; cada regla de `target: email` se compara contra el email **original** y contra su forma **canónica** (la coincidencia de cualquiera de los dos cuenta; `not_equals` exige que **ninguno** coincida). (7) Sin coincidencia: `allowlist` niega y `denylist` permite. Las regex corren con RE2 (sin retroceso) y fallan cerrado: una `allow` con regex inválida no habilita nada y una `deny` inválida bloquea.

Errores: 400 (cuerpo mal formado), 401 (credencial ausente o inválida), 403 (falta el scope), 404 (ruleset de otro tenant, inexistente o borrado), 429 (rate limit del cliente, con `Retry-After`: el mismo `rateLimitPerMinute` y `burst` del API Client y el throttler global). La respuesta lleva `Cache-Control: no-store`: el que cachea es el cliente (ver [9.6.1](09-librerias-node.md#961-reglas-de-email) y [Java](08-librerias-java.md#reglas-de-email-en-java)).

### GET /v1/credentials/status

Scope `credentials:read`. Query: **exactamente uno** de `kid` o `clientId` (si vienen los dos o ninguno, 400).

```bash
curl -s "https://auth.example.com/v1/credentials/status?kid=k_EXAMPLE" -H "Authorization: Bearer EXAMPLE_ACCESS_TOKEN"
```

```json
{
  "clientId": "svc-reports",
  "kid": "k_EXAMPLE",
  "status": "active",
  "generation": 2,
  "env": "live",
  "masterKeyVersion": 1,
  "tenant": "ten_EXAMPLE",
  "scopes": ["reports:read"],
  "graceUntil": null,
  "expiresAt": "2027-06-01T00:00:00.000Z"
}
```

`status`: `active`, `suspended`, `revoked` o `expired`. Es 404 si no existe **o es de otro tenant**.

### GET /v1/credentials/revocations

Scope `credentials:read`. Feed paginado de eventos del tenant del llamador. Query: `since` (entero ≥ 0, devuelve `seq` mayores) y `limit` (1 a 500).

```json
{
  "events": [
    {
      "seq": 41,
      "type": "credential.revoked",
      "tenantId": "ten_EXAMPLE",
      "clientId": "svc-reports",
      "kid": "k_EXAMPLE",
      "reason": "compromised",
      "at": "2026-12-13T10:00:00.000Z"
    }
  ],
  "nextSince": 41
}
```

Tipos: `credential.revoked`, `credential.rotated`, `secret.rotated`, `client.suspended`, `client.revoked`, `client.deleted`, `client.updated`.

### GET /v1/credentials/revocations/stream

Mismo feed por Server-Sent Events. Scope `credentials:read`. Reanuda con `Last-Event-ID` o `?since=`; sin ninguno empieza "desde ahora". Emite `retry: 2000`, un comentario `: ping` cada `SSE_HEARTBEAT_SECONDS`, eventos `revocation` con el JSON de arriba y `event: reconnect` a los 900 s, momento en que el cliente debe reconectar. El stream se corta solo si el evento revoca o termina la credencial propia del validador.

```
id: 41
event: revocation
data: {"seq":41,"type":"credential.revoked",...}
```

Con Redis, el stream funciona entre réplicas; sin Redis, solo ve eventos de su propio pod.

---

## 10. Captcha

El widget (`@josepanz/guardian-captcha-widget`, ver [09-librerias-node.md](09-librerias-node.md)) usa `issue`, `solve` y `redeem` desde un iframe aislado; el backend del sitio verifica con `siteverify`. Los flujos están en [05-flujos.md](05-flujos.md). Todos son públicos, con rate limit propio por familia y errores genéricos. `action` debe cumplir `^[a-z][a-z0-9_-]{0,31}$`.

**Rate limit.** Los cuatro endpoints (`issue`, `solve`, `redeem`, `siteverify`) tienen límite propio por minuto e IP, independiente del límite global y del de formularios: `CAPTCHA_ISSUE_RATE_LIMIT` (`issue`), `CAPTCHA_REDEEM_RATE_LIMIT` (`solve` y `redeem`) y `CAPTCHA_SITEVERIFY_RATE_LIMIT` (`siteverify`); ver [3. Configuración](03-configuracion.md). Además, la escalera de riesgo sube la dificultad con los fallos recientes de esa IP (hash con fecha) y el sitio. Cada sitio puede sumar un límite propio **opcional** por IP (`rateLimit.issuePerMinute`, `redeemPerMinute` y `siteverifyPerMinute`, ver [4b §8](04b-api-administracion.md)): sin configurarlo rige solo el global; al superarlo el endpoint responde **429** con `Retry-After` (segundos hasta que cierre la ventana de 60 s). El contador es distribuido si hay Redis y, sin él, por pod. Cuenta también los sellos inválidos, que es justo lo que hace un ataque.

**Escalada por volumen (`escalation`).** Un bot que resuelve nunca falla, así que el puntaje por fallos no lo frena. Cada sitio cuenta los intentos (cada `issue`) por IP (hash con fecha) en una ventana fija (default 600 s): cada `everyAttempts` (default 10) sube un escalón de la escalera, pasado el último se sirve el gateway (si el sitio lo tiene) o el tope local con PoW al máximo, desde `requireGatewayAt` (default 20) se exige el gateway, y desde `blockAt` (opcional) `issue`, `solve` y `redeem` responden **429** con `Retry-After` hasta el fin de la ventana. La PoW es un costo, no una prueba de humanidad: en alta y login configurá un gateway. Detalle, diagrama y ejemplos en [4b §8.3](04b-api-administracion.md). El widget muestra el tiempo de espera y reintenta solo al vencer `Retry-After` ([9.7](09-librerias-node.md)).

### Flujo completo con la casilla

```mermaid
sequenceDiagram
  autonumber
  participant W as Widget (iframe)
  participant S as auth-server
  participant B as Backend del sitio
  W->>S: POST issue (sitekey, host, action)
  S-->>W: challenge firmado + interaction click|auto (+ kind, params)
  alt interaction = click
    W->>W: muestra la casilla (el desafío no arranca hasta el click)
    Note over W: mide retraso del click, movimientos y webdriver
  end
  W->>W: resuelve el PoW (o el desafío escalado)
  W->>S: POST solve (challenge, answer)
  S-->>W: ticket (el desafío admite un solo intento)
  W->>S: POST redeem (ticket, signals)
  alt claim click sin interacted=true, o riesgo de señales >= 100
    S-->>W: 403 (evento failed: click_required o risk_signals)
  else canje válido
    S-->>W: token GCT-1 de un solo uso
  end
  W->>B: token (X-Captcha-Token / campo del formulario)
  B->>S: POST siteverify (secret, response)
  S-->>B: success + metadata
```

### POST /captcha/v1/issue

Pide un desafío. Cuerpo: `sitekey` (1 a 128), `host` (hostname de la página, 1 a 253, validado contra los del sitio), `action?`, `locale?` (`^[a-z]{2}$`), `hp?` (campo señuelo; un humano lo deja vacío), `cdata?` (dato del integrador, `^[A-Za-z0-9_.:+/=-]{1,255}$`; viaja firmado hasta el token y `siteverify` lo devuelve. No es secreto: el payload del token es legible).

```bash
curl -s https://auth.example.com/captcha/v1/issue -H "Content-Type: application/json" \
  -d '{"sitekey":"EXAMPLE_SITEKEY","host":"app.example.com","action":"login","locale":"es"}'
```

```json
{
  "challenge": "EXAMPLE_OPAQUE_CHALLENGE",
  "kind": "pow",
  "level": 0,
  "expiresAt": 1790000060,
  "params": { "difficulty": 18 }
}
```

`kind` es el tipo de desafío (`pow`, `arithmetic`, `riddle`, `slider`, `gateway` o `bypass`); `level` es el escalón de la escalera de riesgo. `interaction` es `click` si el widget debe mostrar la casilla "No soy un robot" antes de resolver, o `auto` si no (según `interaction.clickMode` del sitio: `never`, `always` o `risk`; con `risk` se exige si el puntaje del escalón alcanza `interaction.riskThreshold` o si el cliente es sospechoso: sin `User-Agent`, `User-Agent` headless o sin `Accept-Language`). Esas dos cabeceras solo se leen para decidir; no se guardan. El desafío firmado registra el requisito (`claim`): el canje sin interacción válida falla. Un sitio suspendido con `onSuspended: bypass` responde `kind: "bypass"` (ver más abajo). Errores: 400, 404 o respuesta genérica si el sitekey o el host no son válidos (también 404 para un sitio suspendido con `onSuspended: reject`), 429.

### POST /captcha/v1/solve

Cuerpo: `sitekey`, `challenge` (1 a 4096), `answer` (obligatorio; el tipo depende de `kind`), `hp?`. Responde `{ "success": true, "ticket": "..." }` o `{ "success": false, "next": { ...nuevo desafío... } }` (el siguiente escalón; sin `next` si no hay).

#### Desafío `gateway` (proveedor externo)

El desafío `gateway` trae `params: { provider, siteKey, scriptUrl, action, cdata, providerRender, appearance? }`. `providerRender` es `frame` (default: el widget dibuja al proveedor dentro del iframe de guardian) o `host` (lo dibuja en la página del sitio); sale de `config.widget.providerRender`. `appearance` (`always`, `interaction-only` o `execute`) solo está si el sitio definió `gateway.appearance`. El `params.cdata` es del protocolo entre widget y proveedor (id del desafío) y no tiene relación con el `cdata` del integrador. **Convención:** el widget renderiza el proveedor con la `action` fija `guardian-captcha` y `cdata` = el id del desafío (`params.cdata`); solo Turnstile los admite y los devuelve, hCaptcha y reCAPTCHA los ignoran. La `answer` es `{ "token": "<token del proveedor>" }`. El servidor lo confirma contra el `siteverify` del proveedor y, además de `success: true`, **exige**:

| Campo del proveedor | Regla                                                                                                                                                                                                                                                                                                                            | `errorCode` del evento      |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------- |
| `hostname`          | Obligatorio. Debe ser el host firmado en el desafío **y** estar entre los hosts permitidos del sitio (mismo comodín `*.dominio`). Con `widget.providerRender: "frame"` (default) también vale el hostname del propio servidor de captcha (el proveedor corre en el iframe de guardian); con `"host"` **no**: solo los del sitio. | `gateway-hostname-mismatch` |
| `action`            | Si el proveedor la devuelve (no vacía), debe ser `guardian-captcha`.                                                                                                                                                                                                                                                             | `gateway-action-mismatch`   |
| `cdata`             | Si el proveedor lo devuelve (no vacío), debe ser el id del desafío: liga el token del proveedor a este desafío.                                                                                                                                                                                                                  | `gateway-cdata-mismatch`    |
| `score` (reCAPTCHA) | Si lo devuelve, debe ser mayor o igual a `gateway.minScore` (0 a 1, default 0,5).                                                                                                                                                                                                                                                | `gateway-low-score`         |

Cada incumplimiento es un **fallo**: no hay ticket, la IP suma un fallo para la escalera de riesgo y queda un evento `failed` con ese `errorCode`. Nunca se registra el token del proveedor.

#### Fallo del proveedor en el navegador (`providerFailed`)

Si el script del proveedor no carga, da error, vence el token o no responde, el widget contesta el `solve` con `{ "unavailable": true, "providerFailed": "<motivo>" }`. Motivos: `turnstile-load-failed`, `hcaptcha-load-failed`, `recaptcha-load-failed`, `provider-error`, `provider-expired` y `host-unavailable` (el script no terminó de cargar en 15 s). Es una afirmación del cliente: **nunca aprueba**.

- Con `gateway.failover: true`, el servidor responde `{ "success": false, "next": {...} }` con un desafío **local endurecido**: PoW con los bits del máximo del sitio más `gateway.clientFailoverExtraBits` (default 2, tope 24), `interaction: "click"` (casilla forzada), suma un fallo a la IP y deja el evento `failed` con `errorCode: gateway-client-failover`. En las métricas ese desafío cuenta en el nivel `failover`. Se resuelve y se canjea como cualquier otro, y su canje exige la casilla.
- **Cupo:** el servidor solo acepta esta declaración si el volumen de la IP es menor que `escalation.everyAttempts` y quedan usos de `escalation.failoverQuota` (default 2) en la ventana. Si no, responde `{ "success": false, "next": {...} }` con un desafío `gateway` nuevo (el widget vuelve a mostrar el proveedor) y deja el evento `failed` con `errorCode: gateway-client-failover-denied`.
- Con `gateway.failover: false`, **rechazo**: `{ "success": false }` sin `next` (evento `errorCode: unavailable`, también suma un fallo).

El informe viaja en `solve` (es la llamada que ya lleva la respuesta del desafío `gateway`); `issue` y `redeem` no lo reciben. Un motivo desconocido se ignora y, al no haber token, el `solve` falla como un token ausente. Si el que no responde es el **servidor** del proveedor (timeout, 5xx), con failover se cae al motor local en su escalón más alto, sin endurecer (evento `gateway_unavailable`).

### POST /captcha/v1/redeem

Cuerpo: `sitekey`, `ticket` (1 a 4096) y `signals?`. Canjea el ticket por el **token de un solo uso** GCT-1 que el formulario manda al backend.

`signals` son las señales de interacción que mide el widget. Se validan por rango en el servidor (un valor fuera de rango o una clave desconocida es **400**) y **no se les cree**: solo suman al puntaje de riesgo, y el timing lo sigue decidiendo el reloj del servidor.

| Señal          | Tipo    | Rango     | Qué es                                                              |
| -------------- | ------- | --------- | ------------------------------------------------------------------- |
| `interacted`   | boolean | —         | El click vino de un evento de confianza (`isTrusted`)               |
| `clickDelayMs` | entero  | 0..600000 | Ms desde que se mostró la casilla hasta el click                    |
| `pointerMoves` | entero  | 0..10000  | Movimientos del puntero antes del click (tope)                      |
| `webdriver`    | boolean | —         | `navigator.webdriver === true`                                      |
| `solveMs`      | entero  | 0..600000 | Ms que tardó el cliente en resolver (para el puntaje, no el timing) |

Reglas del canje: si el desafío exigió click (`interaction: "click"`) y no llega `interacted: true`, responde **403** (evento `failed`, `errorCode: click_required`). Cada señal presente suma su peso de `scoring` (`webdriver`, `clickSkipped`, `clickTooFast` si el click tardó menos de 150 ms, `noPointerMoves`, `solveTooFast` si el cliente declara menos de la mitad del tiempo mínimo humano del tipo; ver [4b §8](04b-api-administracion.md)). Con un puntaje de señales de 100 o más, **403** (`risk_signals`); si alcanza `interaction.riskThreshold` el canje pasa pero esa IP suma un fallo y la próxima emisión escala. El ticket se consume en el intento (un segundo canje es 403).

```json
{ "token": "EXAMPLE_GCT1_TOKEN", "expiresAt": 1790000300 }
```

### POST /captcha/v1/siteverify

Compatible con Turnstile. Lo llama el **backend del sitio**, no el navegador. Cuerpo form-urlencoded o JSON: `secret` (hasta 512, la secreta del sitio), `response` (el token, hasta 4096), `remoteip?` (hasta 64), `idempotency_key?` (hasta 256), `remoteua?` (User-Agent del cliente final, hasta 2048; se guarda recortado a 512 y de él salen `browser` y `os` del evento, si el sitio guarda el User-Agent).

Repetir una `idempotency_key` devuelve el mismo éxito para el mismo token: generala por verificación y **nunca** la tomes de un dato que controle el cliente final (como un `X-Request-Id` entrante), o el token deja de ser de un solo uso.

```bash
curl -s https://auth.example.com/captcha/v1/siteverify \
  -d secret=EXAMPLE_SITE_SECRET -d response=EXAMPLE_GCT1_TOKEN -d remoteip=203.0.113.10
```

```json
{
  "success": true,
  "challenge_ts": "2026-12-13T10:00:00.000Z",
  "hostname": "app.example.com",
  "error-codes": [],
  "action": "login",
  "cdata": "pedido-42",
  "metadata": { "kind": "pow", "level": 0, "provider": "local" }
}
```

El contrato de `siteverify` no cambia con el modo gateway ni con el failover endurecido: el token GCT-1 es el mismo (no distingue si el desafío fue el del proveedor o un PoW de respaldo). `metadata.bypass: true` aparece solo con el token de un sitio suspendido con `onSuspended: bypass` (`kind: "bypass"`). `cdata` es el que se mandó en `issue` (vacío si no hubo); `metadata.provider` es `local`, `turnstile`, `hcaptcha` o `recaptcha`.

#### Origen del cliente informado por un backend

Cuando quien llama es un backend (BFF) puede informar la IP y el User-Agent del cliente final con las cabeceras `x-guardian-client-ip` y `x-guardian-client-user-agent` en `siteverify` (y en `issue`, `solve` y `redeem` si hace de proxy). **Solo se creen** si la misma llamada trae la credencial de un API Client (Basic, `x-api-key`, Bearer M2M o GRS-1) del **mismo tenant** del sitio con el scope `captcha:forward-client-origin` (`captcha:*` también lo cubre). Sin eso se ignoran en silencio y la llamada sigue igual. Tienen prioridad sobre `remoteip` y `remoteua`; la IP debe ser una IPv4 o IPv6 válida. `TRUSTED_PROXIES` sigue decidiendo la IP de la conexión como antes.

```bash
curl -s https://auth.example.com/captcha/v1/siteverify \
  -u "$CLIENT_ID:$CLIENT_SECRET" \
  -H "x-guardian-client-ip: 203.0.113.10" -H "x-guardian-client-user-agent: Mozilla/5.0" \
  -d secret=EXAMPLE_SITE_SECRET -d response=EXAMPLE_GCT1_TOKEN
```

Un token inválido o ya usado responde `200` con:

```json
{ "success": false, "error-codes": ["timeout-or-duplicate"] }
```

`error-codes` posibles: `missing-input-secret`, `invalid-input-secret`, `missing-input-response`, `invalid-input-response`, `timeout-or-duplicate` (token ya usado o vencido), `internal-error`.

### GET /captcha/v1/api.js

Script del widget con la API de Turnstile (`render`, `reset`, `getResponse`, `remove`, `isExpired`, `execute`) y las opciones de modo del [capítulo 9](09-librerias-node.md#97-josepanzguardian-captcha-widget). `Cache-Control: public, max-age=300`, `Cross-Origin-Resource-Policy: cross-origin`. 503 si el bundle no está disponible.

### GET /captcha/v1/frame

Documento HTML del iframe aislado, con `frame-ancestors` armado con los hostnames del sitio (nunca `*`). Query: `sitekey` y `origin` (obligatorios; el hostname de `origin` debe estar entre los permitidos del sitio, si no **404**), `action?`, `locale?`, y tokens de tema `theme` (`light`, `dark` o `auto`), `primary` (`RRGGBB` sin `#`) y `radius` (0 a 24); más `mode` (`managed`, `non_interactive` o `invisible`; sin él rige `widget.mode` del sitio), `execution` (`render` o `execute`) y `size` (`normal`, `compact` o `flexible`), y `cdata?` (mismas reglas que en `issue`; el documento lo expone como `data-cdata`). El documento lleva además `data-provider-render`.

### Sitio suspendido (`onSuspended`)

Con `onSuspended: "reject"` (default) un sitio suspendido responde 404 en `issue`, `solve` y `redeem` y deja el evento `rejected-suspended`. Con `"bypass"` es un interruptor de emergencia para incidentes: `issue` devuelve `kind: "bypass"` sin desafío, el widget lo canjea igual (`solve` con `{}`) y `siteverify` responde `success: true` con `metadata.bypass: true`. Un token de bypass solo vale mientras el sitio siga suspendido con esa política; al reactivarlo deja de valer. Es una decisión de seguridad: **nadie se verifica mientras dure**. El cambio de `onSuspended` queda en la auditoría (`CAPTCHA_BYPASS_CHANGED`) y cada bypass en el log de eventos.

### GET /v1/tenants/:slug/captcha

Política de captcha del tenant para login-ui: qué acciones lo exigen y con qué sitekey. `no-store`; 404 si el tenant no existe.

```json
{
  "actions": {
    "login": { "siteKey": "EXAMPLE_SITEKEY" },
    "register": { "siteKey": "EXAMPLE_SITEKEY" }
  }
}
```

Las acciones que login-ui usa son `login`, `register` y `reset`. El token se manda en la cabecera `X-Captcha-Token`; si falta o es inválido, el guard rechaza con **403**.

---

## 11. Branding público y salud

### GET /v1/tenants/:slug/branding

Tokens públicos del tenant, ya validados y sin los textos de notificación. `Cache-Control: public, max-age=60`. Query opcional `screen` (un `screenId` del catálogo cerrado: `login`, `mfa`, `passkey`, `recovery`, `consent`, `account`, `error`, `logout`, las pantallas de la admin-console, `captcha-widget`, `email`, `sms`); con él se agregan `screen` y `resolved`, los tokens de esa pantalla ya mezclados sobre el global. Un `screen` fuera del catálogo es 400. Detalle de tokens y overrides en [../THEMING.md](../THEMING.md) y [06-pantallas.md](06-pantallas.md).

```bash
curl -s "https://auth.example.com/v1/tenants/acme/branding?screen=login"
```

```json
{
  "slug": "acme",
  "name": "Acme",
  "logoUrl": "https://cdn.example.com/logo.svg",
  "palette": {
    "light": {
      "primary": "#1d4ed8",
      "accent": "#0f766e",
      "bg": "#ffffff",
      "surface": "#f3f4f6",
      "text": "#111827",
      "muted": "#4b5563",
      "danger": "#b91c1c"
    }
  },
  "colorScheme": "auto",
  "radius": 8,
  "screen": "login",
  "resolved": { "radius": 8 }
}
```

### GET /v1/platform/branding

Lo mismo para la plataforma (lo usa la admin-console). Público y de solo lectura; también acepta `?screen=`.

### GET /health/live

`200 {"status":"ok"}`. No consulta dependencias. Sin rate limit.

### GET /health/ready

Chequea la base de datos, la clave de firma activa y Redis. `200` cuando todo está bien y **`503`** si alguna falla; solo estado, sin detalles internos. `redis` puede ser `up`, `down` o `memory` (sin Redis compartido: no cuenta como falla, pero el rate limit queda por pod).

```json
{ "status": "ok", "checks": { "database": "up", "signingKey": "up", "redis": "up" } }
```

```json
{
  "status": "unavailable",
  "checks": { "database": "down", "signingKey": "down", "redis": "memory" }
}
```

Usalo como `readinessProbe` y `/health/live` como `livenessProbe`; ver [01-instalacion.md](01-instalacion.md).
