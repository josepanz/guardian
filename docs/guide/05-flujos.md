# 5. Flujos

Este capítulo explica, flujo por flujo, qué pasa entre el navegador, tu aplicación, `login-ui`, el `auth-server` y los sistemas externos. Cada flujo trae un diagrama de secuencia y los pasos con las rutas, parámetros, cookies, headers y errores reales del código.

Para la referencia de cada endpoint (request, response, permisos) ver [04a. API pública](04a-api-publica.md) y [04b. API de administración](04b-api-administracion.md). Para las variables de entorno que se mencionan, ver [3. Configuración](03-configuracion.md). Para usar los flujos desde tu código, ver [9. Librerías Node](09-librerias-node.md), [10. Modos de integración](10-modos-de-integracion.md) y [8. Librerías Java](08-librerias-java.md).

## 5.1 Qué flujo uso

```mermaid
flowchart TD
  A[Quién llama?] -->|Una persona con navegador| B{Tengo backend propio?}
  A -->|Un sistema sin persona| C{Cómo se identifica?}
  A -->|Quiero proteger un formulario| CAP[5.12 Captcha]
  B -->|Sí, y guardo los tokens en el servidor| BFF[5.4 BFF con cookies]
  B -->|No, SPA o app que habla directo| AC[5.3 Authorization code + PKCE]
  C -->|Secreto o clave asimétrica del cliente| CC[5.5 Client credentials]
  C -->|API key GAK-1 o firma de request| M2M[5.11 M2M GAK y GRS]
  C -->|Tengo un JWT de otro emisor| TE[5.6 Token exchange y jwt-bearer]
  A -->|Un dispositivo sin navegador: TV, consola, CLI| DEV[5.17 Device grant]
  AC --> MFA[5.9 MFA y 5.10 Step-up]
  BFF --> MFA
  AC --> FED[5.8 Usuarios externos: OIDC, LDAP, verificador remoto]
  BFF --> FED
  AC --> REF[5.7 Refresh con rotación]
  BFF --> REF
  AC --> PQ[5.18 Perfiles de firma: classic, hybrid, pq]
  DEV --> PQ
```

Los cambios sensibles de administración pasan por [maker-checker](#513-maker-checker) y todo queda en la [auditoría](#516-auditoría-y-verificación-de-cadenas).

## 5.2 Los algoritmos propios, en breve

Guardian no inventa primitivas: son construcciones sobre HKDF, HMAC-SHA256, AES-256-GCM, ECDSA P-256, Ed25519 y Argon2id. Todas dependen de GKD-1 y comparten sus convenciones (`LP`, `b64u`, tiempo constante). El detalle normativo y los vectores de prueba están en `spec/`.

| Algoritmo         | Para qué sirve                                                                                                                                                            | Spec                                                 |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------- |
| GKD-1             | Deriva claves de un solo propósito (`SK(propósito, versión, segmentos)`) desde la master key con HKDF. Ninguna clave se usa para dos cosas.                               | [GKD-1](../../spec/GKD-1.md)                         |
| GAK-1             | API key `prefijo_env_kid_secreto_crc` cuyo secreto se recalcula (no se guarda), con validación en capas y rotación por generaciones con gracia.                           | [GAK-1](../../spec/GAK-1.md)                         |
| GRS-1             | Firma de requests HTTP (HMAC, ES256, Ed25519 o ML-DSA-65) sobre un canonical de método, ruta, query, headers, `ts`, `nonce` y hash del cuerpo, con anti-replay por nonce. | [GRS-1](../../spec/GRS-1.md)                         |
| GEE-1             | Cifrado en reposo AES-256-GCM ligado a la columna y a la fila (AAD), con la versión de la master key en el blob.                                                          | [GEE-1](../../spec/GEE-1.md)                         |
| GCT-1             | Token de captcha firmado, de un solo uso, ligado a sitio, host, acción e IP (hash con fecha).                                                                             | [GCT-1](../../spec/GCT-1.md)                         |
| GKB-1             | Bloque que guarda claves privadas con uso y exportabilidad restringidos.                                                                                                  | [GKB-1](../../spec/GKB-1.md)                         |
| PQ-PROFILES       | Perfiles `classic`, `hybrid` y `pq`: firma de tokens con ES256, ES256 + ML-DSA-65 o ML-DSA-65 (FIPS 204), claves `AKP` y sobres GHE-1.                                    | [PQ-PROFILES](../../spec/PQ-PROFILES.md)             |
| TOKENS            | JWT `at+jwt`, refresh `grt1_`, cookies BFF, CSRF y CORS.                                                                                                                  | [TOKENS](../../spec/TOKENS.md)                       |
| OTP               | HOTP, TOTP, OTP por email o SMS y códigos de recuperación.                                                                                                                | [OTP](../../spec/OTP.md)                             |
| AUDIT-CHAIN       | Cadena de auditoría con MAC encadenado por ámbito.                                                                                                                        | [AUDIT-CHAIN](../../spec/AUDIT-CHAIN.md)             |
| CREDENTIAL-VERIFY | Verificación delegada de credenciales por un resource server.                                                                                                             | [CREDENTIAL-VERIFY](../../spec/CREDENTIAL-VERIFY.md) |
| REMOTE-VERIFIER   | Contrato del verificador remoto de usuarios de un integrador.                                                                                                             | [REMOTE-VERIFIER](../../spec/REMOTE-VERIFIER.md)     |

El `auth-server` rechaza siempre los grants `implicit` y `password` (`unsupported_grant_type`, motivo `GRANT_FORBIDDEN`). Los grants que acepta son `authorization_code`, `client_credentials`, `refresh_token`, `urn:ietf:params:oauth:grant-type:token-exchange`, `urn:ietf:params:oauth:grant-type:jwt-bearer`, `urn:ietf:params:oauth:grant-type:device_code` y [`urn:guardian:grant-type:app-attestation`](#521-grant-de-atestación-de-app).

---

## 5.3 Authorization code + PKCE

Es el flujo base para una persona. La UI hospedada (`login-ui`) maneja el login, el segundo factor y el consentimiento; nunca ve códigos ni tokens.

```mermaid
sequenceDiagram
  autonumber
  participant U as Navegador
  participant App as Tu aplicación
  participant AS as auth-server
  participant LUI as login-ui
  App->>App: genera code_verifier y code_challenge S256
  App->>U: redirige a /oauth2/authorize
  U->>AS: GET /oauth2/authorize con client_id, redirect_uri, scope, state, code_challenge
  AS->>AS: valida cliente y redirect_uri exacto, PKCE S256, prompt, max_age, acr_values
  alt hay cookie SSO válida
    AS->>U: 302 a consentimiento o directo a /oauth2/authorize/resume
  else sin sesión
    AS->>U: 302 a login-ui /login con interaction_id
  end
  U->>LUI: GET /login?interaction_id=...
  LUI->>AS: GET /v1/interactions/:id
  AS-->>LUI: step, tenant, scopes, federation, passkeyLogin, csrfToken
  LUI->>AS: POST /v1/interactions/:id/login con email y password
  AS-->>LUI: next = mfa, consent o resume, y Set-Cookie __Host-gdn_sso
  opt aviso de cuenta (contraseña por vencer o sin nombre)
    AS-->>LUI: next = notice
    LUI->>AS: GET /v1/interactions/:id/notices
    AS-->>LUI: días restantes, nombre faltante y continue
    Note over LUI: Cambiar ahora lleva a Mi cuenta, Más tarde sigue con continue
  end
  LUI->>AS: POST /v1/interactions/:id/consent con approve
  AS-->>LUI: next = resume con resumeUrl
  LUI->>U: navega a /oauth2/authorize/resume?interaction_id=...
  U->>AS: GET /oauth2/authorize/resume
  AS->>U: 302 al redirect_uri con code, state e iss
  U->>App: GET redirect_uri?code=...&state=...&iss=...
  App->>AS: POST /oauth2/token grant_type=authorization_code, code, code_verifier, redirect_uri
  AS-->>App: access_token, refresh_token, expires_in
```

### Binding de la interacción al navegador (oleada 20d)

La interacción (`interaction_id`) no es solo una credencial opaca: queda **ligada al navegador que la inició**. Sin esto, quien lograra que una víctima completara una interacción iniciada por el atacante (login CSRF) o robara un `interaction_id` podría usarlo desde otro navegador.

```mermaid
sequenceDiagram
  autonumber
  participant U as Navegador
  participant AS as auth-server
  participant LUI as login-ui
  U->>AS: GET /oauth2/authorize
  AS->>AS: crea la interacción y guarda solo el HMAC de un valor aleatorio de 256 bits
  AS-->>U: Set-Cookie __Secure-gd_ix_ID con HttpOnly, Secure, SameSite Lax y 302 a login-ui
  U->>LUI: GET /login?interaction_id=ID
  LUI->>AS: fetch same-origin a /v1/interactions/ID/* (la cookie viaja sola)
  AS->>AS: compara en tiempo constante antes de CSRF y captcha
  alt cookie ausente o de otra interacción
    AS-->>LUI: 404 como una interacción expirada y auditoría INTERACTION_BINDING_MISMATCH
  end
  U->>AS: GET /oauth2/authorize/resume
  AS-->>U: 302 al cliente con el código y borra la cookie
```

- **Cubre todos los métodos**: contraseña, MFA, passkey, federación (`GET /v1/federation/start`), términos, avisos, consentimiento, device grant (`POST /v1/device/verify` fija la cookie de su interacción), BFF (entra por `/authorize`), SSO silencioso (la `302` a `resume` ya trae la cookie) y `resume`. `prompt=none` sin sesión no crea interacción ni cookie.
- **Exentas:** las interacciones **nativas** (`/v1/native/login/*`, sin navegador): ya están ligadas por `client_id` + `flow_id`.
- **Fail-closed.** Una interacción de navegador sin hash guardado también se rechaza (las que estaban en vuelo al desplegar vuelven a empezar). Detalle de la cookie y operación: [12.9](12-operacion.md#cookie-de-la-interacción-__secure-gd_ix_).
- **login-ui no cambia:** llama con rutas relativas (`credentials: "same-origin"`), así que el navegador adjunta la cookie solo. Si sirvieras login-ui en **otro sitio** que el issuer, la cookie no viajaría: es el mismo requisito que ya tiene el CSRF de las pantallas.

### Paso a paso

1. **`GET /oauth2/authorize`.** Parámetros: `response_type=code` (obligatorio), `client_id`, `redirect_uri` (coincidencia exacta con los registrados; si el cliente tiene uno solo, puede omitirse), `scope`, `state`, `nonce`, `code_challenge` y `code_challenge_method=S256` (obligatorios: `plain` se rechaza), `resource` o `audience`, `prompt` (`none`, `login`, `consent`, `select_account`; `none` no se combina), `max_age` (entero), `acr_values` (hasta 10, separados por espacio) y `dpop_jkt` (43 caracteres base64url). También acepta `request_uri` de un pedido previo por `POST /oauth2/par` (RFC 9126).
2. **Errores en dos etapas.** Si el cliente no existe o el `redirect_uri` no está registrado, responde `400` y **nunca redirige** (evita un open redirector). Los demás errores (`invalid_request`, `unsupported_response_type`, `unauthorized_client`, `invalid_scope`, `login_required`, `consent_required`) vuelven por redirección al `redirect_uri` ya validado, con `state` e `iss` (RFC 9207).
3. **Interacción.** Si no hay sesión SSO utilizable, el servidor crea una interacción (`pending`) y redirige a `LOGIN_UI_URL/login?interaction_id=<id opaco>`. El `interaction_id` vive `INTERACTION_TTL_SECONDS` (600 por defecto) y en la base solo está su HMAC. Una interacción inexistente, vencida o completada responde `404` (anti-enumeración).
4. **SSO.** Con la cookie `__Host-gdn_sso` (`SameSite=Lax`, vida `SSO_TTL_SECONDS`) y sin `prompt=login`, ni `max_age` vencido, el servidor crea una interacción ya autenticada y salta al consentimiento o a `resume`. Con `prompt=none` y sin sesión devuelve `login_required`; sin consentimiento previo, `consent_required`. Si la sesión SSO no alcanza el `acr` pedido y la política exige más, abre una interacción de step-up en `/stepup` (ver [5.10](#510-step-up)). `SSO_ENABLED=false` apaga el SSO.
5. **Login.** `POST /v1/interactions/:id/login` con `{ "email": "...", "password": "..." }`. Exige `X-CSRF-Token` (el que entregó el `GET /v1/interactions/:id`, ligado al `id`) y `Origin` o `Sec-Fetch-Site: same-origin`, y el captcha del tenant si tiene `login` en `enforcedActions` (header `X-Captcha-Token`, ver [5.12](#512-captcha)). La respuesta es el siguiente paso: `{"next":"mfa"}`, `{"next":"notice"}`, `{"next":"consent"}`, `{"next":"resume","resumeUrl":"..."}` o `{"next":"redirect","redirectUrl":"..."}`. Un fallo es `401` genérico; un bloqueo por IP es `429` con `Retry-After`.
   - **Paso de aviso (`notice`).** Tras una autenticación **exitosa** (contraseña, segundo factor, passkey o federación) el servidor devuelve `notice` si hay algo que avisar sin bloquear: la contraseña vence en `PASSWORD_EXPIRY_WARNING_DAYS` días o menos (solo con `PASSWORD_MAX_AGE_DAYS` > 0 y contraseña local) o el usuario no tiene nombre. login-ui navega a `/notice`, que pide `GET /v1/interactions/:id/notices` (404 si la interacción no está autenticada: nada se revela antes). "Cambiar ahora" y "Completar mi nombre" llevan a "Mi cuenta"; **"Más tarde" sigue el paso `continue` (consentimiento o `resume`) sin cambiar nada**. Si no hay nada que avisar, el login sigue directo como antes. No se muestra al reusar una sesión SSO ni en un step-up.
6. **Consentimiento.** `POST /v1/interactions/:id/consent` con `{ "approve": true }` (solo si el cliente tiene `requireConsent` y el usuario no consintió antes).
7. **`GET /oauth2/authorize/resume?interaction_id=`.** Cierra la interacción de forma atómica, emite el código (opaco, 256 bits, un solo uso, vida `AUTH_CODE_TTL_SECONDS`, 60 por defecto) y redirige al `redirect_uri` con `code`, `state` e `iss`.
8. **`POST /oauth2/token`** (`application/x-www-form-urlencoded`): `grant_type=authorization_code`, `code`, `redirect_uri`, `code_verifier`, `client_id`. Los clientes confidenciales se autentican con `client_secret_basic`, `client_secret_post`, `private_key_jwt` o `x-api-key`. Si el cliente exige DPoP, va el header `DPoP`. Respuesta: `access_token` (JWT `at+jwt`, ES256 por defecto, vida hasta `ACCESS_TOKEN_MAX_TTL_SECONDS`), `token_type`, `expires_in`, `refresh_token` (`grt1_...`) y `scope`.

Cerrar sesión: `GET /oauth2/logout` (RP-initiated, redirige) revoca la sesión SSO y las sesiones del cliente.

```http
GET /oauth2/authorize?response_type=code&client_id=spa-demo&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&scope=openid%20profile&state=xyz&nonce=n-0S6_WzA2Mj&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256 HTTP/1.1
Host: auth.example.com
```

```http
POST /oauth2/token HTTP/1.1
Host: auth.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=...&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk&client_id=spa-demo
```

### App nativa: esquema propio y loopback (RFC 8252)

Una app móvil o de escritorio es un cliente público con `applicationType: "native"` ([4b](04b-api-administracion.md#clientes-nativos-apps-móviles-y-de-escritorio-rfc-8252)). El flujo es el mismo Authorization Code + PKCE, abierto en el navegador del sistema (nunca en un WebView embebido) y devuelto a la app por el redirect registrado.

```mermaid
sequenceDiagram
  autonumber
  participant A as App nativa
  participant B as Navegador del sistema
  participant AS as auth-server
  A->>A: genera code_verifier y code_challenge S256 y el state
  A->>B: abre /oauth2/authorize con redirect_uri com.example.app:/oauth2redirect
  B->>AS: GET /oauth2/authorize
  AS->>AS: redirect_uri coincide exacto con el registrado y PKCE S256 presente
  AS-->>B: login-ui y consentimiento explícito
  AS-->>B: 302 com.example.app:/oauth2redirect con code, state e iss
  B->>A: el sistema operativo entrega la URL a la app
  A->>AS: POST /oauth2/token con code, code_verifier y el mismo redirect_uri
  AS->>AS: valida el verifier y consume el código una sola vez
  AS-->>A: access_token, refresh_token rotativo e id_token
```

- **App Links / Universal Links (https)**: lo más seguro, porque solo la app dueña del dominio abre el enlace. Es la primera opción.
- **Esquema propio** (`com.example.app:/oauth2redirect`): dominio inverso con al menos un punto. Es más débil porque otra app instalada puede reclamar el mismo esquema (RFC 8252 §8.6); PKCE impide que use el código, y el consentimiento explícito deja al usuario ver quién pide acceso. Un cliente nativo nace con `requireConsent: true`; omitirlo con esquema propio exige el flag auditado `trustedFirstParty`.
- **Loopback** (`http://127.0.0.1:{puerto}/callback` o `http://[::1]:{puerto}/callback`, nunca `localhost`): para escritorio y CLI. La app abre un puerto libre y lo manda en el `redirect_uri`; el servidor ignora el puerto **solo** al comparar con el registrado (host, ruta y query deben coincidir). En `/oauth2/token` hay que repetir el mismo `redirect_uri`, puerto incluido.
- Un error posterior a validar el redirect (por ejemplo, falta PKCE) vuelve por el mismo esquema con `error`, `state` e `iss`; un redirect no registrado es **400** y no redirige.

---

---

## 5.4 BFF: cookies HttpOnly y CSRF

El BFF (backend for frontend) evita que el SPA toque tokens. Lo usan la admin-console y "Mi cuenta"; también sirve para tu propio SPA. Solo funciona con clientes **públicos** con `cookieSession`, `authorization_code` habilitado y un `redirect_uri` registrado cuyo path sea `/v1/bff/callback` en el host de la request.

```mermaid
sequenceDiagram
  autonumber
  participant SPA as SPA same-origin
  participant AS as auth-server BFF
  participant LUI as login-ui
  SPA->>AS: navega a GET /v1/bff/login con client_id y return_to
  AS->>AS: genera state y verificador PKCE
  AS-->>SPA: Set-Cookie __Host-gdn_bff y 302 a /oauth2/authorize
  SPA->>LUI: flujo de login, MFA y consentimiento
  LUI->>AS: resume
  AS-->>SPA: 302 a /v1/bff/callback con code y state
  SPA->>AS: GET /v1/bff/callback
  AS->>AS: compara state con la cookie y canjea el código en el servidor
  AS-->>SPA: Set-Cookie __Host-gdn_at y __Secure-gdn_rt, borra __Host-gdn_bff, 302 a return_to
  SPA->>AS: GET /v1/session/csrf
  AS-->>SPA: csrfToken
  SPA->>AS: POST con cookie y headers X-CSRF-Token y Origin
  AS-->>SPA: respuesta
```

### Paso a paso

1. **`GET /v1/bff/login`**: parámetros `client_id`, `return_to` (path relativo que empieza con `/` y no con `//`, por defecto `/`), y opcionales `acr_values` y `max_age` (para step-up). Guarda `state`, verificador PKCE, `client_id`, `return_to` y `redirect_uri` en la cookie `__Host-gdn_bff` (`Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax`) y redirige a `/oauth2/authorize` con S256. Errores: `invalid_client` (`BFF_CLIENT_INVALID`), `invalid_request` (`BFF_REDIRECT_URI`, `BFF_RETURN_TO`, `BFF_STEP_UP_PARAMS`).
2. **`GET /v1/bff/callback`**: exige que `state` coincida (tiempo constante) con la cookie, canjea el código en el servidor y fija las cookies de sesión (siempre borra `__Host-gdn_bff`). Si falla, redirige igual con el error genérico.
3. **Cookies de sesión** (TOKENS §3): `__Host-gdn_at` (`Path=/`, `Secure`, `HttpOnly`, `SameSite=Strict` por defecto, configurable a `Lax` con `COOKIE_SAME_SITE`) y `__Secure-gdn_rt` (`Path=/oauth2/token`). Nunca hay tokens en `localStorage`.
4. **CSRF.** `GET /v1/session/csrf` devuelve `{ "csrfToken": "..." }` ligado al `sid` de la sesión (acepta también un access token vencido con firma válida y sesión viva, para poder renovar). Todo método no seguro autenticado por cookie debe enviar `X-CSRF-Token` y `Origin` (de la lista permitida) o `Sec-Fetch-Site: same-origin`. Errores: `403` genérico (`INVALID_CSRF`, `ORIGIN_DENIED`, `ORIGIN_MISSING` solo en logs).
5. **Logout BFF**: `POST /oauth2/logout` (`204`), con las mismas protecciones CSRF y Origin; borra las cookies.

```ts nocheck
// SPA: leer el CSRF una vez y reutilizarlo en cada escritura
const { csrfToken } = await (
  await fetch("/v1/session/csrf", { credentials: "same-origin" })
).json();
await fetch("/v1/me/password", {
  method: "POST",
  credentials: "same-origin",
  headers: { "content-type": "application/json", "x-csrf-token": csrfToken },
  body: JSON.stringify({ currentPassword: "...", newPassword: "..." }),
});
```

La librería `@josepanz/guardian-react` y el helper BFF de [`@josepanz/guardian-express`](09-librerias-node.md) implementan este patrón del lado de tu aplicación.

---

## 5.5 Client credentials

Para un sistema que se autentica a sí mismo (sin persona). El cliente debe ser confidencial y tener el grant habilitado.

```mermaid
sequenceDiagram
  autonumber
  participant C as Cliente M2M
  participant AS as auth-server
  participant API as Tu API
  C->>AS: POST /oauth2/token grant_type=client_credentials con credencial del cliente
  AS->>AS: autentica el cliente, IP, rate limit, scope y audiencia del registro
  AS-->>C: access_token Bearer, expires_in, scope
  C->>API: GET /recurso con Authorization Bearer
  API->>API: verifica firma con la JWKS, iss, aud y scope
  API-->>C: 200
```

1. `POST /oauth2/token` con `grant_type=client_credentials`, `scope` (opcional, subconjunto de los del cliente) y `audience` o `resource`. Credencial: `Authorization: Basic base64(client_id:secret)`, `client_secret_post`, `private_key_jwt` (`client_assertion`, vida máxima `CLIENT_ASSERTION_MAX_SECONDS`) o `x-api-key`.
2. `sub` es el `client_id`. No emite refresh ni `id_token`. Un cliente público recibe `unauthorized_client` (`PUBLIC_CLIENT_CREDENTIALS`).
3. Si el cliente tiene DPoP, el token queda ligado a la clave (`cnf.jkt`, `token_type: DPoP`).
4. Tu API valida el JWT con `GET /.well-known/jwks.json`, o por introspección (`POST /oauth2/introspect`, autenticado como cliente confidencial; `{"active":false}` ante cualquier problema).
5. Un `client_id` inexistente responde el mismo `invalid_client` y con el mismo costo que un secreto equivocado (anti-enumeración).

---

## 5.6 Token exchange y jwt-bearer

Sirven para integrar un IdP propio (emisor de confianza, `trusted_issuer`) o para delegar. Ambos exigen cliente confidencial.

```mermaid
sequenceDiagram
  autonumber
  participant IdP as Emisor externo
  participant C as Tu backend cliente
  participant AS as auth-server
  IdP-->>C: JWT del usuario firmado por el emisor
  C->>AS: POST /oauth2/token grant_type=token-exchange, subject_token, subject_token_type, audience, scope
  AS->>AS: verifica con la JWKS registrada del TrustedIssuer: iss, aud, algoritmos, claims exigidos
  AS->>AS: resuelve el usuario por externalId, JIT según reglas, scope solo se reduce
  AS-->>C: access_token propio con claim act, issued_token_type
```

**Token exchange (RFC 8693)**

- Parámetros: `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token`, `subject_token_type` (`urn:ietf:params:oauth:token-type:access_token` o `...:jwt`), opcional `requested_token_type` (solo `access_token`), `audience` o `resource`, `scope` y `actor_token`.
- `subject_token` puede ser un access token **propio** (de una audiencia del cliente, mismo tenant) o un JWT de un **emisor de confianza** registrado en el tenant. El emisor define `iss`, JWKS (la registrada, sin descarga remota), algoritmos permitidos (`ES256`, `EdDSA`, `RS256`, nunca `none` ni simétricos), audiencias aceptadas, claims exigidos y qué clientes lo pueden usar.
- El token emitido lleva `act: { "sub": <actor> }` (el `client_id` o el `sub` del `actor_token`), reduce el scope pero nunca lo amplía (`invalid_scope`, `SCOPE_WIDENED`) y no trae refresh.
- Si el `subject_token` es propio, el token emitido **conserva** su `acr`, `amr` y `auth_time` (desde 1.12.1): el backend que exige `urn:guardian:acr:2` lo sigue viendo aunque el BFF haya intercambiado el token. Si viene de un emisor externo, el token emitido sale **sin** esos claims aunque el JWT externo los declare, porque guardian no puede saber cómo autenticó ese emisor.
- Un token emitido por el grant de atestación de app (lleva `att`, ver §5.21) **no** se acepta como `subject_token` ni como `actor_token` (`invalid_grant`, desde 1.15.0): es de un cliente, no de un usuario, y no se delega.
- Si el scope del token emitido incluye `openid`, el issuer se agrega a `aud` junto a la audiencia pedida (desde 1.15.0), igual que en los grants con sesión: así el token sirve en `/userinfo`. Sin `openid`, `aud` es solo la audiencia pedida.
- **Varias audiencias en un canje** (desde 1.16.0, RFC 8693 §2.1): `audience` y `resource` pueden repetirse (`audience=https://a.example.com&audience=https://b.example.com`, y también mezclados). El token sale con **todas** en `aud`, en el orden pedido (primero los `resource`, después los `audience`), más el issuer si hay `openid`. Reglas:
  - todo o nada: si **una** no está registrada en `audiences` del cliente, se rechaza el canje entero (`invalid_target`, `AUDIENCE_NOT_REGISTERED`);
  - como mucho 10 en total, sin repetir valores, tampoco entre `audience` y `resource` (`invalid_request`);
  - el `scope` es uno solo para todas las audiencias: no se calcula por recurso, y sigue sin poder ampliarse;
  - si `aud` nombra **más de un recurso registrado** (oleada 18b), el token **no** lleva el claim `permissions`: nunca se mezclan permisos de dos APIs. Si el backend necesita `permissions`, pedí un canje por recurso;
  - solo token-exchange admite repetidos, y solo esos dos parámetros: en cualquier otro grant, o con otro parámetro repetido (p. ej. `scope`), sigue siendo `invalid_request` (RFC 6749 §3.1).
- Errores `invalid_grant` con motivos como `SUBJECT_TENANT_MISMATCH`, `SUBJECT_AUD`, `ACTOR_TOKEN_INVALID`, `ACTOR_TENANT_MISMATCH`.

**jwt-bearer (RFC 7523)**

- `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` y `assertion=<JWT del emisor>`.
- La audiencia de la aserción debe ser el `ISSUER_URL` o `ISSUER_URL/oauth2/token`. `jti` y `exp` son obligatorios y el `jti` se consume una vez por emisor (`ASSERTION_REPLAY`). El usuario debe existir por `externalId` (no hay JIT en este grant). No emite refresh.

El detalle de montar un emisor propio está en [10. Modos de integración](10-modos-de-integracion.md).

---

## 5.7 Refresh con rotación y detección de reuso

```mermaid
sequenceDiagram
  autonumber
  participant C as Cliente o BFF
  participant AS as auth-server
  C->>AS: POST /oauth2/token grant_type=refresh_token con grt1 token
  AS->>AS: UPDATE usedAt WHERE hash AND usedAt IS NULL, atómico
  alt token no usado
    AS-->>C: nuevo access_token y nuevo refresh_token de la misma familia
  else token ya usado
    AS->>AS: revoca la familia entera y la sesión
    AS-->>C: 400 invalid_grant
  end
```

- El refresh es opaco: `grt1_` más 32 bytes en base64url. En la base solo está `HMAC(SK("refresh", v), token)`.
- Cada uso consume el token y emite otro de la misma familia. El consumo es una sola sentencia atómica: si afecta 0 filas es reuso, y se revoca toda la familia y la sesión (ningún access token ligado sigue vivo). Queda auditado como `REFRESH_REUSED_FAMILY_REVOKED`.
- Vencen por TTL absoluto de la sesión o por inactividad. Los vencidos se conservan `PURGE_REFRESH_RETENTION_SECONDS` (7 días por defecto) para detectar reuso tardío antes de purgarse.
- El scope solo puede reducirse. Si el token quedó ligado por DPoP, la prueba debe ser de la misma clave.
- **BFF**: con un cliente `cookieSession` el refresh va **solo** en la cookie `__Secure-gdn_rt` (con `refresh_token` en el cuerpo responde `invalid_request`, `REFRESH_COOKIE_REQUIRED`) y exige `X-CSRF-Token` y `Origin` **antes** de consumirlo, para que un pedido cross-site no pueda quemarlo.
- `POST /oauth2/revoke` con `token` revoca un refresh (autenticado como cliente confidencial; responde `200 {}` aunque el token no exista).

---

## 5.8 Usuarios externos: federación OIDC, LDAP y verificador remoto

Las fuentes de identidad se configuran por tenant (`IdentitySource`, ver [04b](04b-api-administracion.md)). Todas terminan en `finishLogin`: sesión, cookie SSO y consentimiento o `resume`.

### Federación OIDC

```mermaid
sequenceDiagram
  autonumber
  participant U as Navegador
  participant LUI as login-ui
  participant AS as auth-server
  participant IdP as IdP externo
  LUI->>AS: POST /v1/interactions/:id/federate con sourceId
  AS-->>LUI: next redirect con redirectUrl de GET /v1/federation/start
  LUI->>U: navega a /v1/federation/start en el origen del issuer
  U->>AS: GET /v1/federation/start con interaction_id y source
  AS->>AS: crea FederationTransaction con state, verificador PKCE, nonce y HMAC del binding cifrados GEE-1
  AS-->>U: Set-Cookie __Secure-gd_fed con el binding y 302 al authorization_endpoint
  U->>IdP: login en el IdP
  IdP->>U: 302 a /v1/federation/callback con code y state
  U->>AS: GET /v1/federation/callback con la cookie de binding
  AS->>AS: exige la cookie del binding antes de canjear el código
  AS->>IdP: canje del código con PKCE
  AS->>AS: valida id_token: JWKS, iss, aud, azp, exp, iat, nonce
  AS->>AS: JIT por reglas, política MFA federada
  AS-->>U: Set-Cookie SSO, borra la cookie de binding y 302 a login-ui o a resume
```

- El `state` es de un solo uso (marca atómica `usedAt`) y vence en 600 s. Toda falla vuelve a login-ui con `error=federation_failed`; el texto del IdP nunca sale.
- El `id_token` se valida con la JWKS del IdP (estática o `jwksUri` dentro de `OUTBOUND_ALLOWED_HOSTS`), con algoritmos `RS256`, `ES256` o `EdDSA`. El email solo habilita el JIT si viene `email_verified`, salvo que la fuente declare `trustUnverifiedEmail`.
- **JIT (aprovisionamiento)**: si el usuario no está vinculado, el ruleset de la fuente (allow/deny por email o dominio con `equals`, `suffix`, `glob`, `regex` RE2) decide. Nunca se vincula a una cuenta existente por coincidencia de email (anti toma de cuenta); el conflicto se rechaza y se audita. El alta crea usuario y membresía en una transacción.
- **MFA federada**: `federatedMfaPolicy` por fuente: `require_local_mfa` (por defecto) o `trust_idp_amr`; solo con confianza explícita **y** un `amr` fuerte del IdP se omite el factor local.
- **Binding al navegador (login CSRF, RFC 6749 §10.12).** El `state` solo no alcanza: no dice _qué navegador_ inició el flujo. Sin más, un atacante podría iniciar un login federado en su navegador, autenticarse en el IdP con su cuenta, **no** seguir el redirect final y hacer que la víctima abra `/v1/federation/callback?code=…&state=…` (o que le auto-envíe un formulario POST): la víctima quedaría con la sesión SSO de la cuenta del atacante. Por eso `GET /v1/federation/start` genera un _binding_ aleatorio de 256 bits, guarda solo su HMAC con clave dentro del secreto cifrado de la transacción y lo entrega al navegador en la cookie `__Secure-gd_fed_<id>` (`HttpOnly; Secure; SameSite=None; Path=/v1/federation/callback; Max-Age=600`, el `<id>` son 12 caracteres del hash del `state`, así que varias pestañas en paralelo no se pisan). El callback exige esa cookie y compara el HMAC en tiempo constante **antes** de canjear el código. Si falta o no coincide: error genérico (`/error` de login-ui, sin revelar la interacción), **la transacción NO se consume** (quien conozca el `state` no puede invalidar el login del dueño: este puede completarlo con su cookie mientras la transacción no venza), no se canjea el `code`, no se fija la cookie SSO ni se borra la cookie, y se audita `federation-binding-mismatch` sin datos sensibles. Con el binding correcto la transacción se consume (un solo uso) y el callback borra la cookie (`Max-Age=0`), en éxito y en fallo.
- **Inicio por navegación.** El inicio es una navegación de nivel superior al **origen del issuer** (donde también está el callback), no un `fetch` de login-ui: así la cookie se fija en el origen correcto aunque login-ui viva en otro (`LOGIN_UI_URL` distinto de `ISSUER_URL`). `POST /federate` (con CSRF) solo valida la interacción y la fuente y devuelve la URL de `start`. `start` no necesita CSRF: solo crea una transacción para una interacción pendiente cuyo `interaction_id` opaco es la credencial, y la cookie queda ligada al navegador que la recorre. Funciona igual en la imagen `standalone` (`SERVE_UI`, un solo origen) y en el despliegue de varias imágenes.
- El callback no lleva CSRF ni Origin: la protección es el `state` de un solo uso más el binding al navegador.

#### Google y Apple

Google es OIDC estándar con las particularidades del [preset](04b-api-administracion.md) (`hd`, `email_verified`). **Sign in with Apple** difiere en cuatro cosas, resueltas dentro del mismo módulo (sin duplicar el flujo):

1. el `client_secret` es un JWT ES256 firmado por guardian con la `.p8` (se genera por canje);
2. con los scopes `name email` Apple exige `response_mode=form_post`: el callback llega por **POST** `application/x-www-form-urlencoded` (`code`, `state`, `id_token`, y `user` solo la primera vez);
3. el `id_token` trae `email_verified` como texto y, con email oculto, un correo relay;
4. el nombre (`user`) no está verificado.

```mermaid
sequenceDiagram
  autonumber
  participant U as Navegador
  participant LUI as login-ui
  participant AS as auth-server
  participant A as Apple
  LUI->>AS: POST /v1/interactions/:id/federate con sourceId de Apple
  AS-->>LUI: redirectUrl de GET /v1/federation/start en el origen del issuer
  LUI->>U: navega a start
  U->>AS: GET /v1/federation/start
  AS->>AS: crea la transaccion en la base con state HMAC, verificador PKCE, nonce y HMAC del binding cifrados
  AS-->>U: Set-Cookie __Secure-gd_fed con SameSite None y 302 a appleid.apple.com con response_mode form_post
  U->>A: login con el ID de Apple
  A->>U: pagina que envia un formulario POST cross-site
  U->>AS: POST /v1/federation/callback con la cookie de binding, code, state, id_token y user solo la primera vez
  AS->>AS: busca la transaccion por state HMAC, exige el binding y la marca usada
  AS->>AS: firma el client_secret JWT ES256 con la p8 cifrada
  AS->>A: POST /auth/token con code, code_verifier y client_secret
  A-->>AS: id_token firmado por Apple
  AS->>AS: valida iss, aud o audiences, exp, iat y nonce contra la JWKS de Apple
  AS->>AS: JIT por reglas y nombre de user solo si el usuario no tiene nombre
  AS-->>U: Set-Cookie SSO y 303 a login-ui o a resume
```

- **CSRF y cookies.** El POST llega desde otro sitio (`appleid.apple.com`), y un navegador no envía cookies `SameSite=Lax` ni `Strict` en una petición cross-site que no es un GET de navegación. Por eso la cookie de binding `__Secure-gd_fed_<id>` se emite con **`SameSite=None`** (siempre con `Secure` y `HttpOnly`, y con el `Path` acotado a `/v1/federation/callback` para que ninguna otra petición la reciba). La transacción sigue viviendo **en la base**, ligada al `state` (HMAC con clave, un solo uso atómico, vence en 600 s); la cookie solo prueba que el navegador que vuelve de Apple es el que inició el flujo (ver _Binding al navegador_ arriba). Un POST sin `state` válido, repetido, vencido, o **sin la cookie de binding**, vuelve a login-ui con error genérico y sin cookie SSO. El `id_token` que llega en el formulario **se ignora**: la identidad sale del canje del código con el `client_secret`, nunca de lo que trae el navegador.
- **303.** El POST se responde con `303 See Other` para que el navegador siga con GET (el `GET /v1/federation/callback` de Google y de los IdP genéricos sigue respondiendo `302`).
- **Cookie SSO.** La cookie de sesión se fija en la respuesta del POST (una navegación de nivel superior) y el siguiente salto es un GET a `resume`, que sí la envía.
- Fallos siempre genéricos: la razón queda en el log del servidor y el texto de Apple nunca llega al navegador.

#### Notificaciones server-to-server de Apple (oleada 20d)

Apple avisa por `POST` cuando la persona **revoca el consentimiento** de tu app, **borra su cuenta de Apple** o cambia el relay de correo privado. Sin recibirlas, guardian seguiría considerando vigente un vínculo que la persona ya cortó.

```mermaid
sequenceDiagram
  autonumber
  participant A as Apple
  participant AS as auth-server
  participant DB as Base
  A->>AS: POST /v1/federation/apple/notifications/SOURCE con payload JWS
  AS->>AS: verifica firma con la JWKS de la fuente, iss, aud e iat reciente
  alt firma o claims inválidos
    AS-->>A: 400
  else válido
    AS->>AS: idempotencia por jti o hash del JWS
    alt consent-revoked o account-delete
      AS->>DB: desvincula la identidad federada del sub
      AS->>DB: revoca TODAS las sesiones del usuario con reason federation_revoked
    else email-disabled o email-enabled
      AS->>AS: solo auditoría
    end
    AS->>AS: auditoría FEDERATION_APPLE_NOTIFICATION
    AS-->>A: 200 aunque el sub no exista
  end
```

- **Verificación.** El JWS se valida con la JWKS de la fuente (`jwksUri` de Apple o `jwks` estática) y el verificador del core (solo `RS256`/`ES256`); `iss` = `https://appleid.apple.com`; `aud` ∈ `clientId` (Services ID), `audiences` o `nativeClientIds` de la fuente; `iat` dentro de las últimas 24 h (Apple reintenta) y sin futuro; `exp` si viene. `events` llega como **texto JSON**: `type` (`email-disabled`, `email-enabled`, `consent-revoked`, `account-delete`), `sub`, `email`, `is_private_email`, `event_time`.
- **Qué hace.** `consent-revoked` y `account-delete` **desvinculan** la identidad (el usuario pierde `identitySourceId` y `externalId`: no puede volver a entrar con ese `sub` salvo un nuevo JIT o vínculo explícito) y **revocan todas sus sesiones** (el `session.revoked` sale con `reason: "federation_revoked"`, [capítulo 14](14-eventos-webhooks.md)). Se revocan **todas** las sesiones del usuario, no solo las de Apple, porque la sesión no guarda su fuente de origen: ante la duda se cierra. **El usuario local no se borra ni se desactiva** (decisión documentada): su historial, roles y datos pertenecen al tenant; quien administre decide si lo da de baja. `email-enabled`/`email-disabled` solo se auditan (guardian no modela el relay de correo).
- **Idempotente.** El `jti` (o el hash del JWS si falta) se consume en el almacén anti-replay: un reenvío responde 200 sin volver a actuar.
- **Respuestas.** `200 {}` con firma válida (incluso si el `sub` no existe o el tipo es desconocido: no se revela qué cuentas existen); `400` si el cuerpo o la firma no valen; `404` si la fuente no existe o no es de Apple. Límite de tasa por IP (`FORM_THROTTLE_LIMIT`).
- **Auditoría.** `FEDERATION_APPLE_NOTIFICATION` (acción `federation.apple-notification`, es/en/pt) con la fuente, el tipo, el `publicId` del usuario afectado y si se desvinculó; **nunca** el `sub` de Apple, el correo ni el JWS.
- Dónde cargar la URL en Apple Developer: [12.9](12-operacion.md#notificaciones-de-apple-dónde-configurar-la-url).

### LDAP

Sin redirecciones: el usuario ingresa email y contraseña en el mismo formulario (`POST /v1/interactions/:id/login`). El servidor hace bind de servicio, busca **exactamente una** entrada (filtro de igualdad escapado, sin inyección), hace bind con la contraseña del usuario y aprovisiona por JIT con un id estable (`entryUUID` por defecto). Config de la fuente: `url`, `baseDn`, `bindDn`, `loginAttribute` (`mail`), `subjectAttribute`, `emailAttribute`, `nameAttribute`, `startTls`. Una contraseña vacía nunca se manda al servidor LDAP. El destino debe estar en `OUTBOUND_ALLOWED_HOSTS` y va detrás de un circuit breaker.

### Verificador remoto

Para integradores que guardian no aloja: sus usuarios y contraseñas siguen en su sistema.

```mermaid
sequenceDiagram
  autonumber
  participant LUI as login-ui
  participant AS as auth-server
  participant RV as Verificador del integrador
  LUI->>AS: POST /v1/interactions/:id/login
  AS->>RV: POST url con tenant, email, password y Authorization GRS1-HMAC-SHA256 kid gdn
  RV->>RV: verifica firma, skew y nonce
  RV-->>AS: 200 con subject y claims, firmado kid rv, header x-gdn-request-nonce igual al nonce del pedido
  AS->>AS: verifica la firma de la respuesta, JIT y reglas
  AS-->>LUI: siguiente paso
```

- Las dos claves salen de HKDF del secreto compartido (32 bytes o más, GEE-1 en reposo) con `info` distinta por dirección: la firma de un sentido no vale en el otro. Una respuesta sin firma válida, fuera de skew o sin el nonce correcto se rechaza. `4xx` del integrador significa credenciales rechazadas.
- Timeout, tope de tamaño, allowlist de hosts y circuit breaker salen de `OUTBOUND_*` (fallo cerrado). Contrato completo en [REMOTE-VERIFIER](../../spec/REMOTE-VERIFIER.md).

### Mapeo de atributos a roles y claims

Las cuatro fuentes externas (OIDC, LDAP, verificador remoto y emisor de confianza) pasan por el mismo resolvedor de usuarios. Si la fuente tiene reglas `map`, en cada login se evalúan sobre los atributos que la fuente acaba de entregar (los claims del `id_token`, los atributos LDAP pedidos, los `claims` del verificador o el payload del JWT del emisor) y se **resincroniza** el resultado.

```mermaid
sequenceDiagram
  autonumber
  participant F as Fuente externa
  participant AS as auth-server
  participant DB as PostgreSQL
  F-->>AS: identidad y atributos (grupos, departamento...)
  AS->>AS: usuario vinculado o JIT (reglas allow/deny)
  AS->>DB: lee las reglas map vivas de la fuente
  AS->>AS: evalúa (RE2): roles y claims resultantes
  AS->>DB: transacción: agrega o quita user_role (assigned_by map:fuente) y actualiza user.mapped_claims
  AS->>DB: evento IDENTITY_MAPPING_SYNCED si algo cambió
  AS-->>F: tokens con los claims mapeados (allowlist vigente)
```

- Solo se tocan los `user_role` que puso el mapeo; lo asignado a mano se respeta y un rol que el usuario ya tenía por otra vía no se "adopta".
- Nunca asigna roles `privileged` ni de sistema, y los claims salen de `GUARDIAN_MAPPED_CLAIMS_ALLOWED` sin poder tocar los reservados (`sub`, `iss`, `aud`, `exp`, `iat`, `nbf`, `jti`, `scope`, `cnf`, `tenant`...). Al emitir el token se revalida contra la allowlist vigente.
- Fallo cerrado: sin atributos o sin coincidencia, el usuario pierde lo que se mapeaba. Reglas y esquema en [4b, sección 6.2](04b-api-administracion.md).

---

## 5.9 MFA

La política es por tenant, por rol y por **cliente OAuth** (el `client_id` de la autorización; `modo` `off`, `optional` o `required`, el cliente solo `optional` o `required`; el más estricto gana; factores permitidos `totp`, `email`, `sms`, `webauthn`, la intersección de los niveles). **Es opcional por defecto**: se vuelve obligatoria solo si se configura (ver [3.14.1](03-configuracion.md)). Tras el primer factor correcto, la interacción queda `pending` con el usuario pendiente; **recién al verificar el segundo factor se crea la sesión**, con `amr` y `acr` reales.

```mermaid
flowchart TD
  L[POST /v1/interactions/:id/login ok] --> R{Requisito MFA}
  R -->|none| F[finishLogin]
  R -->|challenge: ya tiene factor| M[next = mfa]
  R -->|enroll: modo required sin factor| E[step = enroll]
  M --> V[verify, otp/send, webauthn]
  E --> N[enroll/totp, enroll/otp, enroll/webauthn]
  V --> F
  N --> F
```

```mermaid
sequenceDiagram
  participant App as Cliente (client_id)
  participant AS as auth-server
  participant U as Usuario
  App->>AS: GET /oauth2/authorize con client_id
  AS->>U: login con contraseña
  AS->>AS: modo = el más estricto entre tenant, roles y cliente
  alt modo required y sin factor
    AS->>U: step = enroll (solo factores permitidos por los tres niveles)
  else usuario con factor enrolado
    AS->>U: next = mfa
  else modo optional y sin factor
    AS->>App: código con acr 1
  end
  U->>AS: segundo factor correcto
  AS->>App: código y tokens con amr mfa y acr 2
```

Si la sesión SSO existente no tiene segundo factor y el cliente es `required`, `/authorize` abre el step-up (`/stepup`) en vez de reutilizarla.

Todas las rutas son `POST /v1/interactions/:id/mfa/...` y exigen `X-CSRF-Token` y `Origin`. `GET /v1/interactions/:id/mfa` devuelve el estado: factores usables, si debe enrolar, si hay códigos de recuperación y si es step-up. Los fallos son siempre `401` genérico, sin distinguir código inválido de vencido; tras 5 fallos (`MFA_MAX_ATTEMPTS`) la interacción se cierra y hay que empezar de nuevo.

### TOTP

```mermaid
sequenceDiagram
  autonumber
  participant LUI as login-ui
  participant AS as auth-server
  LUI->>AS: POST /mfa/enroll/totp
  AS-->>LUI: factorId, secreto y otpauth una sola vez
  LUI->>AS: POST /mfa/enroll/totp/confirm con factorId y code
  AS-->>LUI: next y recoveryCodes una sola vez
  Note over LUI,AS: en logins siguientes
  LUI->>AS: POST /mfa/verify con method totp y code
  AS->>AS: ventana plus minus 1 paso, un paso no se acepta dos veces
  AS-->>LUI: next resume o consent y Set-Cookie SSO
```

El secreto se guarda cifrado con GEE-1 (`mfa_factor.secret`). Ver [OTP](../../spec/OTP.md).

### OTP por email o SMS

1. Enrolar: `POST /mfa/enroll/otp` con `{ "type": "email" | "sms", "phone": "..." }` (`phone` solo para SMS) y confirmar con `POST /mfa/enroll/otp/confirm` (`factorId`, `code`).
2. En el login: `POST /mfa/otp/send` con `{ "factorId": "..." }` (`204`) y luego `POST /mfa/verify` con `{ "method": "otp", "code": "...", "factorId": "..." }`.
3. El código sale de CSPRNG sin sesgo, vive 300 s, admite 5 intentos, tiene cooldown entre reenvíos y es de un solo uso; en la base solo está su HMAC. Se envía por la cadena de proveedores del canal (SMS: `twilio`, `infobip`, `aws-sns`, `console`; email: `smtp`, `ses`, `sendgrid`, `console`), con failover y circuit breaker, y el ledger guarda el destinatario enmascarado.

### Passkey (WebAuthn)

```mermaid
sequenceDiagram
  autonumber
  participant B as Navegador
  participant AS as auth-server
  B->>AS: POST /mfa/webauthn/options
  AS-->>B: opciones con challenge de un solo uso, TTL 5 min
  B->>B: navigator.credentials.get
  B->>AS: POST /mfa/webauthn/verify con response
  AS->>AS: verifica firma, origen, rpId y contador
  AS-->>B: next, amr hwk y mfa, acr 3 con verificación de usuario
```

- Enrolar: `POST /mfa/enroll/webauthn/options` y `POST /mfa/enroll/webauthn/verify` (`response`, `label`).
- **Passkey como primer factor**: si el tenant tiene `passkeyLogin`, en el paso `login` se ofrece `POST /v1/interactions/:id/passkey/options` y `POST /v1/interactions/:id/passkey/verify` (credencial descubrible), sin contraseña.
- El usuario autenticado también administra sus factores en "Mi cuenta" (`/v1/me/factors/...`, ver [04a](04a-api-publica.md)).

### Códigos de recuperación

Diez códigos `XXXXX-XXXXX` de un solo uso (Argon2id en reposo), mostrados una sola vez al enrolar o con `POST /v1/me/recovery-codes` (regenerar invalida los anteriores). Se usan con `POST /mfa/verify` y `{ "method": "recovery", "code": "..." }`. Agregan `amr: rec`, pero **no** `mfa` salvo que la política del tenant tenga `recoveryCountsAsMfa`; por eso no alcanzan para un `acr` alto.

### Niveles de garantía

| `acr`                | Significa                                           | `amr` típico                |
| -------------------- | --------------------------------------------------- | --------------------------- |
| `urn:guardian:acr:1` | Un factor                                           | `pwd`                       |
| `urn:guardian:acr:2` | Contraseña más segundo factor                       | `pwd`, `otp` o `sms`, `mfa` |
| `urn:guardian:acr:3` | Contraseña más WebAuthn con verificación de usuario | `pwd`, `hwk`, `mfa`         |

El `acr` **lo deriva el servidor** de los `amr` cumplidos; el cliente nunca lo elige.

---

## 5.10 Step-up

Un endpoint puede exigir un `acr` mínimo y una autenticación reciente (`max_age`). Si el token no alcanza, responde:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="insufficient_user_authentication", error_description="A different authentication level or a more recent authentication is required", acr_values="urn:guardian:acr:2", max_age="900"
```

```mermaid
sequenceDiagram
  autonumber
  participant SPA as SPA o cliente
  participant AS as auth-server
  participant LUI as login-ui
  SPA->>AS: PUT /v1/admin/platform/login-policy con token de acr 1
  AS-->>SPA: 401 insufficient_user_authentication con acr_values y max_age
  SPA->>AS: GET /v1/bff/login con acr_values y max_age
  AS->>AS: la sesión SSO no alcanza el acr, abre interacción de step-up
  AS-->>LUI: 302 a /stepup con interaction_id
  LUI->>AS: POST /mfa/verify
  AS-->>SPA: nuevos tokens con acr 2 y auth_time reciente
  SPA->>AS: repite el PUT
  AS-->>SPA: 200
```

- En la API de administración, `@StepUp({ acr: ACR_MFA, maxAge: 900 })` protege (entre otras) las políticas de login, los proveedores de notificación (crear y cambiar), las fuentes de identidad, la creación y cambio de tenants, y las master keys. Un token sin `acr` o sin `auth_time` no cumple (fallo cerrado).
- El cliente reautentica con `/oauth2/authorize` (o `/v1/bff/login`) enviando `acr_values` y `max_age`. En `authorize`, si el `acr` de la sesión SSO no alcanza y la política puede dar más, se abre una interacción en `/stepup` con el usuario pendiente. Con `prompt=none` el resultado es `login_required`.
- Quien aprueba una rotación o retiro de master key también necesita step-up reciente (ver [5.14](#514-rotación-de-master-key-y-de-kek)).

---

## 5.11 M2M: API keys GAK-1 y requests firmados GRS-1

Un consumidor (`ApiClient`) puede autenticarse con cuatro modos, habilitados por cliente (`allowedAuthModes`): `basic`, `api_key`, `client_credentials` y `signed`. El modo se infiere de la forma de la credencial; presentar más de una a la vez es ambiguo y se rechaza. Todo rechazo es `401` genérico (el código estable va a la auditoría).

| Modo                 | Cómo viaja                                                                                                                                    |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `basic`              | `Authorization: Basic base64(client_id:gcs1_...)` en cada request                                                                             |
| `api_key`            | `x-api-key: gdn_live_<kid>_<secret>_<crc>` (el prefijo y el entorno salen de `API_KEY_PREFIX` y `API_KEY_ENV`)                                |
| `client_credentials` | `Authorization: Bearer <JWT>` obtenido en [5.5](#55-client-credentials)                                                                       |
| `signed`             | `Authorization: GRS1-HMAC-SHA256 kid=...,ts=...,nonce=...,headers=host;content-type,sig=...` (o `GRS1-ES256`, `GRS1-ED25519`, `GRS1-MLDSA65`) |

### API key GAK-1

```mermaid
sequenceDiagram
  autonumber
  participant C as Consumidor
  participant AS as auth-server o tu API con guardian
  Note over AS: alta por API o consola, la key se muestra una sola vez
  C->>AS: GET /v1/client/whoami con x-api-key
  AS->>AS: formato, CRC, prefijo, env, lookup de kid, estado, expiración, versión de master key
  AS->>AS: recalcula el secreto y compara en tiempo constante, gracia de la generación anterior
  AS->>AS: IP allowlist, rate limit y scopes
  AS-->>C: clientId, tenantId, mode, scopes, profile
```

El secreto no se guarda: se recalcula con `SK("apikey", v, [tenant, client, gen])`. Al regenerar, la generación anterior sigue válida hasta `graceUntil` (0 por defecto). La validación se corta en el primer fallo (`BAD_FORMAT`, `BAD_CRC`, `KID_NOT_FOUND`, `KEY_REVOKED`, `KEY_EXPIRED`, `GENERATION_EXPIRED`, etc.); el cliente solo ve `401`.

### Request firmado GRS-1

```mermaid
sequenceDiagram
  autonumber
  participant C as Consumidor
  participant AS as auth-server
  participant N as Store de nonces
  C->>C: arma el canonical GRS1, método, ruta, query ordenada, headers, ts, nonce, hash del cuerpo
  C->>AS: request con Authorization GRS1-... y firma
  AS->>AS: parsea, kid registrado y esquema igual al registrado
  AS->>AS: skew ts, canonical y firma en tiempo constante
  AS->>AS: política: IP, rate limit
  AS->>N: SET NX de kid y nonce con TTL 2 veces el skew
  alt nonce nuevo
    AS-->>C: 200
  else nonce repetido
    AS-->>C: 401 genérico
  else store caído
    AS-->>C: 503, falla cerrado
  end
```

- Primero se verifica la firma y **recién después** se consume el nonce: una firma inválida nunca quema nonces ajenos. El skew por defecto es `GRS_SKEW_SECONDS` (300). El esquema del header debe coincidir con el algoritmo registrado para el `kid` (nunca se toma del request).
- Para una credencial GAK-1, el cliente deriva `K_sig` con HKDF a partir del `secret` de su key (nunca expone el secreto); con GAK-1A usa su clave privada ES256, Ed25519 o ML-DSA-65 (`private_key_jwt` o GRS asimétrico).
- Los webhooks salientes del auth-server también se firman con GRS-1 HMAC (`SK("webhook", ...)`, compartida con el receptor al registrar el endpoint).

### Revocaciones y verificación delegada

Un resource server (autenticado como API Client con los scopes `credentials:read` o `credentials:verify`) se mantiene al día con:

| Ruta                                                 | Uso                                                                                                                                                                                                  |
| ---------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /v1/credentials/status?kid=` o `?clientId=`     | Estado vigente (`active`, `suspended`, `revoked`, `expired`). `400` si pasás los dos o ninguno; lo ajeno es `404`.                                                                                   |
| `GET /v1/credentials/revocations?since=<seq>&limit=` | Feed de polling: `{ events, nextSince }`.                                                                                                                                                            |
| `GET /v1/credentials/revocations/stream`             | Push SSE de cada evento. Se reanuda con `Last-Event-ID` o `?since`; el servidor lo corta cada 15 minutos y el validador reconecta. Latido cada `SSE_HEARTBEAT_SECONDS`.                              |
| `POST /v1/credentials/verify`                        | Verificación delegada (`credentials:verify`): responde `{"active":true,...,"cache_ttl":n}` o `{"active":false}` sin distinguir causas; `400` si el pedido está mal formado, `429` con `Retry-After`. |

Los eventos son `credential.revoked`, `credential.rotated`, `secret.rotated`, `client.suspended`, `client.revoked`, `client.deleted` y `client.updated`, sin secretos (solo `clientId`, `kid` y un motivo). Con Redis se difunden entre réplicas; sin Redis, cada pod ve los suyos y el polling cubre el resto. Las cachés de verificación positiva (hasta `CLIENT_CACHE_SECONDS`, máx. 60 s) se invalidan con este feed. Si no usás SSE, `POST /oauth2/introspect` es la alternativa para tokens. Ver [CREDENTIAL-VERIFY](../../spec/CREDENTIAL-VERIFY.md).

---

## 5.12 Captcha

El motor propio emite desafíos, los verifica en el servidor y entrega un token GCT-1 de un solo uso que tu backend canjea con `siteverify` (compatible con Turnstile).

```mermaid
sequenceDiagram
  autonumber
  participant W as Widget en tu página
  participant AS as auth-server captcha
  participant B as Tu backend
  W->>AS: POST /captcha/v1/issue con sitekey, host, action
  AS->>AS: puntaje de riesgo, elige el escalón de la escalera
  AS-->>W: challenge sellado, kind, level, params
  W->>W: resuelve pow, arithmetic, riddle o slider
  W->>AS: POST /captcha/v1/solve con sitekey, challenge, answer, hp
  AS->>AS: verifica la respuesta en el servidor, un intento por desafío
  AS-->>W: ticket de 60 s
  W->>AS: POST /captcha/v1/redeem con sitekey y ticket
  AS-->>W: token gct1 y expiresAt
  W->>B: envía el formulario con el token
  B->>AS: POST /captcha/v1/siteverify con secret, response, remoteip
  AS->>AS: verifica MAC, sitio, host, IP y consume el cid
  AS-->>B: success, hostname, action, challenge_ts
```

- Todas las rutas son públicas, tienen rate limit propio y responden errores genéricos. `issue` valida que `host` esté entre los hosts permitidos del sitio; `solve` y `redeem` son de un solo intento y un solo uso; `siteverify` autentica con la secreta del sitio (`secret`) y acepta `application/x-www-form-urlencoded` o JSON (`secret`, `response`, `remoteip`, `idempotency_key`). La respuesta incluye `success`, `challenge_ts`, `hostname`, `error-codes`, `action` y `cdata`.
- `GET /captcha/v1/api.js` sirve el script del widget (API estilo Turnstile: `render`, `reset`, `getResponse`, `remove`) y `GET /captcha/v1/frame` el iframe aislado, con `frame-ancestors` armado con los hosts del sitio (nunca `*`). `GET /v1/tenants/:slug/captcha` entrega la configuración pública del tenant.
- **Escalera de riesgo por sitio.** Puntaje de 0 a 100 = fallos recientes de la IP (`perFailure` por fallo, en Redis o en la base) más reputación opcional de IP o ASN más señales (honeypot y timing, siempre activos). Cada `minScore` escala al siguiente tipo. Por defecto: `pow` desde 0, `arithmetic` desde 35, `slider` desde 65; `riddle` usa el banco de preguntas del sitio. El último escalón puede ser `gateway`.
- **Casilla "No soy un robot" y señales.** Con `interaction.clickMode` (`never`, `always`, `risk`) el `issue` responde `interaction: "click"` y el widget no arranca el desafío hasta el click; el canje (`redeem`) exige `interacted: true` en ese caso y suma al riesgo las señales del cliente (`webdriver`, click demasiado rápido, sin movimientos del puntero...), siempre validadas por rango y sin confiar en ellas para el timing. Diagrama completo y reglas en [4a §10](04a-api-publica.md#10-captcha). Un sitio suspendido con `onSuspended: bypass` deja pasar (kill switch de incidentes, auditado y advertido en el panel).
- **Modo gateway.** Delega en `turnstile`, `hcaptcha` o `recaptcha` (sitekey pública en la config, secreta cifrada en la base). Si el proveedor no responde, solo se cae al motor local si el sitio tiene `failover: true`; si no, rechaza (fallo cerrado).
- **Proveedor en la página del sitio.** Con `widget.providerRender: "host"` el iframe no dibuja al proveedor: se lo pide a la página por `postMessage`, recibe su token y sigue con `solve` y `redeem` como siempre. Protocolo y CSP en [9.7](09-librerias-node.md).
- **Resguardo del login propio.** Un sitio cuyos `enforcedActions` incluyen `login`, `register` o `reset` tiene que admitir el host de `LOGIN_UI_URL` y no puede usar `providerRender: "host"`: si no, el alta, el PATCH y el seed lo rechazan (422 `enforcedActions.loginUiHostNotAllowed` / `enforcedActions.providerRenderHost`). Un sitio ya guardado así se ignora para exigir captcha, con un `warn`, así nadie queda afuera de la consola.
- **GCT-1.** El token ata sitio, host, acción y, si `bindIp` está activo, la IP real (solo `ipH`, HMAC con fecha). TTL por defecto 300 s, máximo 600. El `cid` se consume con un insert único: un segundo canje da `REPLAYED_CID`. La IP real sale únicamente de `TRUSTED_PROXIES`. Con `bindIp`, el `remoteip` que manda el backend a `siteverify` tiene que ser la misma IP que vio guardian: si guardian está detrás de una CDN que no figura en `TRUSTED_PROXIES` (Cloudflare delante de Render: usá `cloudflare`), o si el navegador llega a guardian por IPv6 y al backend por IPv4 (otra red, otra CDN), el canje falla con `ip_mismatch` (`invalid-input-response` en la respuesta pública). Cuando el front y guardian están en redes distintas, conviene `bindIp: false`: el token sigue siendo de un solo uso y queda atado a sitio, host y acción, con TTL corto.
- **Enforcement en login/registro/reset.** Si el tenant tiene un sitio activo con `login`, `register` o `reset` en `enforcedActions`, los endpoints marcados con `@RequireCaptcha` exigen el token en el header `X-Captcha-Token`. En el login el CSRF se valida **antes** que el captcha, para no quemar el token por un CSRF vencido. Sin token válido: `403`.
- **Rotación de claves del sitio**: sitekey y secreta rotan con período de gracia desde la API de administración (ver [04b](04b-api-administracion.md)).

---

## 5.13 Maker-checker

Doble control opcional para cambios sensibles. Se activa globalmente con `MAKER_CHECKER_ENABLED=true` o por tenant con la política `GET/PUT /v1/admin/tenants/:tenantId/maker-checker/policy` (`settings.makerChecker`: `enabled` y qué acciones; ver [4b, sección 14.1](04b-api-administracion.md)). Las acciones soportadas son `tenant.create`, `role.assign`, `permission.grant`, `notification-provider.create`, `notification-provider.update`, `master-key.rotate` y `master-key.retire`. Las dos últimas pasan **siempre** por maker-checker, con el interruptor que sea.

```mermaid
sequenceDiagram
  autonumber
  participant M as Maker
  participant AS as auth-server
  participant K as Checker otra persona
  M->>AS: operación sensible, por ejemplo asignar un rol de admin
  AS->>AS: crea MakerCheckerRequest pending con el payload y TTL
  AS-->>M: 202 con el id del pedido
  K->>AS: GET /v1/admin/tenants/:tenantId/maker-checker
  AS-->>K: pedidos pendientes
  K->>AS: POST .../maker-checker/:requestId/approve con reason
  AS->>AS: el checker no es el maker, decisión atómica, step-up si es master key
  AS->>AS: ejecuta la acción con el payload original y revalida
  AS-->>K: pedido approved
```

- `GET /v1/admin/tenants/:tenantId/maker-checker` requiere `maker-checker:read`; `POST .../:requestId/approve` y `.../reject` requieren `maker-checker:approve`, con `{ "reason": "..." }` opcional.
- Errores: `404` si el pedido no existe o es de otro tenant; `409` si ya no está pendiente, venció (`MAKER_CHECKER_TTL_SECONDS`, 86400 por defecto), si el checker es el maker o si lo ganó otro checker. Aprobar una rotación o un retiro de master key exige además `acr` 2 y `auth_time` de hasta 900 s en el checker.
- Queda auditado: `maker-checker.submit`, `maker-checker.approve` y `maker-checker.reject`. El job de purga marca como `expired` los pedidos vencidos.

---

## 5.14 Rotación de master key y de KEK

La master key (ROOT) es la raíz de toda la derivación GKD-1. Con `MASTER_KEY_PROVIDER=env`, `file` o `pkcs11` se rota fuera de la API (ver los capítulos de instalación y de operación de esta guía). Con `db`, las ROOT viven en `master_key_version` cifradas con AES-256-GCM (AAD `guardian:root:v<n>`) bajo una **KEK** que nunca está en la base, y se rotan por API.

### Rotación de ROOT con proveedor `db`

```mermaid
sequenceDiagram
  autonumber
  participant M as Maker con MFA
  participant AS as auth-server
  participant K as Checker con MFA
  participant JOB as Job de re-cifrado
  M->>AS: POST /v1/admin/master-keys
  AS->>AS: genera ROOT nueva, la envuelve con la KEK, versión pending, y crea el pedido
  AS-->>M: 202 con requestId, version y kcv
  K->>AS: POST /v1/admin/tenants/:tenantId/maker-checker/:requestId/approve
  AS->>AS: nueva versión active, la anterior pasa a verify-only
  Note over AS: las réplicas toman la versión nueva en MASTER_KEY_RELOAD_SECONDS
  M->>AS: POST /v1/admin/master-keys/:version/retire con la versión verify-only
  AS-->>M: 202 con requestId
  K->>AS: approve del retiro
  AS->>JOB: re-cifra lo cifrado con esa versión
  JOB-->>AS: sin credenciales vivas atadas, versión retired
  M->>AS: POST /v1/admin/master-keys/verify
  AS-->>M: items con version, state, kcv y ok
```

- Permisos: `master-keys:rotate`, `master-keys:retire`, `master-keys:verify`, `master-keys:read` (`GET /v1/admin/master-keys`). Rotar, verificar y retirar exigen step-up (`acr` 2, `auth_time` de hasta 900 s). Ninguna respuesta devuelve material de clave: solo versión, estado y KCV.
- Estados: `pending` (a lo sumo una), `active`, `verify-only` (valida pero no firma ni cifra), `retired`. Una credencial atada a una versión `retired` deja de validar.
- Retirar solo vale sobre `verify-only`. El re-cifrado también se puede disparar como tarea: `node dist/cli/maintenance.js master-keys-reencrypt` (y `master-keys-sync`).
- Al arrancar se descifra cada ROOT y se verifica su KCV; si algo falla, el arranque falla cerrado. Con la base vacía, la v1 se crea solo si `GUARDIAN_MASTER_KEY_BOOTSTRAP=true`.

### Rotación de KEK

```mermaid
sequenceDiagram
  autonumber
  participant OP as Operador
  participant FS as Secretos o KMS
  participant CLI as guardian-kek-rewrap
  participant DB as Base de datos
  OP->>FS: monta la KEK nueva junto a la vieja, GUARDIAN_KEK_FILES con 1:/ruta,2:/ruta
  OP->>CLI: guardian-kek-rewrap --dry-run
  CLI->>DB: lee las ROOT y simula, sin cambios
  CLI-->>OP: informe de versiones a re-cifrar
  OP->>CLI: guardian-kek-rewrap --to-kek 2
  CLI->>DB: una transacción: descifra con la KEK de origen, verifica KCV, re-cifra con la destino
  CLI-->>OP: rewrapped, unchanged, escrowRewrapped
  OP->>FS: retira la KEK vieja y reinicia los pods
```

- Uso: `guardian-kek-rewrap [--to-kek <n>] [--dry-run]`. Necesita las dos KEK montadas (`GUARDIAN_KEK_FILES`, o `GUARDIAN_KEK_V<n>` fuera de producción salvo `MASTER_KEY_ALLOW_ENV_IN_PRODUCTION`) y `GUARDIAN_DATABASE_URL`. Es todo o nada (una transacción con compare-and-set por fila) e incluye versiones `pending` y `retired`. Solo escribe versiones y conteos. Sin `--to-kek` usa la KEK más nueva.
- Migrar de `env` a `db`: `guardian-master-key-import` (ver [docs/MIGRATION-MASTER-KEY-DB.md](../MIGRATION-MASTER-KEY-DB.md)).

---

## 5.15 Rotación de claves de firma

Las claves de firma de tokens (`ES256` por defecto, `RS256` con `SIGNING_ALG`) rotan solas cada `SIGNING_KEY_ROTATION_DAYS` (30), revisadas cada `SIGNING_ROTATION_CHECK_SECONDS`, si `SIGNING_ROTATION_ENABLED=true`.

```mermaid
stateDiagram-v2
  [*] --> active: primera clave del sistema
  [*] --> pending: pre-publicación en la JWKS
  pending --> active: tras 2 veces JWKS_CACHE_SECONDS y llegada la hora
  active --> retired: en la misma transacción
  retired --> [*]: vence su último token
```

- La clave siguiente se genera y se publica en la JWKS como `pending` **al menos 2 x `JWKS_CACHE_SECONDS`** antes de activarse, para que los verificadores con caché ya la conozcan. Nunca se firma con una `pending` ni con una `retired`.
- La retirada permanece en la JWKS hasta `retiredAt` más el TTL máximo del token más el skew. A lo sumo hay una `active` y una `pending`; la rotación corre bajo advisory lock y es idempotente (varias réplicas no la duplican). Cambiar `SIGNING_ALG` fuerza la rotación.
- Hay **dos familias** de claves, cada una con su `active` y su `pending`: la clásica (ES256 o RS256) y la post-cuántica (ML-DSA-65, publicada como JWK `AKP`). La PQ se crea al configurar el primer perfil `hybrid` o `pq` (tenant o cliente) y desde entonces rota con la misma regla; un despliegue `classic` nunca la tiene ni publica `AKP`. Rotar a pedido admite `{ "family": "pq" }`. Ver [5.18](#518-perfiles-de-firma-de-tokens-classic-hybrid-y-pq).
- La privada vive solo como bloque GKB-1 (`sign`, no exportable); la PQ es la semilla de 32 bytes. Los verificadores no hacen nada: leen `GET /.well-known/jwks.json` y respetan `JWKS_CACHE_SECONDS`.
- **A pedido:** `POST /v1/admin/signing-keys/rotate` (202, step-up) pre-publica ya la clave siguiente y el job la activa pasado el margen; `POST /v1/admin/signing-keys/:kid/retire` cancela una pendiente o corta la publicación de una retirada (la activa no se retira). Una sola pendiente a la vez. Ver [4b, sección 20](04b-api-administracion.md).

---

## 5.16 Auditoría y verificación de cadenas

Hay dos registros append-only que se complementan.

```mermaid
sequenceDiagram
  autonumber
  participant OP as Operación
  participant AS as auth-server
  participant DB as PostgreSQL
  participant SCH as Job de anclaje
  OP->>AS: acción de seguridad o cambio de configuración
  AS->>DB: audit_event con hash encadenado por ámbito, MAC con clave derivada de la master key
  AS->>DB: transacción con set_config guardian.actor, motivo y trace
  DB->>DB: trigger fn_guardian_data_audit escribe data_audit_log con diff y cadenas
  SCH->>DB: cada GUARDIAN_DATA_AUDIT_ANCHOR_INTERVAL_SECONDS escribe la cabeza de data_audit_log en audit_event
  OP->>AS: POST /v1/admin/tenants/:tenantId/audit/verify
  AS-->>OP: ok, longitud y cabeza, o el código del primer fallo
  OP->>AS: POST /v1/admin/platform/data-audit/verify
  AS-->>OP: recorre las dos cadenas y los anclajes
```

- **`audit_event`** (eventos de seguridad): cadena por ámbito (`tenant:<publicId>` o `scope:global`). Cada evento sella `prev`, `seq`, `at`, actor, acción, recurso, resultado y motivo con `HMAC(SK("audit-chain", v, [scope]), canon)`. Los eventos nuevos usan `ac2` y suman un `code` del catálogo cerrado, el `trace_id` y un `detail` tipado y validado; los viejos `ac1` verifican igual. Un trigger de base impide `UPDATE` y `DELETE`. `GET /v1/admin/tenants/:tenantId/audit` (`audit:read`) filtra por código, actor, rango y `traceId`; con `includeData=true` suma los cambios de datos de la traza (requiere además `data-audit:read`). `POST .../audit/verify` (`audit:verify`) recorre la cadena del tenant y deja su propio evento `admin.audit.verify`.
- **`data_audit_log`** (cambios de datos): lo escribe el trigger `fn_guardian_data_audit()` en toda tabla con la columna `change_signature`. Guarda `old_data` y `new_data` sin secretos (se excluyen las columnas de `data_audit_redaction` y las que terminan en `_hash`, `_block`, `_encrypted` o empiezan con `secret`), la versión (`aud_version`) y una cadena por registro verificable sin clave. El actor, el motivo, el trace, la IP y el user agent llegan por `set_config('guardian.*', ..., true)` dentro de la misma transacción; sin contexto, el actor es `system:<application_name>`. `GET /v1/admin/tenants/:tenantId/data-audit` (`data-audit:read`) filtra por tabla, registro, actor y rango.
- **Anclaje.** Un job (`GUARDIAN_DATA_AUDIT_ANCHOR_ENABLED`, cada `GUARDIAN_DATA_AUDIT_ANCHOR_INTERVAL_SECONDS`, 300 por defecto) escribe la cabeza de `data_audit_log` (`seq` y `row_hash`) como evento `data_audit.anchor` en la cadena global, sellada con la clave derivada de la master key. Quien tenga acceso de escritura a la base no puede rehacer el anclaje sin esa clave. También se puede disparar como CronJob: `node dist/cli/maintenance.js data-audit-anchor`.
- **Verificación.** `POST /v1/admin/platform/data-audit/verify` (`data-audit:verify`) recorre las cadenas de `audit_event`, la cadena global de `data_audit_log` y los anclajes, y responde `ok` con conteos y la cabeza, o el primer punto de ruptura.
- **Retención.** Solo la purga puede borrar de `data_audit_log` (un prefijo contiguo, con el rol de sesión `guardian.purge`), pasados `GUARDIAN_DATA_AUDIT_RETENTION_DAYS` (365 por defecto).

Más sobre qué mirar y cada cuánto, ver el capítulo de operación de esta guía.

---

## 5.17 Device authorization grant (RFC 8628)

Para un dispositivo que no tiene navegador o cuya entrada es incómoda (TV, consola, CLI, IoT): el aparato muestra un código corto y la persona lo ingresa en su teléfono o computadora, donde sí puede iniciar sesión. El grant es `urn:ietf:params:oauth:grant-type:device_code` y se **habilita por cliente** (en sus `grantTypes`).

```mermaid
sequenceDiagram
  autonumber
  participant D as Dispositivo (cliente)
  participant AS as auth-server
  actor U as Persona
  participant UI as login-ui (/device)
  D->>AS: POST /oauth2/device_authorization client_id, scope
  AS->>AS: genera device_code y user_code, guarda solo sus HMAC
  AS-->>D: device_code, user_code WDJB-MJHT, verification_uri, expires_in, interval
  D->>U: muestra el código y la URL (o un QR con verification_uri_complete)
  loop cada interval segundos
    D->>AS: POST /oauth2/token grant_type=device_code, device_code
    AS-->>D: 400 authorization_pending, o slow_down si consulta antes (el intervalo sube 5 s)
  end
  U->>UI: abre /device e ingresa el código
  UI->>AS: POST /v1/device/verify userCode
  AS->>AS: normaliza, límite por IP, consume el user_code (un solo ingreso)
  AS-->>UI: interactionId
  UI->>AS: login, MFA y consentimiento obligatorio (interacción normal)
  AS->>AS: aprueba la autorización con la sesión del usuario (o access_denied si rechaza)
  AS-->>UI: redirect a /device?result=approved
  D->>AS: POST /oauth2/token grant_type=device_code, device_code
  AS->>AS: canje atómico, un solo uso
  AS-->>D: access_token, refresh_token, id_token
```

1. **Habilitar.** El cliente lleva `urn:ietf:params:oauth:grant-type:device_code` en `grantTypes` (público o confidencial; sin redirect URIs). Sin eso, `/oauth2/device_authorization` y el canje responden `unauthorized_client`.
2. **Pedir los códigos.** `POST /oauth2/device_authorization`. El `user_code` usa 8 consonantes sin ambigüedad (`BCDFGHJKLMNPQRSTVWXZ`) y se acepta en minúsculas y sin guion. Vida: `DEVICE_CODE_TTL_SECONDS` (900); intervalo inicial: `DEVICE_POLL_INTERVAL_SECONDS` (5).
3. **Polling.** Consultar `/oauth2/token` cada `interval` segundos. `slow_down` sube el intervalo 5 segundos (hay que usar el nuevo); `authorization_pending` es lo normal mientras la persona termina; `expired_token` y `access_denied` cierran el flujo.
4. **La persona.** Ingresa el código en la pantalla `device` de login-ui. El servidor lo consume en el acto (no se puede ingresar dos veces), abre una interacción de login con MFA si corresponde y **siempre** pide consentimiento, aclarando que se autoriza un dispositivo.
5. **Protecciones.** Límite de intentos por IP con bloqueo progresivo (los códigos erróneos suman; bloqueada, ni el código correcto sirve), el mismo 404 para inexistente, vencido o usado, rate limit del endpoint, `device_code` y `user_code` solo como HMAC y un único canje atómico. Todo se audita (`DEVICE_AUTHORIZATION_STARTED`, `DEVICE_AUTHORIZATION_APPROVED`, `DEVICE_AUTHORIZATION_DENIED`, `DEVICE_USER_CODE_LOCKED`).
6. **Tokens.** El canje entrega lo mismo que `authorization_code`: access token (firmado según el [perfil](#518-perfiles-de-firma-de-tokens-classic-hybrid-y-pq) del cliente), `refresh_token` si el cliente lo tiene habilitado e `id_token` con `openid`. Cerrar la sesión del usuario los invalida.

Los endpoints están en [4a](04a-api-publica.md#post-oauth2device_authorization) y la pantalla en [6](06-pantallas.md).

---

## 5.18 Perfiles de firma de tokens: classic, hybrid y pq

Qué firma emite el servidor se decide por **perfil**, por tenant y por cliente (el cliente gana; por defecto `classic`). La criptografía post-cuántica es nueva (FIPS 204 se estandarizó en 2024 y el JOSE de ML-DSA sigue en draft): `classic` es el default, `hybrid` es lo recomendado para datos de larga vida y `pq` es explícito.

```mermaid
sequenceDiagram
  autonumber
  participant AS as auth-server
  participant K as Claves (GKB-1)
  participant C as Cliente
  participant API as Tu API
  AS->>K: perfil hybrid: desenvuelve la clave ES256 y la semilla ML-DSA-65 (uso sign)
  AS->>AS: pqs = ML-DSA-65.Sign(header sin pqs, payload), contexto vacío
  AS->>AS: firma = ES256(header con pqs, payload)
  AS-->>C: JWS compacto con header (alg ES256, kid, typ, pqk, pqs), payload y firma ES256
  C->>API: Authorization Bearer
  API->>AS: GET /.well-known/jwks.json (claves EC y AKP, con caché)
  API->>API: perfil hybrid: ES256 y ML-DSA-65 deben verificar, y si falta una se rechaza
```

| Perfil    | Forma del token                                                          | Lo exige el verificador                                     |
| --------- | ------------------------------------------------------------------------ | ----------------------------------------------------------- |
| `classic` | JWS compacto ES256                                                       | ES256                                                       |
| `hybrid`  | JWS compacto ES256 con las firmas ES256 y ML-DSA-65 (`pqs` en el header) | ES256 **y** ML-DSA-65 (un verificador clásico valida ES256) |
| `pq`      | JWS compacto `alg: "ML-DSA-65"`                                          | ML-DSA-65                                                   |

1. **Claves.** La familia PQ (ML-DSA-65) vive en GKB-1 como la clásica (la semilla de 32 bytes, `usage sign`, no exportable), rota en dos tiempos y se publica en la JWKS como `AKP`. Se crea sola al configurar el primer perfil no clásico y se administra en la pantalla de claves de firma de admin-console ([6](06-pantallas.md)).
2. **Configurar.** `tokenProfile` en el tenant (`PATCH /v1/admin/tenants/:id`) y en el cliente (`POST|PATCH .../clients`); el del cliente pisa el del tenant. Ver [04b](04b-api-administracion.md).
3. **Fallo cerrado.** Un verificador en perfil `pq` exige la firma ML-DSA-65; en `hybrid` exige las dos. El perfil lo fija la **política del verificador**, no el token: quitar la firma PQ de un token `hybrid` lo invalida (ES256 cubre el header con `pqs`) y un ES256 pelado no pasa un verificador `hybrid`. El propio servidor aplica el perfil del cliente del token en introspección y userinfo.
4. **Compatibilidad.** Un API que solo conoce lo clásico sigue validando los tokens `hybrid` por su ES256; los `pq` no. Un despliegue sin perfiles PQ no cambia en nada: no hay claves `AKP` ni tokens más grandes.
5. **Tamaños.** `hybrid` ≈ 6 KB y `pq` ≈ 4,5 KB en `Authorization`: subí los límites de cabeceras de gateways y proxies (las librerías aceptan hasta 16 KB). Los clientes de sesión BFF quedan en `classic` (cookie de 4 KB). `hybrid` firma ES256 con la clave clásica (`SIGNING_ALG=ES256`).
6. **Verificar en tu API.** Node: `jwtCredential({ ..., profile: "hybrid" })` ([9](09-librerias-node.md)). Java: propiedad `guardian.profile` o `BearerCredentialVerifier` con `PqProfile` ([8](08-librerias-java.md)). Ambas leen la JWKS con claves `AKP`.
7. **Cambiar de perfil** invalida los access tokens vigentes del cliente o del tenant (duran a lo sumo 15 minutos).

La especificación normativa (formatos, códigos de error, contexto de ML-DSA y vectores) está en [PQ-PROFILES](../../spec/PQ-PROFILES.md); el test cruzado con tokens emitidos por el servidor y verificados por el core Node y por el core Java está en `spec/vectors/pq/cross/auth-server.json`.

---

## 5.19 Permisos por recurso en el token

Cuando la app tiene una API propia, los permisos de esa API los define el integrador (no guardian): se registra la API como **recurso** con su catálogo, se asignan a roles y el access token pedido para ese recurso lleva `aud` y `permissions`. Catálogo y asignación: [04b, sección 22](04b-api-administracion.md#22-recursos-apis-y-permisos-de-aplicación-por-tenant-oleada-18b). Contrato del token: [04a](04a-api-publica.md#recursos-y-el-claim-permissions). Ejemplo completo: [11.10](11-casos.md#1110-app-de-servicios-con-api-backoffice-y-móvil).

```mermaid
sequenceDiagram
  autonumber
  participant App as App movil o backoffice
  participant AS as auth-server
  participant API as API https://api.example.com
  App->>AS: authorize y token con resource=https://api.example.com
  AS->>AS: Cliente permite ese resource? Si no invalid_target
  AS->>AS: Roles vigentes del usuario y catalogo de ESE recurso
  AS-->>App: access token con aud del recurso y permissions interseccion
  App->>API: Authorization Bearer access token
  API->>API: Verifica firma con JWKS e iss y aud propio
  API->>API: Exige el permiso de la ruta en permissions
  API-->>App: 200 o 403 si falta el permiso
```

Reglas que conviene recordar: los permisos salen **solo del recurso pedido** (nunca de otro), un `scope` que nombra permisos del catálogo los acota, un recurso deshabilitado o borrado emite el token sin `permissions`, y un cambio de roles se nota en el siguiente access token (a lo sumo 15 minutos; el `refresh_token` también recalcula). Para pedir más de una API, pedí un token por `resource`.

## 5.20 Aceptación de términos en el login

Si el tenant publicó un documento legal **obligatorio** (términos o privacidad, [4b.23](04b-api-administracion.md#23-documentos-legales-y-aceptación-de-términos-por-tenant-oleada-19d)), nadie obtiene un código de autorización sin haber aceptado su **versión vigente**. El paso va justo después de autenticar y antes de los avisos y del consentimiento OAuth, y corre por el mismo punto de cierre de login para **todas** las fuentes: contraseña, segundo factor, passkey, federación (Google, Apple, OIDC genérico) y JIT. Antes de autenticar no se muestra nada (la pantalla pide la interacción ya autenticada y, si no, responde 404).

```mermaid
sequenceDiagram
  autonumber
  participant U as Persona
  participant UI as login-ui
  participant AS as auth-server
  participant App as App cliente
  U->>UI: Ingresa con cualquier fuente
  UI->>AS: POST login o federacion o passkey
  AS->>AS: Calcula documentos obligatorios vigentes sin aceptar
  AS-->>UI: next terms
  UI->>AS: GET terms con la interaccion autenticada
  AS-->>UI: Documentos pendientes con enlaces https y texto corto
  alt Acepta todas las casillas
    UI->>AS: POST terms con los ids aceptados
    AS->>AS: Inserta la aceptacion y el evento consent.accepted en la misma transaccion
    AS-->>UI: next consent o resume
    UI->>AS: GET resume
    AS->>AS: Reverifica que no falte nada y emite el codigo
    AS-->>App: Redirect con code
  else Rechaza
    UI->>AS: POST terms decline
    AS-->>UI: redirect al cliente con error access_denied
    UI->>App: Navega al redirect_uri con el error
  end
```

Reglas que conviene recordar:

- **Vigente** = la versión viva más alta de cada tipo cuya vigencia ya empezó. Una versión nueva obligatoria obliga a **reaceptar** a todos en su próximo inicio de sesión; una informativa o programada a futuro no bloquea.
- **SSO y `prompt=none`.** Con una sesión SSO y términos pendientes, un login normal salta directo a la pantalla de términos; `prompt=none` responde `consent_required` al `redirect_uri` (error OIDC estándar). **Nunca hay aceptación implícita**, tampoco para clientes nativos o de confianza.
- **Fail-closed.** `GET /oauth2/authorize/resume` vuelve a calcular lo pendiente: si alguien se saltea la pantalla, no hay código (`TERMS_NOT_ACCEPTED`).
- **Alta autoservicio.** El registro muestra las casillas de los documentos vigentes (`GET /v1/tenants/:slug/legal`) y exige `acceptedDocuments` (422 `TERMS_REQUIRED` si faltan); la aceptación se inserta en la misma transacción que la cuenta y su `user.created`. La exigencia no depende de que la cuenta exista (anti-enumeración).
- **Device grant.** Pasa por el mismo paso; rechazar marca la autorización como `denied`.
- **Evento.** Cada aceptación emite `consent.accepted` en el outbox ([capítulo 14](14-eventos-webhooks.md)) con datos mínimos (`id` de la persona, tipo, `documentId`, versión y `acceptedAt`).
- **"Mi cuenta"** lista qué versiones aceptó la persona y cuándo (`GET /v1/me/legal`).
- **Avisos no bloqueantes (oleada 20d).** Si el login termina con términos pendientes **y** con avisos (contraseña por vencer, nombre faltante), los avisos se difieren: el servidor marca la interacción (`notice_pending`) y `POST /v1/interactions/:id/terms` responde `next: "notice"` en lugar de seguir; login-ui muestra el aviso y "Más tarde" continúa con consentimiento o `resume`. Se entregan una sola vez y no en un step-up ni en un login nativo (como siempre).
- **Pantalla de consentimiento abierta a mano.** Si alguien navega a `/consent` con términos pendientes, `GET /v1/interactions/:id` devuelve `step: "terms"` y login-ui navega a `/terms` en vez de mostrar los permisos (el servidor igual bloquea el código).

## 5.21 Grant de atestación de app

`urn:guardian:grant-type:app-attestation` entrega a una app móvil oficial un **token de cliente sin usuario**. No usa secreto (un binario no lo puede guardar): la app prueba su integridad con Play Integrity o App Attest sobre un desafío del servidor. Usa la misma configuración `attestation` del cliente y los mismos verificadores que el [login nativo](04a-api-publica.md#atestación-de-app-play-integrity-y-app-attest), y se habilita por cliente en `grantTypes`.

```mermaid
sequenceDiagram
  participant App
  participant OS as Play Integrity / App Attest
  participant AS as auth-server
  participant API
  App->>AS: POST /v1/native/attestation/challenge client_id
  AS-->>App: challenge (120 s, un solo uso)
  App->>OS: prueba sobre el challenge
  OS-->>App: integrity_token, attestation_object o assertion
  App->>AS: POST /oauth2/token grant_type=app-attestation, challenge, platform, prueba
  AS-->>App: access_token o invalid_grant
  App->>API: Authorization: Bearer
```

- La app usa el `challenge` como `nonce` de Play Integrity o como `clientData` de App Attest.
- El token: `sub` y `client_id` iguales al cliente (identidad de **máquina**, no de una persona), audiencias y scopes del cliente (`scope` solo puede reducir), `amr: ["attest"]`, `att: "android" | "ios"` y `att_verdict: "pass" | "fail"`. Vida: `APP_ATTESTATION_TOKEN_TTL_SECONDS` (600), sin refresh token: se pide uno nuevo con otra prueba. Admite DPoP como cualquier grant: con el header `DPoP` válido el token sale ligado (`cnf.jkt`, `token_type: DPoP`), y con `dpopRequired` en el cliente, sin prueba no hay token (`invalid_dpop_proof`). El cliente Node lo hace con la opción `dpop` ([9. Librerías Node](09-librerias-node.md)).
- iOS puede mandar `client_data_hash` (SHA-256 del `challenge`, base64): es opcional, el servidor lo calcula igual y, si viene, tiene que coincidir.
- Modos: `enforce` solo emite con prueba válida (503 si el verificador no responde); `shadow` emite siempre y marca `att_verdict: "fail"`; `off` rechaza el grant.
- **Límites** (desde 1.16.0). Por IP: `APP_ATTESTATION_IP_RATE_LIMIT` intentos por minuto, para el desafío y para el canje por separado. Por cliente, el freno cuenta **solo los canjes rechazados** (desafío inválido, vencido o reusado, o prueba rechazada en `enforce`; no cuentan los canjes exitosos, los de `shadow` ni un proveedor caído): cuando un cliente acumula `APP_ATTESTATION_CLIENT_FAILURE_LIMIT` fallos en el minuto, se responde `429` con `Retry-After` **solo a las IPs que fallaron** en esa ventana para ese cliente (y a la IP desconocida), en el desafío y en el canje. Las IPs sin fallos siguen verificando, acotadas por su cupo por IP. Así, un atacante con muchas IPs gasta un intento por IP y por minuto y no deja sin token a los dispositivos legítimos. `APP_ATTESTATION_CLIENT_RATE_LIMIT` queda como tope **duro** de intentos por cliente (por defecto `0`, apagado): lo comparten todas las instalaciones y cualquiera lo puede agotar, así que solo conviene como último recurso y bien alto.
- **En `shadow` el token no prueba nada.** Las APIs deben exigir `att_verdict === "pass"` (en Node, `principalAttestation(principal)`, [9.3.14c](09-librerias-node.md)).
- La atestación sube el costo de un cliente falso, pero no identifica a nadie ni es infalible: no le des a este token permisos que correspondan a un usuario.
- Auditoría: `APP_ATTESTATION_VERIFIED` / `APP_ATTESTATION_FAILED` (con `origin: token`; motivos del login nativo más `CHALLENGE_INVALID`, `CHALLENGE_EXPIRED`, `CHALLENGE_REPLAY`) y `TOKEN_ISSUED` / `TOKEN_DENIED` del endpoint de token.

## 5.22 Enlaces útiles

- Especificaciones normativas y vectores: [`spec/`](../../spec/README.md).
- Modelo de seguridad y de amenazas: [SECURITY-MODEL](../SECURITY-MODEL.md) y [THREAT-MODEL](../THREAT-MODEL.md).
- Cómo usar estos flujos desde tu código: [9. Librerías Node](09-librerias-node.md), [8. Librerías Java](08-librerias-java.md) y [10. Modos de integración](10-modos-de-integracion.md).
