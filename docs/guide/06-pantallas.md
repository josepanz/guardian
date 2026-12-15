# 6. Pantallas

Este capítulo recorre **cada pantalla** de las dos aplicaciones web que trae guardian: `login-ui` (la UI hospedada de autenticación, usada por los usuarios finales) y `admin-console` (la consola de administración). Para cada una se indica qué hace, su ruta, el permiso que la habilita, su `screenId` (lo que se usa para personalizarla), los endpoints que consume y qué se puede cambiar.

Cómo personalizar lo que acá se menciona está en [7. Theming](07-theming.md). El contrato público de variables, clases y `screenId` es [`docs/THEMING.md`](../THEMING.md). Los endpoints están detallados en [4a. API pública](04a-api-publica.md) y [4b. API de administración](04b-api-administracion.md).

Convenciones que cumplen todas las pantallas:

- La raíz lleva `data-gd-screen="<screenId>"`: `.gd-page` en login-ui y `.gd-shell` en la consola.
- Todo lo visible usa clases estables con prefijo `gd-` (las que figuran en `docs/THEMING.md`).
- Los overrides `screens.<screenId>` del branding se aplican sobre esa raíz, por variables CSS (nunca estilos en línea).
- El `<h1>` recibe el foco al entrar a cada pantalla y hay un enlace "ir al contenido" (`gd-skip-link`).

```mermaid
flowchart LR
  subgraph UI["Aplicaciones web"]
    L["login-ui<br/>(.gd-page)"]
    A["admin-console<br/>(.gd-shell)"]
  end
  L -->|"/v1/interactions, /v1/me,<br/>/v1/tenants/:slug/..."| S["auth-server"]
  A -->|"/v1/admin/... (BFF same-origin)"| S
  S -->|"GET /v1/tenants/:slug/branding"| L
  S -->|"GET /v1/platform/branding"| A
  N["nginx de cada imagen<br/>/theme/custom.css, /theme/config.json"] --- L
  N --- A
```

---

## 6.1 login-ui

Es una SPA React servida por nginx. El estado vive en la URL: el `interaction_id` (opaco, de 16 a 128 caracteres `[A-Za-z0-9_-]`) llega por query desde el auth-server, que redirige a `LOGIN_UI_URL` cuando `/oauth2/authorize` necesita autenticar al usuario (ver [3. Configuración](03-configuracion.md)). El router es una tabla cerrada: cualquier ruta que no esté abajo muestra la pantalla de error.

| Ruta                      | Pantalla                 | `screenId`                                        |
| ------------------------- | ------------------------ | ------------------------------------------------- |
| `/` y `/login`            | Inicio de sesión         | `login` (y `passkey`, `captcha-widget` dentro)    |
| `/register`               | Registro                 | `login`                                           |
| `/verify-email`           | Verificación de correo   | `login`                                           |
| `/reset`                  | Restablecer contraseña   | `recovery`                                        |
| `/mfa`                    | Segundo factor           | `mfa`                                             |
| `/mfa/enroll`             | Alta de un factor        | `mfa`                                             |
| `/stepup`                 | Reautenticación          | `mfa` (mismo componente que `/mfa`, con `stepUp`) |
| `/consent`                | Consentimiento           | `consent`                                         |
| `/account`                | Mi cuenta                | `account`                                         |
| `/logout`                 | Cierre de sesión         | `logout`                                          |
| `/device`                 | Código de un dispositivo | `device`                                          |
| `/error` y cualquier otra | Error genérico           | `error`                                           |

**Idiomas:** login-ui, el widget de captcha, las notificaciones y los nombres de auditoría están en `es`, `en` y `pt` (portugués de Brasil). Se elige por `?lang=` o por el idioma del navegador, y el respaldo es `es`.

Textos personalizables en todas las pantallas de login-ui (por idioma `es`/`en`/`pt`, hasta 200 caracteres): `loginTitle`, `loginSubtitle`, `consentTitle` y `footer`. El resto de los textos sale de los diccionarios de la app. Tokens: los de la tabla de `docs/THEMING.md` (paleta, `radius`, `spacing`, `shadow`, `buttonStyle`, `logoPosition`, `logoUrl`, fuente).

### Login (`/`, `/login`) — `login`

- **Qué hace:** pide correo y contraseña; si el tenant tiene captcha activo para la acción, muestra el widget (`gd-captcha`); ofrece federación (`gd-federation`, un botón por fuente OIDC), passkey como primer factor (`gd-passkey`, `screenId` `passkey`) y enlaces a restablecer contraseña y registro (`gd-links`).
- **Permisos:** ninguno (pantalla pública); la autoridad es la interacción en curso.
- **Endpoints:** `GET /v1/interactions/:id` (describe la interacción), `POST /v1/interactions/:id/login`, `POST /v1/interactions/:id/federate`, `POST /v1/interactions/:id/passkey/options` y `.../passkey/verify`, `GET /v1/tenants/:slug/captcha` (política) y `GET /v1/tenants/:slug/branding`.
- **Personalizable:** `loginTitle`, `loginSubtitle`, `footer`, logo, y el tema del widget con `screens.captcha-widget` (`theme`, `primary`, `radius`).

```mermaid
sequenceDiagram
  autonumber
  participant U as Usuario
  participant L as login-ui
  participant S as auth-server
  U->>L: /login?interaction_id=...
  L->>S: GET /v1/interactions/:id
  S-->>L: paso, tenant, federación, passkeyLogin
  L->>S: GET /v1/tenants/:slug/branding
  U->>L: correo + contraseña (+ captcha)
  L->>S: POST /v1/interactions/:id/login
  alt requiere segundo factor
    S-->>L: {next: "mfa"}
    L->>U: navega a /mfa
  else requiere consentimiento
    S-->>L: {next: "consent"}
  else listo
    S-->>L: {next: "resume", resumeUrl}
    L->>S: navega a resumeUrl (/oauth2/authorize continúa)
  end
```

```css
/* Botones en mayúsculas y tarjeta más angosta solo en el login */
[data-gd-screen="login"] .gd-button {
  text-transform: uppercase;
}
[data-gd-screen="login"] .gd-card {
  max-width: 24rem;
}
/* La sección de passkey, separada del formulario */
[data-gd-screen="passkey"] {
  margin-top: 1.5rem;
}
```

### Registro (`/register?tenant=<slug>`) — `login`

- **Qué hace:** alta de usuario con correo, contraseña (con indicaciones de política, `PasswordFields`) y nombre opcional. Al terminar informa que se envió un correo de verificación. El slug del tenant viaja en `?tenant=` (`^[a-z0-9][a-z0-9-]{0,63}$`).
- **Permisos:** públicos; el servidor responde siempre 202 (no revela si el correo ya existe).
- **Endpoints:** `POST /v1/tenants/:slug/register` (con cabecera de captcha si la política lo exige).
- **Personalizable:** igual que el login (comparte `screenId`).

### Verificación de correo (`/verify-email?tenant=&token=`) — `login`

- **Qué hace:** consume el token de un solo uso del enlace del correo y muestra el resultado.
- **Endpoints:** `POST /v1/tenants/:slug/verify-email`.

### Restablecer contraseña (`/reset?tenant=<slug>[&token=...]`) — `recovery`

- **Qué hace:** sin `token` pide el correo y solicita el envío del enlace (la respuesta es siempre la misma, anti-enumeración); con `token` pide la contraseña nueva y la confirma.
- **Endpoints:** `POST /v1/tenants/:slug/password-reset/request` y `.../password-reset/confirm`.

```mermaid
sequenceDiagram
  participant U as Usuario
  participant L as login-ui (/reset)
  participant S as auth-server
  U->>L: correo
  L->>S: POST /v1/tenants/:slug/password-reset/request
  S-->>L: 202 (siempre igual)
  S-->>U: correo con enlace /reset?tenant=...&token=...
  U->>L: contraseña nueva
  L->>S: POST /v1/tenants/:slug/password-reset/confirm
  S-->>L: 204 (contraseña cambiada)
```

```css
[data-gd-screen="recovery"] .gd-notice {
  border-left: 4px solid var(--gd-accent);
}
```

### Segundo factor (`/mfa`) y reautenticación (`/stepup`) — `mfa`

- **Qué hace:** lista los métodos del usuario (`gd-methods`: TOTP, código por email o SMS con destino enmascarado, passkey/WebAuthn y código de recuperación) y verifica el elegido. `/stepup` es la misma pantalla cuando una API exige `acr` o `max_age` más fuertes (RFC 9470); muestra el aviso `gd-stepup`. Si el tenant exige MFA y el usuario no tiene factores, redirige a `/mfa/enroll`.
- **Endpoints:** `GET /v1/interactions/:id/mfa`, `POST .../mfa/otp/send`, `POST .../mfa/verify`, `POST .../mfa/webauthn/options` y `.../mfa/webauthn/verify`.

```mermaid
sequenceDiagram
  participant U as Usuario
  participant L as login-ui (/mfa)
  participant S as auth-server
  L->>S: GET /v1/interactions/:id/mfa
  S-->>L: métodos (destino enmascarado), mustEnroll, recovery
  opt SMS o email
    U->>L: elige método
    L->>S: POST .../mfa/otp/send {factorId}
  end
  U->>L: código
  L->>S: POST .../mfa/verify {method, code, factorId}
  S-->>L: {next: "consent" | "resume"}
```

### Alta de un factor (`/mfa/enroll`) — `mfa`

- **Qué hace:** permite registrar TOTP (muestra el QR, `gd-qr`, y confirma con un código), OTP por email o SMS, o una passkey; al confirmar entrega los códigos de recuperación (`gd-recovery-codes`, se muestran una sola vez).
- **Endpoints:** `POST /v1/interactions/:id/mfa/enroll/totp` (+ `/confirm`), `.../enroll/otp` (+ `/confirm`), `.../enroll/webauthn/options` y `.../enroll/webauthn/verify`.

```css
[data-gd-screen="mfa"] .gd-qr {
  background: #ffffff; /* el QR necesita fondo claro aunque el tema sea oscuro */
  padding: 0.5rem;
}
[data-gd-screen="mfa"] .gd-recovery-codes {
  font-family: ui-monospace, monospace;
}
```

### Consentimiento (`/consent`) — `consent`

- **Qué hace:** muestra el nombre del cliente y los scopes solicitados (`gd-scopes`) y permite aprobar o denegar.
- **Endpoints:** `GET /v1/interactions/:id` y `POST /v1/interactions/:id/consent {approve}`.
- **Personalizable:** `consentTitle`, `footer`.

```css
[data-gd-screen="consent"] .gd-footer {
  display: none;
}
```

### Conectar un dispositivo (`/device`) — `device`

- **Qué hace:** pantalla del device grant (RFC 8628): la persona ingresa el código que muestra su dispositivo (TV, consola, CLI). Con `?user_code=WDJB-MJHT` el campo viene precargado (es el `verification_uri_complete`, pensado para un QR). Si el código es válido, navega a `/login?interaction_id=…` y la persona inicia sesión (con MFA si corresponde) y **siempre** confirma en `/consent`, que en este caso aclara que se autoriza un dispositivo. Al volver, `/device?result=approved` dice "ya podés volver a tu dispositivo" y `/device?error=access_denied` confirma el rechazo.
- **Errores:** mensajes genéricos (código inválido, vencido o ya usado; demasiados intentos; error). Nunca refleja el código tipeado.
- **Endpoints:** `POST /v1/device/verify { userCode }` (sin CSRF: todavía no hay interacción; exige `Origin`), después los de la interacción normal. El dispositivo usa `POST /oauth2/device_authorization` y `POST /oauth2/token` ([5.17](05-flujos.md#517-device-authorization-grant-rfc-8628)).
- **Habilitación:** por cliente, con el grant `urn:ietf:params:oauth:grant-type:device_code` (en admin-console, "Clientes OAuth").
- **Personalizable:** `screens.device` (tokens y `texts`) y `footer`; el título y los textos de la pantalla salen del diccionario `es`/`en`/`pt`.

```css
[data-gd-screen="device"] input[name="userCode"] {
  text-transform: uppercase;
  letter-spacing: 0.15em;
}
```

### Mi cuenta (`/account`) — `account`

- **Qué hace:** sobre la sesión BFF (cookie, con CSRF), muestra el perfil (`gd-profile`), los factores (alta y baja), los códigos de recuperación restantes y su regeneración, las sesiones activas (revocar una u "todas las demás") y el cambio de contraseña. Las operaciones sensibles pueden responder `401` con `insufficient_user_authentication`; la pantalla ofrece reautenticar.
- **Permisos:** requiere sesión; opera siempre sobre el propio usuario (los endpoints `/v1/me/...` no aceptan un id ajeno).
- **Endpoints:** `GET /v1/me`, `POST /v1/me/factors/totp|otp|webauthn/...`, `DELETE /v1/me/factors/:id`, `POST /v1/me/recovery-codes`, `GET /v1/me/sessions`, `DELETE /v1/me/sessions/:id`, `POST /v1/me/sessions/revoke-others`, `POST /v1/me/password`.

### Cierre de sesión (`/logout`) — `logout`

- **Qué hace:** pide confirmación y llama al logout RP-initiated; luego muestra la pantalla "sesión cerrada".
- **Endpoints:** `GET /v1/session/csrf` y `POST /oauth2/logout` (con `X-CSRF-Token`).

### Error (`/error` o ruta desconocida) — `error`

Mensaje genérico, nunca el detalle de un error de un IdP externo (principio de errores genéricos hacia afuera). Muestra el `traceId` cuando existe, para soporte.

---

## 6.2 admin-console

SPA React para administradores, servida por nginx en el mismo origen que su BFF (`ADMIN_CONSOLE_URL` en el auth-server). Sin sesión, redirige al login hospedado; con sesión, arma el menú **solo con los ítems cuyo permiso `:read` tiene el usuario** (la autoridad real es siempre el servidor: ocultar un botón no es seguridad, y cada llamada se valida con `@RequirePermissions`). Las operaciones de escritura muestran los botones según el permiso `:create`, `:update`, `:delete` que corresponda. Si una operación exige step-up, aparece un aviso `gd-stepup` con "Verificar de nuevo". La consola aplica el **branding de plataforma** (`GET /v1/platform/branding`) y la raíz es `.gd-shell`.

Hay un tenant operativo seleccionable (los endpoints `/v1/admin/tenants/:tenantId/...`), y los datos de pantalla se paginan por cursor; los listados tienen el filtro "incluir eliminados" cuando el usuario tiene permiso de auditoría y las filas eliminadas se pueden restaurar donde el API lo ofrece.

| Ruta               | Título                | `screenId`              | Permiso del menú              |
| ------------------ | --------------------- | ----------------------- | ----------------------------- |
| `/`                | Inicio                | `admin-home`            | (cualquier admin autenticado) |
| `/tenants`         | Tenants               | `admin-tenants`         | `tenants:read`                |
| `/users`           | Usuarios              | `admin-users`           | `users:read`                  |
| `/roles`           | Roles                 | `admin-roles`           | `roles:read`                  |
| `/clients`         | Clients               | `admin-clients`         | `api-clients:read`            |
| `/oauth-clients`   | Clientes OAuth        | `admin-oauth-clients`   | `clients:read`                |
| `/trusted-issuers` | Emisores de confianza | `admin-trusted-issuers` | `trusted-issuers:read`        |
| `/webhooks`        | Webhooks              | `admin-webhooks`        | `webhooks:read`               |
| `/email-rules`     | Reglas de email       | `admin-email-rules`     | `email-rules:read`            |
| `/consumers`       | Consumers             | `admin-consumers`       | `consumers:read`              |
| `/sources`         | Identidades           | `admin-sources`         | `identity-sources:read`       |
| `/captcha`         | Captcha               | `admin-captcha`         | `captcha:read`                |
| `/login-policy`    | Política de login     | `admin-login-policy`    | `login-policy:read`           |
| `/providers`       | Notificaciones        | `admin-providers`       | `notification-providers:read` |
| `/master-keys`     | Master keys           | `admin-master-keys`     | `master-keys:read`            |
| `/signing-keys`    | Claves de firma       | `admin-signing-keys`    | `signing-keys:read`           |
| `/maintenance`     | Mantenimiento         | `admin-maintenance`     | `maintenance:purge`           |
| `/branding`        | Branding              | `admin-branding`        | `branding:read`               |
| `/audit`           | Auditoría             | `admin-audit`           | `audit:read`                  |
| `/data-audit`      | Auditoría de datos    | `admin-data-audit`      | `data-audit:read`             |
| `/approvals`       | Aprobaciones          | `admin-approvals`       | `maker-checker:read`          |

Todas las pantallas aceptan los tokens globales del branding de plataforma y overrides `screens.<screenId>` con el `screenId` de la tabla. Los textos de la consola no son personalizables por API (los `texts` aplican a login-ui); se cambian con `custom.css` solo en estilo.

#### Idiomas

La consola está disponible en español (`es`, por defecto), inglés (`en`) y portugués de Brasil (`pt`). El idioma se resuelve así, en este orden: el parámetro `?lang=` de la URL, el valor guardado en `localStorage` (clave `gd-admin-lang`, validado contra la lista de idiomas), el idioma del navegador (`navigator.language`) y, si nada coincide, español. En el encabezado hay un selector accesible (`<label>` + `<select class="gd-select">`): al cambiarlo se actualizan los textos, `<html lang>`, las fechas y números (con `Intl` en el idioma activo) y se guarda la preferencia. Si la URL traía `?lang=`, el parámetro se quita para que la elección manual prevalezca en la próxima carga. La preferencia de idioma es lo único que la consola guarda en el navegador (nunca tokens ni datos de sesión). La pantalla de auditoría pide el catálogo de eventos en el idioma activo (parámetro `lang`), salvo que se elija otro en su filtro "Idioma de los textos".

### Inicio (`/`) — `admin-home`

Resumen de la sesión (`gd-profile`): cuenta, tenant de origen, tenant sobre el que operás, nivel de autenticación y los permisos concedidos (`gd-chips`). No requiere permiso específico.

### Tenants — `admin-tenants`

Alta (`slug`, `name`), edición (nombre, estado, MFA, passkey y **perfil de firma de tokens**: `classic`, `hybrid` o `pq`, con el aviso de que cambiarlo invalida los access tokens vigentes), activar/suspender (`PATCH`), eliminación lógica y restauración. Permisos de escritura: `tenants:create`, `tenants:update`, `tenants:delete`. Endpoints: `GET|POST /v1/admin/tenants`, `PATCH|DELETE /v1/admin/tenants/:id`, `POST /v1/admin/tenants/:id/restore`.

### Usuarios — `admin-users`

Listado, alta, edición, activar/desactivar, asignación de roles y eliminación lógica con restauración. Permisos: `users:create|update|delete` y `roles:assign` para asignar roles (cambios sensibles pueden entrar por maker-checker, ver Aprobaciones). Endpoints bajo `/v1/admin/tenants/:tenantId/users`.

### Roles — `admin-roles`

Roles y sus permisos `recurso:acción`. Los roles de sistema (`system`) no se editan ni se borran desde la UI. Permisos: `roles:create|update|delete`. Endpoints bajo `/v1/admin/tenants/:tenantId/roles` y `/permissions`.

### Clients — `admin-clients`

API clients (los 4 modos: `basic`, `api_key`, `client_credentials`, `signed`), perfiles de cliente y credenciales: crear, regenerar el secreto con período de gracia, cambiar estado con motivo y emitir una API key. **El secreto se muestra una sola vez** en un bloque `gd-secret` y no se vuelve a poder ver. Permisos: `api-clients:create|update|delete`, `client-profiles:update`. Endpoints bajo `/v1/admin/tenants/:tenantId/api-clients`, `.../credentials` y `.../client-profiles`.

### Clientes OAuth — `admin-oauth-clients`

Clientes OAuth registrados del tenant (distintos de los API clients de "Clients"): alta con nombre, tipo (público o confidencial), método de autenticación, **grants** de una allowlist (`implicit` y `password` no existen; el device grant se habilita acá), **perfil de firma de tokens** (hereda el del tenant, `classic`, `hybrid` o `pq`) y **redirect URIs exactas**, una por línea (sin comodines; `https` en producción), orígenes CORS, scopes y audiencias. En cada fila: activar o inactivar, **Credenciales de <nombre>** (rotar el secreto con período de gracia, agregar y retirar claves públicas de `private_key_jwt`), borrar y restaurar. **El secreto se muestra una sola vez** (bloque `gd-secret`, "Secreto del cliente" o "Secreto nuevo"). Restaurar deja el cliente suspendido y sin credenciales. Permisos: `clients:create|update|delete`; crear, cambiar y rotar exigen step-up. Endpoints bajo `/v1/admin/tenants/:tenantId/clients` ([4b, sección 17](04b-api-administracion.md)).

### Emisores de confianza — `admin-trusted-issuers`

Terceros cuyos JWT guardian acepta en token exchange y jwt-bearer: emisor (`iss`), **JWKS registrada** (JSON, solo claves públicas; rotarla es reemplazar el juego), algoritmos, audiencias, `client_id` autorizados del mismo tenant y claim del sujeto. Editar manda solo lo completado (la JWKS vacía conserva la actual); activar o inactivar, borrar y restaurar (vuelve suspendido). Permisos: `trusted-issuers:create|update|delete` con step-up. Endpoints bajo `/v1/admin/tenants/:tenantId/trusted-issuers` ([4b, sección 18](04b-api-administracion.md)).

### Webhooks — `admin-webhooks`

Endpoints de webhook del tenant: nombre, URL `https` (el host debe estar en la allowlist de salida) y eventos, uno por línea. **La clave de firma se muestra una sola vez** (`kid` y clave) al crear, al **rotar** (confirmación) y al restaurar (el restore rota la clave). También pausar, activar o inactivar y borrar. Permisos: `webhooks:create|update|delete`; crear y rotar exigen step-up. Endpoints bajo `/v1/admin/tenants/:tenantId/webhooks` ([4b, sección 19](04b-api-administracion.md)).

### Reglas de email — `admin-email-rules`

Rulesets de email del tenant, que otros sistemas consultan por `POST /v1/email-rules/evaluate`. **Listado**: búsqueda por código o nombre, filtros por estado (`activo`/`suspendido`) y modo (allowlist/denylist), versión y cantidad de reglas (activas de total); con `audit:read` también "Incluir eliminados" (restaurar desde la fila). **Crear** pide código (slug), nombre, descripción y modo.

El **detalle** de un ruleset tiene:

- **Estado**: _Suspender_ / _Reactivar_ (el interruptor de emergencia: los sistemas que consultan reciben "permitido" y la pantalla lo avisa), _Cambiar modo_ (un diálogo con la casilla **Conservar el resultado actual**, marcada por defecto: agrega un catch-all `*` con el efecto del default anterior; sin ella, lo que no coincide con ninguna regla pasa a decidirse al revés), _Exportar CSV_ y _Eliminar ruleset_.
- **Reglas** en orden de evaluación: prioridad, efecto, objetivo (dominio o email), operador, patrón, opciones (distingue mayúsculas, incluye subdominios), vigencia y estado (activa, inactiva, programada, vencida). Las reglas que no cambian ninguna decisión llevan la insignia **[sin efecto]** y el resumen del ruleset cuenta cuántas son. Acciones por regla: editar, activar o desactivar, eliminar (con confirmación) y restaurar (vuelve inactiva).
- **Formulario de regla** (alta y edición): objetivo, operador, patrón, efecto, prioridad (0 a 100000), distinguir mayúsculas, subdominios (solo dominio con "es igual"/"es distinto"), vigencia, activa y descripción. **Validar patrón** muestra en qué forma se guardará (p. ej. IDN a punycode) o qué campos fallan.
- **Probar un email**: decisión, motivo, regla que decide, email normalizado, versión y la **traza** regla por regla; con la casilla _Incluir la regla del formulario como borrador_ prueba una regla que todavía no guardaste.
- **Importar**: desde un CSV (pegado o cargado de un archivo) o desde otro ruleset; **Vista previa** (dry run) con a crear, duplicadas y errores por línea; _Aplicar importación_ solo se habilita sin errores (es todo o nada).
- **Copiar** el ruleset con otro código, nombre y modo.

Permisos: `email-rules:read` para ver, probar y exportar; `email-rules:write` para todo lo que cambia. Endpoints bajo `/v1/admin/tenants/:tenantId/email-rulesets` ([4b, sección 21](04b-api-administracion.md#21-reglas-de-email-por-tenant)). Textos en es/en/pt; los patrones y descripciones que vienen del servidor se muestran siempre como texto y no hay estilos en línea (CSP).

### Claves de firma — `admin-signing-keys`

Las claves de la JWKS con su estado (activa, pendiente, retirada) y si se publican, con su algoritmo (`ES256`, `RS256` o `ML-DSA-65`). Hay dos botones de rotación, uno por familia: **Rotar clave de firma** (clásica) y **Rotar clave post-cuántica (ML-DSA-65)**, que existe solo cuando algún tenant o cliente usa `hybrid` o `pq` y que, si todavía no hay ninguna, crea la primera. **Rotar** pre-publica la clave siguiente y se activa pasado el margen de la caché de la JWKS; **Retirar** cancela una pendiente o corta ya la publicación de una retirada. La activa no se retira. Nunca muestra material privado. Permisos de plataforma `signing-keys:read|rotate|retire`; rotar y retirar piden step-up. Endpoints `/v1/admin/signing-keys` ([4b, sección 20](04b-api-administracion.md)).

### Mantenimiento — `admin-maintenance`

**Purgar ahora** (con confirmación) dispara la misma tarea del job periódico y del CronJob y muestra solo conteos por tabla (o avisa que otro proceso ya purga). Permiso de plataforma `maintenance:purge` con step-up. Endpoint `POST /v1/admin/maintenance/purge`.

### Consumers — `admin-consumers`

Dos listas: consumers (sistemas que llaman) y sources (sistemas que exponen APIs). Permisos: `consumers:*` y `sources:*`. Endpoints `/v1/admin/tenants/:tenantId/consumers` y `/sources`.

### Identidades — `admin-sources`

Fuentes de identidad (`internal`, `oidc-federation`, `ldap`, `remote-verifier`, `trusted-issuer`) y sus reglas JIT. En cada fuente que no es `internal` está **Reglas de mapeo de <fuente>**: atributo del usuario externo (grupos, departamento...) a un rol del tenant o a un claim, con operador (`equals`, `suffix`, `glob`, `regex` RE2), activar o inactivar, borrar y restaurar. El servidor rechaza roles privilegiados, claims reservados y claims fuera de la allowlist, y muestra las razones cerradas. Permisos: `identity-sources:create|update|delete`. Endpoints bajo `/v1/admin/tenants/:tenantId/identity-sources`.

### Captcha — `admin-captcha`

Sitios de captcha: alta con hostnames, activar/inactivar, rotar secreta (se muestra una sola vez) y sitekey, restaurar y borrar. Permisos: `captcha:create|update|delete`. Endpoints bajo `/v1/admin/tenants/:tenantId/captcha-sites`.

#### Configurar un sitio (`/captcha/:siteId/config`) — `admin-captcha`

Pantalla por sitio (se llega con "Configurar" desde la lista; no aparece en el menú y hereda el `screenId` `admin-captcha`). Requiere `captcha:read` para verla y `captcha:update` para guardar (sin él queda en solo lectura, sin botones de edición). Tiene cuatro pestañas accesibles (`tablist`, navegables con flechas): **Configuración**, **Eventos**, **Analytics** e **Integración**.

- **Casilla, señales, widget y suspendido (Configuración):** "Cuándo exigir la casilla" (`never`, `always`, `risk`) con su umbral; los pesos de cada señal de interacción; el modo del widget (`managed`, `non_interactive`, `invisible`) y "Qué hace el sitio mientras está suspendido". Elegir **Dejar pasar** (`bypass`) muestra una alerta clara: mientras el sitio esté suspendido nadie se verifica; es solo un interruptor de emergencia.
- **Eventos:** log paginado (50 por página, "Cargar más") con filtros de resultado (varios), hostname, acción y rango de fechas; la acción por fila "Misma IP que …" filtra por el id del evento (la pantalla nunca ve ni muestra la IP ni su hash; el hash incluye la fecha, así que coincide solo dentro del mismo día UTC). Estado vacío explícito.
- **Analytics:** rango (24 horas, 7 o 30 días) y filtros de acción, hostname, navegador y sistema operativo; totales por resultado (emitidos, resueltos, fallidos, canjeados, escalados), tasa de resolución y de escalamiento, y la serie horaria en una tabla con **solo las horas con actividad**. Estado vacío cuando no hay actividad.
- **Integración:** código para pegar en **React, Next.js, NestJS y Java (Spring Boot)** con los paquetes reales (`@josepanz/guardian-captcha-widget`, `@josepanz/guardian-nestjs`, `io.github.josepanz.guardian`), la sitekey y las URLs del sitio (la URL del servidor se puede editar; por defecto, el origen de la consola), más un bloque de variables de entorno del backend. Cada bloque tiene su botón **Copiar**. Nunca muestra la secreta: lleva un marcador `<SECRETA_DEL_SITIO>` y se recuerda que la secreta solo se ve al crear o rotar.

- **Precarga:** hace `GET` del sitio y rellena **todo** el formulario con la `config` devuelta; guarda `version` (el `ETag`).
- **Secciones:** casilla (`interaction`), pesos de señales (`scoring`), widget, comportamiento suspendido (`onSuspended`), escalera (escalones `minScore` + tipo), bits de pow, slider, tiempos mínimos por tipo, puntos por fallo, acciones obligatorias, `bindIp`, idioma por defecto, gateway (provider, sitekey y failover; la secreta del proveedor no se muestra ni se edita acá, solo si existe) y banco de adivinanzas.
- **Adivinanzas:** tabla de preguntas con textos en `es`, `en`, `pt` (los demás idiomas que traiga el servidor se preservan). Las respuestas son **de solo escritura**: cada pregunta existente lista "Respuesta N (oculta)" con un botón para quitarla y un campo para agregar nuevas (una por línea). Si no se toca nada de las respuestas, no se manda `answers` ni `keepAnswers` y se conservan; si se tocan, se manda `keepAnswers` con las referencias que quedan más `answers` con las nuevas. Una pregunta nueva exige respuestas.
- **Guardar:** calcula qué secciones cambiaron; si ninguna, avisa "Sin cambios" y **no envía nada**. Si hay cambios, muestra el resumen (antes → después; en adivinanzas solo conteos, nunca respuestas), exige el **motivo** (`reason`, obligatorio, hasta 200) y envía solo las secciones cambiadas con `If-Match: "<version>"`. Si cambió algo de `riddles`, manda la lista completa.
- **Errores:** 412 avisa que otro administrador cambió la configuración y ofrece recargar (se descartan los cambios sin guardar); 422 muestra la lista de problemas del servidor (`reasons`, traducidos) junto al formulario.
- **Seguridad:** las respuestas nunca se guardan en el almacenamiento del navegador ni se registran, se limpian al guardar bien, y todo se renderiza como texto. La vista "JSON avanzada" es de solo lectura y muestra las secciones que se enviarían con las respuestas ocultas (`***`).
- **Endpoints:** `GET` y `PATCH /v1/admin/tenants/:tenantId/captcha-sites/:siteId` ([4b §8.1](04b-api-administracion.md)), `GET .../events` ([4b §8.2](04b-api-administracion.md)) y `GET .../metrics` con filtros.

```mermaid
sequenceDiagram
  autonumber
  actor A as Administrador
  participant P as admin-console
  participant S as auth-server
  A->>P: Configurar sitio
  P->>S: GET captcha-sites/:siteId
  S-->>P: 200 config + version (ETag "7")
  A->>P: edita secciones y respuestas
  A->>P: Revisar cambios
  P->>P: calcula secciones cambiadas (sin cambios: no envía)
  P-->>A: resumen y motivo obligatorio
  A->>P: Confirmar y guardar
  P->>S: PATCH solo secciones cambiadas + reason, If-Match "7"
  alt versión vigente
    S-->>P: 200 nuevo SiteView, ETag "8"
    P-->>A: guardado (campos de respuesta limpios)
  else otro admin cambió antes
    S-->>P: 412 VERSION_CONFLICT
    P-->>A: aviso y recargar
  else config inválida
    S-->>P: 422 CAPTCHA_CONFIG_INVALID reasons
    P-->>A: lista de problemas
  end
```

### Política de login — `admin-login-policy`

Dos formularios con los rangos del servidor: por tenant (`maxFailedAttempts`, `lockoutSeconds`, `lockoutMaxSeconds`) y, si tenés `platform-settings:read`, la política por IP de plataforma. Escritura: `login-policy:update` y `platform-settings:update`. Endpoints: `GET|PUT /v1/admin/tenants/:tenantId/login-policy` y `/v1/admin/platform/login-policy`.

### Notificaciones — `admin-providers`

Proveedores de SMS y email en base: CRUD, estado (`PATCH .../status`), **prueba de envío** (`POST .../:id/test`, con límite de frecuencia) y secretos **de solo escritura** (la UI solo muestra "secreto configurado"). Si el maker-checker está activo, cambiar secretos genera una aprobación. Permisos: `notification-providers:create|update|delete|test`; el ledger de envíos requiere `notifications:read`. Endpoints bajo `/v1/admin/notification-providers`.

### Master keys — `admin-master-keys`

Tabla de versiones y su estado. **Rotar** (`POST /v1/admin/master-keys`, permiso `master-keys:rotate`) crea una versión `pending` que pasa a `active` cuando un segundo admin aprueba; **verificar** (`POST .../verify`, `master-keys:verify`); **retirar** una versión en estado verify-only (`POST .../:version/retire`, `master-keys:retire`), que dispara el re-cifrado. Nunca se muestra material de claves. Pide step-up.

```mermaid
sequenceDiagram
  participant A as Admin 1
  participant C as admin-console
  participant S as auth-server
  participant B as Admin 2
  A->>C: Rotar
  C->>S: POST /v1/admin/master-keys
  S-->>C: 202 aprobación pendiente
  B->>C: Aprobaciones > Aprobar
  C->>S: POST .../maker-checker/:id/approve
  S-->>S: versión pending pasa a active
  A->>C: Retirar versión anterior
  C->>S: POST /v1/admin/master-keys/:version/retire
```

### Branding — `admin-branding`

Editor de tokens con **vista previa en vivo** (`gd-preview`, `gd-branding`), selector de destino (tenant o plataforma) y de pantalla para los overrides. Lee `GET /v1/admin/tenants/:tenantId/branding` (o `GET /v1/admin/platform/branding`, el documento guardado de la plataforma) y guarda con `PUT` (reemplaza el documento completo). Si el contraste no cumple AA, el servidor responde 422 y la pantalla lista los motivos. Permisos: `branding:read|update` (tenant) y `platform-settings:read|update` (plataforma).

### Auditoría — `admin-audit`

Eventos de seguridad con filtros por código, actor, rango, `traceId` e idioma de los textos del catálogo (por defecto, el de la consola), y la opción "incluir cambios de datos" (vista unificada, requiere `data-audit:read`). Con `audit:verify` aparece el botón de verificación de la cadena hash. Endpoints: `GET /v1/admin/tenants/:tenantId/audit` y `POST .../audit/verify`.

### Auditoría de datos — `admin-data-audit`

Cambios de configuración (tabla, registro, actor, rango) con el diff antes/después (`gd-diff`, sin secretos: las columnas sensibles están redactadas). Con `data-audit:verify`, verifica las dos cadenas. Endpoints: `GET /v1/admin/tenants/:tenantId/data-audit` y `POST /v1/admin/platform/data-audit/verify`.

### Aprobaciones — `admin-approvals`

Arriba, la **política de doble control del tenant**: si está activo (o rige la variable de entorno) y para qué acciones (`tenant.create`, `role.assign`, `permission.grant`, `notification-provider.create|update`); las de master key son siempre obligatorias y se listan aparte. Guardar o volver a los valores por defecto exige `maker-checker:configure` y step-up. Debajo, las solicitudes pendientes: aprobar o rechazar (permiso `maker-checker:approve`); el solicitante no puede aprobar lo suyo. Endpoints bajo `/v1/admin/tenants/:tenantId/maker-checker` (y `.../policy`).

### Ejemplos de `custom.css` para la consola

```css
/* Tabla de auditoría más compacta */
[data-gd-screen="admin-audit"] .gd-table {
  font-size: 0.85rem;
}
/* Resaltar el secreto que se muestra una sola vez */
[data-gd-screen="admin-clients"] .gd-secret,
[data-gd-screen="admin-captcha"] .gd-secret {
  outline: 2px solid var(--gd-danger);
}
/* Diff de auditoría de datos con letra monoespaciada */
[data-gd-screen="admin-data-audit"] .gd-diff {
  font-family: ui-monospace, monospace;
}
/* Barra superior más baja en todas las pantallas */
.gd-topbar {
  padding-block: 0.25rem;
}
```

Para montar el `custom.css` (compose, ConfigMap) y la CSP, seguí [7. Theming](07-theming.md).
