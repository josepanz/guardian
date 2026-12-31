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
| `/terms`                  | Aceptación de términos   | `terms`                                           |
| `/consent`                | Consentimiento           | `consent`                                         |
| `/account`                | Mi cuenta                | `account`                                         |
| `/logout`                 | Cierre de sesión         | `logout`                                          |
| `/device`                 | Código de un dispositivo | `device`                                          |
| `/error` y cualquier otra | Error genérico           | `error`                                           |

**Idiomas:** login-ui, el widget de captcha, las notificaciones y los nombres de auditoría están en `es`, `en` y `pt` (portugués de Brasil). Prioridad de elección: `?lang=` de la URL > preferencia guardada > idioma del navegador > `es`. Todas las pantallas de login-ui, incluida Mi cuenta, muestran arriba a la derecha un **selector de idioma** (`<label>` + `<select class="gd-lang-select">`, cada opción en su propio idioma: Español, English, Português). Al cambiarlo, la pantalla se traduce sin recargar, `<html lang>` se actualiza, se guarda la preferencia y se reescribe `lang` en la URL (`history.replaceState`) conservando `interaction_id`, `tenant`, `token` y el resto; al pasar de pantalla el idioma viaja en la URL. La preferencia es lo único que login-ui guarda en el navegador: `localStorage`, clave `guardian.lang`, validada contra `es`/`en`/`pt` al leer y al escribir (una guarda estática fija que solo `src/i18n/preference.ts` toca el almacenamiento). Si el cliente OAuth manda `ui_locales` en `/oauth2/authorize`, el servidor agrega `lang=<primer idioma soportado>` a la redirección a login-ui (ver [4a](04a-api-publica.md#get-oauth2authorize)). La consola de administración ya tenía su propio selector (ver 6.2).

Textos personalizables en todas las pantallas de login-ui (por idioma `es`/`en`/`pt`, hasta 200 caracteres): `loginTitle`, `loginSubtitle`, `consentTitle` y `footer`. El resto de los textos sale de los diccionarios de la app. Tokens: los de la tabla de `docs/THEMING.md` (paleta, `radius`, `spacing`, `shadow`, `buttonStyle`, `logoPosition`, `logoUrl`, fuente).

### Login (`/`, `/login`) — `login`

- **Qué hace:** pide correo y contraseña; si el tenant tiene captcha activo para la acción, muestra el widget (`gd-captcha`); ofrece federación (`gd-federation`, un botón por fuente OIDC; las fuentes de **Google** y **Apple** muestran su botón de marca "Continuar con Google" / "Continuar con Apple" con un ícono SVG decorativo y las clases `gd-provider gd-provider--google|apple`, sin estilos en línea; el resto usa "Continuar con <nombre>"; si hay **dos o más fuentes del mismo proveedor** (p. ej. dos de Google) cada botón agrega el nombre que les puso el administrador: "Continuar con Google (Cuenta corporativa)", es/en/pt), passkey como primer factor (`gd-passkey`, `screenId` `passkey`) y enlaces a restablecer contraseña y registro (`gd-links`).
- **Captcha (1.13.0, igual en registro y en el pedido de restablecimiento):** debajo del widget, una fila de estado (`gd-captcha-status`, `aria-live="polite"`, es/en/pt) con `data-gd-captcha-status` = `verifying`, `interaction`, `verified` o `failed`, y el botón **Reintentar** (`gd-captcha-retry`) si falló o tardó. El botón de envío ya no se deshabilita mientras no hay token: al enviar se espera hasta 15 s. Si la casilla está a la vista pide completarla; si tarda, lo dice; si falló, pide reintentar. Tras cada envío el widget se renueva (el token es de un solo uso). Funciona igual en modo invisible: queda solo la fila.
- **Campo señuelo (1.13.0):** login, registro y reset incluyen `website` fuera de la pantalla, fuera del orden de tabulación y oculto a lectores; solo se envía si llega con valor. Para que el servidor lo use, `AUTH_HONEYPOT_FIELD=website` ([3.10](03-configuracion.md)).
- **Diseño (1.13.0):** tokens por defecto nuevos (base neutra, verde petróleo suave, radio 6 px, tarjeta con línea fina), acción principal a todo el ancho y legible desde 320 px. Las variables `--gd-*` del branding siguen mandando.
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

**Enlaces que conservan la interacción.** "Olvidé mi contraseña" (`/reset`) y "Crear cuenta" (`/register`) llevan `interaction_id`, `tenant` y `lang`; los "Volver a iniciar sesión" de registro, restablecimiento y verificación de correo regresan a `/login?interaction_id=…&lang=…`. Si se entra a `/login` **sin** `interaction_id` (URL tipeada, marcador viejo) no se muestra el error genérico sino "Iniciá sesión desde la aplicación", con un único enlace a **Mi cuenta** (`/account`, ruta fija del mismo origen: ningún parámetro de la URL se usa como destino, así que no hay open redirect). El resto de las pantallas con interacción (`/consent`, `/terms`, `/notice`, `/mfa`, `/mfa/enroll`, `/stepup`) sin `interaction_id` siguen mostrando el error genérico.

### Registro (`/register?tenant=<slug>`) — `login`

- **Qué hace:** alta de usuario con correo, contraseña (con indicaciones de política, `PasswordFields`) y nombre opcional. Si el tenant tiene documentos legales vigentes, debajo del formulario aparecen sus enlaces y una **casilla por documento obligatorio** (el botón queda deshabilitado hasta marcarlas todas; `GET /v1/tenants/:slug/legal`). Al terminar informa que se envió un correo de verificación. El slug del tenant viaja en `?tenant=` (`^[a-z0-9][a-z0-9-]{0,63}$`).
- **Permisos:** públicos; el servidor responde siempre 202 (no revela si el correo ya existe).
- **Endpoints:** `GET /v1/tenants/:slug/legal` y `POST /v1/tenants/:slug/register` (con `acceptedDocuments` y cabecera de captcha si la política lo exige).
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

### Aviso posterior al login (`/notice`) — `login`

- **Qué hace:** paso intermedio y **no bloqueante**, solo tras una autenticación exitosa y solo si hay algo que avisar: la contraseña está por vencer (`PASSWORD_EXPIRY_WARNING_DAYS`, con la fecha y los días restantes) y/o el usuario no tiene nombre. Botones: **Cambiar ahora** (lleva a "Mi cuenta", sección de contraseña), **Completar mi nombre** (sección de perfil) y **Más tarde**, que continúa el flujo OAuth (consentimiento o `resume`) sin cambiar nada. Los avisos son `role="status"` (región `aria-live="polite"`: se anuncian sin interrumpir); el error de carga, `role="alert"`.
- **Endpoints:** `GET /v1/interactions/:id/notices` (404 si la interacción no está autenticada: nada se revela antes de autenticar). Ver [5.3](05-flujos.md#53-authorization-code--pkce) y [4a](04a-api-publica.md).
- **Personalizable:** comparte el `screenId` `login` (sin pantalla nueva en el catálogo de theming) y usa clases ya estables (`gd-notice`, `gd-actions`, `gd-button`, `gd-hint`).

### Aceptación de términos (`/terms`) — `terms`

- **Qué hace:** paso **bloqueante** tras autenticar y antes del consentimiento, solo si el tenant tiene un documento legal obligatorio vigente que la persona todavía no aceptó (nueva versión incluida). Lista cada documento con su nombre y versión, el **texto corto** en el idioma activo (con respaldo a otro disponible; siempre como texto, nunca HTML), el enlace al documento (solo `https`, en pestaña nueva con `rel="noopener noreferrer"`) y una **casilla por documento obligatorio**. "Aceptar y continuar" queda deshabilitado hasta marcarlas todas y sigue el `next` del servidor; "Rechazar" cancela la interacción y vuelve al cliente con el error OAuth `access_denied`. Si no queda nada por aceptar (por ejemplo, al recargar), continúa solo.
- **Consentimiento abierto a mano:** si `/consent` se abre con términos pendientes, el estado de la interacción trae `step: "terms"` y la UI navega a `/terms`. Tras aceptar, si hay avisos diferidos, el servidor responde `next: "notice"` y se muestra `/notice` antes de continuar (oleada 20d).
- **Endpoints:** `GET /v1/interactions/:id/terms` (404 si la interacción no está autenticada: nada se revela antes), `POST /v1/interactions/:id/terms {accepted}` y `POST /v1/interactions/:id/terms/decline`. Flujo completo en [5.20](05-flujos.md#520-aceptación-de-términos-en-el-login).
- **Personalizable:** `screenId` `terms` (nuevo en el catálogo versión 6) y clases estables `gd-legal`, `gd-legal-item`, `gd-legal-name`, `gd-legal-text`, `gd-check`, `gd-actions`, `gd-button`, `gd-hint`.

```css
[data-gd-screen="terms"] .gd-legal-name {
  font-size: 1.05rem;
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
- **Avisos de cuenta:** arriba aparece, si corresponde, la región "Avisos de tu cuenta" con **banners `role="status"`**: la contraseña vence en N días (con enlace a "Cambiar contraseña"; solo si el servidor marca `passwordExpiryWarning`) y el nombre faltante (con enlace a completarlo).
- **Nombre editable:** el perfil permite editar el **nombre para mostrar** (`PATCH /v1/me`, 1 a 100 caracteres; letras, números, espacios y `. , ' _ -`; error de validación enlazado al campo). **El email no se edita.** En cuentas aprovisionadas por JIT el IdP aporta el nombre solo al crear la cuenta, así que lo editado se conserva en los logins siguientes (ver [4a](04a-api-publica.md#patch-v1me-editar-el-nombre)).
- **Datos adicionales:** si el tenant declaró atributos `editableBy: self` ([15](15-extender-guardian.md)), una sección los muestra y deja editarlos (`PATCH /v1/me/attributes`); solo se envía lo que cambió y los errores del servidor se traducen por campo. El **alta** (`/register`) pide los obligatorios (`GET /v1/tenants/:slug/register-fields`). Etiquetas y valores se muestran como texto.
- **Términos aceptados:** si el tenant usa documentos legales, una sección lista qué versión aceptó la persona y cuándo (`gd-legal`), marca las que ya tienen una versión más nueva y avisa lo pendiente (`GET /v1/me/legal`). Es solo lectura: la aceptación se hace en el login.
- **Sesiones al instante y "Cerrar sesión":** al cerrar una sesión o "las demás", la lista se actualiza en el momento (las sesiones que la pantalla revocó salen de inmediato y no reaparecen por una lectura atrasada) y se vuelve a leer del servidor. "Cerrar sesión" va en un bloque propio al final (`gd-account-logout`: separado del cambio de contraseña por un filete y a todo el ancho en móvil).
- **Permisos:** requiere sesión; opera siempre sobre el propio usuario (los endpoints `/v1/me/...` no aceptan un id ajeno).
- **Endpoints:** `GET /v1/me`, `POST /v1/me/factors/totp|otp|webauthn/...`, `DELETE /v1/me/factors/:id`, `POST /v1/me/recovery-codes`, `GET /v1/me/sessions`, `DELETE /v1/me/sessions/:id`, `POST /v1/me/sessions/revoke-others`, `POST /v1/me/password`, `PATCH /v1/me`, `GET /v1/me/legal`.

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
| `/resources`       | Recursos (APIs)       | `admin-resources`       | `resources:read`              |
| `/legal`           | Documentos legales    | `admin-legal`           | `legal:read`                  |
| `/attributes`      | Atributos             | `admin-attributes`      | `attributes:read`             |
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

#### Diseño, menú y apariencia (1.13.0)

El menú agrupa las mismas rutas (sin cambiar permisos ni `screenId`) en **Identidad**, **Acceso y clientes**, **Seguridad**, **Plataforma** y **Actividad**; en móvil es una tira con desplazamiento propio. El encabezado suma el selector **Apariencia** (del sistema, claro u oscuro): escribe `data-gd-scheme` en `<html>` y guarda la elección en `localStorage` (`gd-admin-scheme`). Si el branding de plataforma fija `colorScheme` (`light` o `dark`), el selector queda deshabilitado y no lo pisa. Los estados se muestran como etiquetas (`gd-badge`) con texto y tono, las cargas como barras de relleno (con texto para lectores de pantalla y sin animación si se pide menos movimiento) y los botones de fila muestran un texto corto; su nombre accesible sigue incluyendo la fila ("Inactivar ana@example.com").

#### Idiomas

La consola está disponible en español (`es`, por defecto), inglés (`en`) y portugués de Brasil (`pt`). El idioma se resuelve así, en este orden: el parámetro `?lang=` de la URL, el valor guardado en `localStorage` (clave `gd-admin-lang`, validado contra la lista de idiomas), el idioma del navegador (`navigator.language`) y, si nada coincide, español. En el encabezado hay un selector accesible (`<label>` + `<select class="gd-select">`): al cambiarlo se actualizan los textos, `<html lang>`, las fechas y números (con `Intl` en el idioma activo) y se guarda la preferencia. Si la URL traía `?lang=`, el parámetro se quita para que la elección manual prevalezca en la próxima carga. La consola guarda en el navegador solo tres cosas: la preferencia de idioma, la de apariencia y los flags de "tutorial ya visto" (ver 6.2.1); nunca tokens ni datos de sesión. La pantalla de auditoría pide el catálogo de eventos en el idioma activo (parámetro `lang`), salvo que se elija otro en su filtro "Idioma de los textos".

#### 6.2.1 Ayudas, tutoriales y exportación

**Tutoriales guiados.** Cada pantalla clave tiene un tour accesible, **sin dependencias nuevas** (componente propio `tour/Tour.tsx`): un overlay con el elemento resaltado y un popover anclado a él. Pantallas con tour: Captcha (lista, configuración, eventos, analytics e integración: cada pestaña tiene el suyo), Reglas de email (lista, detalle e importar), Clients (API clients), Consumers (integraciones M2M), Master keys, Usuarios y Roles.

- **Arranque:** solo **la primera vez por pantalla** (o pestaña) y con el botón **"Ver tutorial"**, que lo relanza siempre. Solo hay un tutorial activo a la vez: si dos se abren juntos (detalle de reglas e importación), el segundo espera a que se cierre el primero. No se superpone a un diálogo ya abierto.
- **Teclado y foco:** `Esc` cierra, `←` y `→` navegan, `Enter` avanza si el foco está en el popover, `Tab` queda dentro del popover. El foco va al popover (`role="dialog"`, `aria-modal`, con título y descripción) en cada paso y vuelve a donde estaba al cerrar; "Paso n de m" es una región `aria-live="polite"`. `Esc` se atiende en captura y no se propaga: cerrar el tutorial **no cierra un diálogo** que haya debajo.
- **Pasos omitidos:** un paso cuyo elemento `data-tour="..."` no está en pantalla (el usuario no tiene el permiso, el panel está cerrado) se omite; "Paso 1 de 3" cuenta solo los que sí están.
- **CSP:** sin estilos en línea. La posición se escribe por CSSOM como variables CSS (`--gd-tour-top`, `--gd-tour-left`, `--gd-tour-spot-*`) que consumen las reglas `.gd-tour-*`.
- **Almacenamiento:** una única clave versionada, `gd-admin-tours:v1`, con **flags booleanos** `{ "<id del tour>": true }` (se marca al cerrar el tutorial). Lo leído se valida y lo ajeno se ignora; si el navegador no deja guardar, el tutorial simplemente se vuelve a ofrecer. Subir la versión de la clave (`v2`) vuelve a mostrar todos los tutoriales. Está exceptuado explícitamente en la guarda estática, junto con el idioma, y un test fija la lista de módulos que tocan el almacenamiento.
- **Agregar uno:** definir los pasos en `tour/tours.ts`, sus textos `tour.<clave>.title|body` en `i18n/groups/help.ts` (es/en/pt) y los anclajes `data-tour` (los componentes `Section` y `DataTable` aceptan `tour="..."`).

**Ayudas contextuales (`InfoTip`).** Un botón "i" junto a los campos no obvios (`help` en `Field`, `Area`, `Select` y `Check`): contraseña inicial, rol privilegiado, permisos, consumer, perfil, modos de autenticación, scopes y vencimiento de un client, audiencia de una fuente M2M, rotación de master key, hosts, prueba de trabajo, puntaje, widget y gateway del captcha, código, modo, patrón y CSV de las reglas de email, e "incluir eliminados". Patrón disclosure accesible: el botón tiene nombre ("Ayuda sobre …") y `aria-expanded`; `Enter` o `Espacio` lo abren y cierran, `Esc` lo cierra y devuelve el foco, el clic afuera o salir con `Tab` lo cierran. El texto es `role="note"` y siempre texto plano.

**Exportar a CSV.** Los listados de **Usuarios**, **Roles**, **Clients** (API clients), **Auditoría** (eventos) y **Auditoría de datos** tienen el botón "Exportar CSV". No hay pantalla de Permisos en la consola (los permisos se ven y editan dentro de cada rol), así que no hay export de permisos aparte; las columnas de permisos van en el CSV de Roles. Reglas:

- **Exporta lo filtrado:** usa la misma consulta que la tabla (filtros, "incluir eliminados"). Si la lista es paginada en el servidor, recorre las páginas con el cursor hasta un **tope de 10.000 filas** y, si hubo más, **avisa** (`role="status"`: "Se exportaron solo las primeras N filas…") para que se acoten los filtros.
- **Permiso:** el de lectura de la pantalla (`users:read`, `roles:read`, `api-clients:read`, `audit:read`, `data-audit:read`); sin él, la pantalla ni se ofrece.
- **Seguridad del archivo:** BOM UTF-8 (Excel detecta tildes y eñes), separador `,`, saltos `CRLF` y **protección contra inyección de fórmulas**: una celda que empieza con `= + - @`, tab o retorno se prefija con `'` (mismo criterio que el CSV de reglas de email del auth-server); las celdas con comillas, comas o saltos se entrecomillan.
- **Nunca secretos ni hashes:** Clients exporta solo metadatos públicos (nombre, `client_id`, modos, scopes, estado, vencimiento, último uso: sin secretos, API keys ni hashes de credenciales); Auditoría omite el hash de la cadena; Auditoría de datos exporta metadatos y los **nombres** de las columnas cambiadas, no el antes y el después.
- **Sin dependencias:** el archivo se arma en el navegador (`Blob`) y se descarga con un enlace temporal; no hay xlsx.

**Duplicar un rol.** En Roles, la acción "Duplicar <rol>" (con `roles:create`; **no** disponible para roles de sistema) precarga el formulario "Nuevo rol" con los permisos, la descripción y la marca de privilegiado del original y el nombre "Copia de <rol>", lleva el foco al nombre y avisa con `role="status"`. Se revisa y edita antes de crear; el original no cambia. Duplicar un rol privilegiado conserva la marca (la asignación de la copia también pasará por maker-checker).

### Inicio (`/`) — `admin-home`

Resumen de la sesión (`gd-profile`): cuenta, tenant de origen, tenant sobre el que operás, nivel de autenticación y los permisos concedidos (`gd-chips`). No requiere permiso específico.

### Tenants — `admin-tenants`

Alta (`slug`, `name`), edición (nombre, estado, MFA, passkey, **autoregistro de cuentas** y **perfil de firma de tokens**: `classic`, `hybrid` o `pq`, con el aviso de que cambiarlo invalida los access tokens vigentes), activar/suspender (`PATCH`), eliminación lógica y restauración. La casilla de autoregistro solo se manda si cambió. Un tenant suspendido se puede reactivar o eliminar desde la lista (el servidor lo permite únicamente para eso). "Operar sobre" cambia el tenant de trabajo: el encabezado ("operando sobre Nombre (slug)"), el Inicio y los títulos de las tablas muestran el **nombre** del tenant, nunca su id opaco. Permisos de escritura: `tenants:create`, `tenants:update`, `tenants:delete`. Endpoints: `GET|POST /v1/admin/tenants`, `PATCH|DELETE /v1/admin/tenants/:id`, `POST /v1/admin/tenants/:id/restore`.

### Usuarios — `admin-users`

Listado, alta, edición, activar/desactivar, asignación de roles y eliminación lógica con restauración, y **Exportar CSV** y tutorial (ver 6.2.1). Permisos: `users:create|update|delete` y `roles:assign` para asignar roles (cambios sensibles pueden entrar por maker-checker, ver Aprobaciones). Endpoints bajo `/v1/admin/tenants/:tenantId/users`.

**Importar usuarios** (oleada 20a, permiso `users:import`, solo si lo tenés): sección al pie de la pantalla para subir un JSON (`[...]` o `{ "users": [...] }`, hasta 1000 filas) con la casilla **Simulación** marcada por defecto; muestra creados, omitidos y las filas rechazadas con su motivo. Pide MFA reciente. No es una pantalla nueva del catálogo de branding (mismo `screenId` `admin-users`). Guía: [12.11](12-operacion.md#1211-migrar-usuarios-desde-otro-sistema).

### Roles — `admin-roles`

Roles y sus permisos `recurso:acción`. Los permisos se **eligen de una lista con casillas** tomada del catálogo (`GET /v1/admin/permissions`, requiere `permissions:read`): agrupados por recurso, con filtro, y los comodines (`users:*`) rotulados «todas las acciones»; lo que un rol ya tiene y no está en el catálogo aparece aparte («Fuera del catálogo») para poder quitarlo. Sin `permissions:read`, o si el catálogo no carga, la pantalla vuelve al cuadro de texto (una clave por línea). Pedir un permiso inexistente da un **422** que nombra cuál es («el permiso «users:leer» no existe en el catálogo») y recuerda elegir de la lista. Además hay **Duplicar**, **Exportar CSV** y tutorial (ver 6.2.1). Al editar los permisos de un rol, si tenés `tenants:update` aparece **Política MFA de <rol>** (20e): modo propio del rol (_sin política propia_, apagado, opcional u obligatorio) y los **factores permitidos** (TOTP, email, SMS, WebAuthn); se guarda por el PATCH del tenant tocando solo la entrada de ese rol (exige MFA reciente y queda como `MFA_POLICY_CHANGED`). Rige el más estricto entre tenant, roles y cliente; lo que el rol no declara nunca baja lo que exigen los otros niveles. El modelo es modo + factores permitidos: no existe un «factor obligatorio» suelto. Los roles de sistema (`system`) no se editan ni se borran desde la UI. Permisos: `roles:create|update|delete`. Endpoints bajo `/v1/admin/tenants/:tenantId/roles` y `/permissions`.

### Clients — `admin-clients`

API clients (los 4 modos: `basic`, `api_key`, `client_credentials`, `signed`), perfiles de cliente y credenciales: crear, regenerar el secreto con período de gracia, cambiar estado con motivo y emitir una API key; **Exportar CSV** (solo metadatos) y tutorial (ver 6.2.1). **El secreto se muestra una sola vez** en un bloque `gd-secret` y no se vuelve a poder ver. Permisos: `api-clients:create|update|delete`, `client-profiles:update`. Endpoints bajo `/v1/admin/tenants/:tenantId/api-clients`, `.../credentials` y `.../client-profiles`.

### Clientes OAuth — `admin-oauth-clients`

Clientes OAuth registrados del tenant (distintos de los API clients de "Clients"): alta con nombre, tipo (público o confidencial), **tipo de aplicación** (web, o nativa de RFC 8252: con InfoTip que explica App Links y Universal Links frente a esquema propio y loopback; elegir nativa fuerza cliente público, tilda el consentimiento y ofrece _Cliente propio de confianza_, que se audita), método de autenticación, **grants** de una allowlist (`implicit` y `password` no existen; el device grant se habilita acá), **perfil de firma de tokens** (hereda el del tenant, `classic`, `hybrid` o `pq`) y **redirect URIs exactas**, una por línea (sin comodines; `https` en producción; para una nativa también esquema propio de dominio inverso y loopback `127.0.0.1`/`[::1]`), con **validación en vivo** línea por línea según el tipo de aplicación (mensajes es/en/pt; el servidor valida de nuevo), orígenes CORS, scopes y audiencias. En cada fila: activar o inactivar, **Credenciales de <nombre>** (rotar el secreto con período de gracia, agregar y retirar claves públicas de `private_key_jwt`), borrar y restaurar. **El secreto se muestra una sola vez** (bloque `gd-secret`, "Secreto del cliente" o "Secreto nuevo"). Restaurar deja el cliente suspendido y sin credenciales. **Acceso de <nombre>** (20e, al elegir "Credenciales de <nombre>"): edita la **allowlist de recursos** de un cliente existente (casillas de los recursos activos con lo ya concedido marcado, más un cuadro para audiencias sin recurso registrado, que se conservan) y, en apps nativas, la casilla _Cliente propio de confianza_; los dos cambios exigen step-up y quedan auditados. **Permisos asignados a <nombre>** (20f, solo lectura, en clientes con `client_credentials`): lo que llevan los tokens del cliente, agrupado por recurso (`GET .../clients/:clientId/resource-permissions`, permiso `clients:read`; excluye recursos y permisos borrados). Se editan desde la pantalla del recurso. La validación en vivo de redirect URIs usa la **misma regla que el servidor**, incluido si es producción (lo lee de `GET .../clients/rules`). **MFA del cliente**: en el alta y en la sección "MFA de <nombre>" (al elegir "Credenciales de <nombre>") se elige sin política propia, opcional u obligatorio y los factores permitidos, con ayuda "opcional por defecto; obligatorio solo si lo marcás"; la tabla muestra el resumen en la columna MFA. En **Tenants → editar** el modo MFA, los factores permitidos y el modo de un rol (nombre del rol + modo) usan los mismos campos. Permisos: `clients:create|update|delete`; crear, cambiar y rotar exigen step-up. Endpoints bajo `/v1/admin/tenants/:tenantId/clients` ([4b, sección 17](04b-api-administracion.md)).

### Emisores de confianza — `admin-trusted-issuers`

Terceros cuyos JWT guardian acepta en token exchange y jwt-bearer: emisor (`iss`), **JWKS registrada** (JSON, solo claves públicas; rotarla es reemplazar el juego), algoritmos, audiencias, `client_id` autorizados del mismo tenant y claim del sujeto. Editar manda solo lo completado (la JWKS vacía conserva la actual); activar o inactivar, borrar y restaurar (vuelve suspendido). Permisos: `trusted-issuers:create|update|delete` con step-up. Endpoints bajo `/v1/admin/tenants/:tenantId/trusted-issuers` ([4b, sección 18](04b-api-administracion.md)).

### Webhooks — `admin-webhooks`

Endpoints de webhook del tenant: nombre, URL `https` (el host debe estar en la allowlist de salida) y **eventos elegidos del catálogo** con casillas (el catálogo lo publica el servidor: la pantalla no acepta texto libre; hay una casilla "Todos los eventos de usuario" `user.*`). **La clave de firma se muestra una sola vez** (`kid` y clave) al crear, al **rotar** (confirmación) y al restaurar (el restore rota la clave). También pausar, activar o inactivar y borrar. Permisos: `webhooks:create|update|delete`; crear y rotar exigen step-up. Endpoints bajo `/v1/admin/tenants/:tenantId/webhooks` ([4b, sección 19](04b-api-administracion.md)).

Por cada webhook: **Enviar prueba** (evento `webhook.test`, solo con el endpoint activo y `webhooks:update`) y **Ver entregas**, que abre el historial con filtros por estado y evento. Cada fila muestra el evento, el estado (pendiente, entregada, fallida/dead-letter o descartada), los intentos, el resultado (código estable del fallo y estado HTTP), la fecha y el próximo intento. **Ver detalle** muestra el cuerpo del evento como **texto** (nunca firma ni cabeceras) y **Reentregar** crea una entrega nueva del mismo evento (mismo `id`; el receptor debe deduplicar). Con solo `webhooks:read` se ve el historial pero no hay prueba ni reentrega. Contrato completo: [capítulo 14](14-eventos-webhooks.md).

### Recursos (APIs) — `admin-resources`

Las APIs del integrador y sus permisos (oleada 18b). **Listado**: identificador (el `aud` del token), nombre, cantidad de permisos y estado; _Incluir eliminados_ (con `audit:read`), **Exportar CSV**, activar/inactivar, borrar (con confirmación) y restaurar (vuelve deshabilitado y sin asignaciones). **Nuevo recurso** pide identificador (URI absoluta o id sin espacios; no se cambia después), nombre, descripción y el catálogo inicial, uno por línea: `orders:read` o `orders:read | Ver pedidos | View orders | Ver pedidos` (descripciones es, en, pt opcionales). **Administrar** abre el detalle: la tabla del **catálogo** (clave y descripción en el idioma de la consola, borrar un permiso con confirmación y step-up), un formulario para **agregar permisos** y la **asignación a roles**: se elige un rol y se marcan los permisos de este recurso que recibe (_Guardar asignación_ reemplaza lo que el rol tenía de este recurso; exige MFA reciente). Con InfoTip en identificador, claves y asignación, y un tutorial (_Ver tutorial_). En **Clientes OAuth**, el alta muestra los recursos registrados activos como casillas (_Recursos a los que puede pedir token_): lo marcado se suma a las audiencias del cliente (la allowlist: un `resource` fuera de ella es `invalid_target`). Permisos: `resources:read|create|update|delete`. **Asignación a clientes M2M** (20e): debajo, se elige un cliente con `client_credentials` y el recurso en su allowlist y se marcan los permisos que recibe en su token (_Guardar asignación al cliente_; MFA reciente); la lista muestra qué clientes ya tienen permisos. No hay asignación directa a usuarios: se usa un rol (ver [4b.22](04b-api-administracion.md#22-recursos-apis-y-permisos-de-aplicación-por-tenant-oleada-18b)). Endpoints bajo `/v1/admin/tenants/:tenantId/resources` ([4b, sección 22](04b-api-administracion.md#22-recursos-apis-y-permisos-de-aplicación-por-tenant-oleada-18b)); textos en es/en/pt.

### Documentos legales — `admin-legal`

Términos de servicio y política de privacidad del tenant (oleada 19d), versionados. **Listado**: tipo, versión, si es obligatoria, vigencia, estado (vigente, programada, reemplazada o borrada), cantidad de aceptaciones (solo el conteo) y acciones según permiso: _Incluir eliminados_ (con `audit:read`), borrar con confirmación y restaurar (`legal:delete`), **Ver quién aceptó** (`legal:users`: tabla de personas con fecha y vía) y **Exportar CSV** de una versión (`legal:export`, descarga el CSV del servidor y queda auditado). **Publicar una versión nueva** (`legal:create`, pide MFA reciente): documento, obligatoria o informativa, vigencia opcional y, por idioma (es/en/pt), enlace https y/o texto corto; cada campo no obvio lleva su botón de ayuda (InfoTip) y la pantalla tiene su tutorial. Una versión publicada no se edita: cambiar algo es publicar otra. API: [4b.23](04b-api-administracion.md#23-documentos-legales-y-aceptación-de-términos-por-tenant-oleada-19d).

### Atributos — `admin-attributes`

Campos extensibles por tenant y entidad (oleada 22; concepto y límites en [15](15-extender-guardian.md)). Un selector de **entidad** (personas, tenants, membresías, clientes OAuth, roles, recursos) filtra el **listado** de definiciones: clave, etiqueta en el idioma activo, tipo, obligatorio, quién lo edita, dato personal y claim (`ext.<nombre> (scope …)`), con las acciones _Editar_, _Eliminar_ (con confirmación) y, en las borradas (_Incluir eliminados_), _Restaurar_. El **formulario** (con `attributes:write`) define clave, etiqueta en es/en/pt, tipo, obligatorio, valor por defecto, límites que cambian con el tipo (largo y patrón RE2 para textos, mínimo y máximo para números, opciones para listas), quién lo edita (solo en personas), dato personal y claim opcional; mientras se escribe, una **vista previa** renderiza el campo como lo verán los formularios. Al editar, la entidad, la clave y el tipo quedan bloqueados. Las etiquetas y valores se muestran **siempre como texto**. Sin `attributes:read` la pantalla no aparece en el menú y el resto de la consola funciona igual (sin campos extra).

**Formularios generados.** En Personas (alta y panel _Gestionar_), Roles, Clientes OAuth, Recursos (alta y detalle) y Tenants (edición) aparece un fieldset _Atributos_ con un control por campo según su tipo (texto, número, fecha, sí/no, lista de opciones, una por línea para las listas); al guardar se envía solo lo que cambió y `null` para lo vaciado. Los errores del servidor se traducen por campo (`<clave>.maxLength`: «department» es más largo que lo permitido). **CSV de personas:** la exportación suma una columna _Atributo <clave>_ por campo (los `pii` salen `***`) y la importación acepta además de JSON un CSV con las columnas `username`, `email`, `name`, `phone`, `passwordHash`, `emailVerified`, `roles` (separados por `|`) y `attr.<clave>`.

### Reglas de email — `admin-email-rules`

Rulesets de email del tenant, que otros sistemas consultan por `POST /v1/email-rules/evaluate`. **Listado**: búsqueda por código o nombre, filtros por estado (`activo`/`suspendido`) y modo (allowlist/denylist), versión y cantidad de reglas (activas de total); con `audit:read` también "Incluir eliminados" (restaurar desde la fila). **Crear** pide código (slug), nombre, descripción, modo y **política de alias**. Debajo del listado, la tarjeta **Reglas en los flujos propios de guardian** (por tenant) elige un ruleset y un modo (_Apagado_, _Sombra_ o _Aplicar_) para el **auto-registro público** y para el **alta de usuarios por la API de administración**; _Guardar flujos_ (`email-rules:write`) envía el documento completo con `PUT .../email-rules-flows`. No hay flujo de invitaciones porque guardian no tiene invitaciones por email ([4b, 21.1](04b-api-administracion.md#211-reglas-de-email-en-los-flujos-propios-de-guardian-por-tenant)).

El **detalle** de un ruleset tiene:

- **Estado**: _Suspender_ / _Reactivar_ (el interruptor de emergencia: los sistemas que consultan reciben "permitido" y la pantalla lo avisa), _Cambiar modo_ (un diálogo con la casilla **Conservar el resultado actual**, marcada por defecto: agrega un catch-all `*` con el efecto del default anterior; sin ella, lo que no coincide con ninguna regla pasa a decidirse al revés), _Exportar CSV_ y _Eliminar ruleset_.
- **Política de alias**: un selector _Permitir alias_ / _Rechazar alias (recomendado para altas)_ con _Guardar política de alias_ (el resumen del ruleset también la muestra). Con _rechazar_, un email con `+etiqueta` se bloquea antes de evaluar las reglas.
- **Dueños del ruleset**: una **multi-selección** de API Clients del tenant (casillas, hasta 20) con _Guardar dueños_. Sin ninguno, la pantalla recuerda que cualquier cliente del tenant con el scope `email-rules:evaluate` puede evaluarlo; con alguno, solo ellos (los demás reciben `404`). Los dueños guardados que la lista no trae (otro permiso o página) se muestran igual para no perderlos.
- **Reglas** en orden de evaluación: prioridad, efecto, objetivo (dominio o email), operador, patrón, **motivo**, opciones (distingue mayúsculas, incluye subdominios), vigencia y estado (activa, inactiva, programada, vencida). Las reglas que no cambian ninguna decisión llevan la insignia **[sin efecto]** y el resumen del ruleset cuenta cuántas son. Acciones por regla: editar, activar o desactivar, eliminar (con confirmación) y restaurar (vuelve inactiva).
- **Formulario de regla** (alta y edición): objetivo, operador, patrón, efecto, prioridad (0 a 100000), distinguir mayúsculas, subdominios (solo dominio con "es igual"/"es distinto"), vigencia, activa, descripción y **motivo** (por qué existe la regla, hasta 255). **Validar patrón** muestra en qué forma se guardará (p. ej. IDN a punycode) o qué campos fallan.
- **Probar un email**: decisión, motivo, **quién decidió** (política de alias, regla, default, validación de la dirección o interruptor de emergencia), regla que decide, email normalizado, **forma canónica** (sin `+etiqueta`), versión y la **traza** regla por regla (con una columna con el **motivo** de cada regla cuando alguna lo tiene); con la casilla _Incluir la regla del formulario como borrador_ prueba una regla que todavía no guardaste.
- **Importar**: desde un CSV (pegado o cargado de un archivo) o desde otro ruleset; **Vista previa** (dry run) con a crear, duplicadas y errores por línea; _Aplicar importación_ solo se habilita sin errores (es todo o nada).
- **Copiar** el ruleset con otro código, nombre y modo.

Permisos: `email-rules:read` para ver, probar y exportar; `email-rules:write` para todo lo que cambia. Endpoints bajo `/v1/admin/tenants/:tenantId/email-rulesets` y `.../email-rules-flows` ([4b, sección 21](04b-api-administracion.md#21-reglas-de-email-por-tenant)). Textos en es/en/pt; los patrones y descripciones que vienen del servidor se muestran siempre como texto y no hay estilos en línea (CSP).

### Claves de firma — `admin-signing-keys`

Las claves de la JWKS con su estado (activa, pendiente, retirada) y si se publican, con su algoritmo (`ES256`, `RS256` o `ML-DSA-65`). Hay dos botones de rotación, uno por familia: **Rotar clave de firma** (clásica) y **Rotar clave post-cuántica (ML-DSA-65)**, que existe solo cuando algún tenant o cliente usa `hybrid` o `pq` y que, si todavía no hay ninguna, crea la primera. **Rotar** pre-publica la clave siguiente y se activa pasado el margen de la caché de la JWKS; **Retirar** cancela una pendiente o corta ya la publicación de una retirada. La activa no se retira. Nunca muestra material privado. Permisos de plataforma `signing-keys:read|rotate|retire`; rotar y retirar piden step-up. Endpoints `/v1/admin/signing-keys` ([4b, sección 20](04b-api-administracion.md)).

### Mantenimiento — `admin-maintenance`

**Purgar ahora** (con confirmación) dispara la misma tarea del job periódico y del CronJob y muestra solo conteos por tabla (o avisa que otro proceso ya purga). Permiso de plataforma `maintenance:purge` con step-up. Endpoint `POST /v1/admin/maintenance/purge`.

### Consumers — `admin-consumers`

Dos listas: consumers (sistemas que llaman) y sources (sistemas que exponen APIs). Permisos: `consumers:*` y `sources:*`. Endpoints `/v1/admin/tenants/:tenantId/consumers` y `/sources`.

### Identidades — `admin-sources`

Fuentes de identidad (`internal`, `oidc-federation`, `ldap`, `remote-verifier`, `trusted-issuer`) y sus reglas JIT. En cada fuente que no es `internal` está **Reglas de mapeo de <fuente>**: atributo del usuario externo (grupos, departamento...) a un rol del tenant o a un claim, con operador (`equals`, `suffix`, `glob`, `regex` RE2), activar o inactivar, borrar y restaurar. El servidor rechaza roles privilegiados, claims reservados y claims fuera de la allowlist, y muestra las razones cerradas. **Editar** una fuente de Google o Apple (20e): precarga la configuración no secreta (client id, Team ID, Key ID, audiencias, dominios, `nativeClientIds` del login nativo, vincular por email verificado) y arma el PATCH sobre la configuración vigente. El secreto (`.p8` de Apple o secreto de Google) es de **solo escritura**: la consola nunca lo muestra; el campo vacío **conserva** el guardado y lo escrito lo **reemplaza** (así se rota la clave `.p8`; la API lo valida y no admite referencias a variable o archivo, que son solo del `seed.json`). **Fuentes sin plantilla** (20f: OIDC genérico, LDAP y verificador remoto): formulario genérico guiado por los campos que valida el servidor (`configProblems`): OIDC (issuer, client id, endpoints, JWKS, scopes, claims de email y nombre, método de autenticación del token endpoint, algoritmos permitidos, `nativeClientIds`, confiar en email no verificado, vincular por email verificado), LDAP (URL, base DN, bind DN, atributos de login, subject, email y nombre, STARTTLS) y verificador remoto (URL, confiar en el email); las claves de la configuración que el formulario no cubre (`jwks`, `claimMapping`...) se **conservan** sin cambios. El secreto (client secret OIDC o contraseña del bind DN) es de solo escritura y vacío conserva el guardado; el verificador remoto no lleva secreto a mano: _Rotar la clave compartida_ genera una nueva que se muestra **una sola vez**. Un booleano apagado no agrega la clave. Textos es/en/pt. Permisos: `identity-sources:create|update|delete`. Endpoints bajo `/v1/admin/tenants/:tenantId/identity-sources`.

En **Nueva fuente** hay una **Plantilla de proveedor** (la lista sale de `GET .../identity-sources/presets`): con **Google** pide el ID y el secreto de cliente (campo de contraseña, solo escritura), los dominios de Workspace permitidos (`hd`, separados por coma) y la casilla _Vincular cuentas locales por email verificado_ (apagada, con ayuda contextual); con **Apple** pide Team ID, Key ID, Services ID, la clave privada `.p8` (solo escritura: nunca se vuelve a mostrar, solo `hasSecret`), audiencias extra (bundle ids) y la misma casilla. Debajo del selector avisa qué hosts agregar a la allowlist de salida (`OUTBOUND_ALLOWED_HOSTS`). El servidor completa issuer, endpoints y scopes, y muestra las razones cerradas de un 422. Crear exige step-up. i18n es/en/pt.

### Captcha — `admin-captcha`

Sitios de captcha: alta con hostnames, activar/inactivar, rotar secreta (se muestra una sola vez) y sitekey, restaurar y borrar. La lista se filtra contra el servidor por texto (nombre o hostname), hostname admitido, estado, proveedor y modo, con **Limpiar filtros**, y muestra las columnas **Proveedor** y **Modo**. Los hostnames del alta se cargan como fichas (Enter, coma o el botón "Agregar hostname"), se validan al escribir (`app.example.com` o `*.example.com`) y lo escrito sin agregar también se envía. El campo opcional **"Gracia al rotar (horas, 0 a 168)"** (con ayuda contextual) elige la gracia de la rotación en curso: vacío usa la global, `0` invalida la anterior al instante; un valor fuera de rango da un error local sin llamar al servidor. La columna **"Verificados (24 h)"** muestra la tasa de verificación (verificados en `siteverify` sobre emitidos en las últimas 24 horas, o «—» sin emisiones) con un botón de ayuda que explica cómo leerla; el detalle del sitio la repite arriba. Permisos: `captcha:create|update|delete`. Endpoints bajo `/v1/admin/tenants/:tenantId/captcha-sites`.

#### Configurar un sitio (`/captcha/:siteId/config`) — `admin-captcha`

Pantalla por sitio (se llega con "Configurar" desde la lista; no aparece en el menú y hereda el `screenId` `admin-captcha`). Requiere `captcha:read` para verla y `captcha:update` para guardar (sin él queda en solo lectura, sin botones de edición). Tiene cinco pestañas accesibles (`tablist`, navegables con flechas): **Configuración** (la que abre), **Resumen**, **Eventos**, **Analytics** e **Integración**.

- **Casilla, señales, widget y suspendido (Configuración):** "Cuándo exigir la casilla" (`never`, `always`, `risk`) con su umbral; los pesos de cada señal de interacción; el modo del widget (`managed`, `non_interactive`, `invisible`), **"Dónde se dibuja el proveedor externo"** (`frame` o `host`; con `host` tu CSP debe permitir el script del proveedor y el hostname que se valida es el de tu front) y "Qué hace el sitio mientras está suspendido". Elegir **Dejar pasar** (`bypass`) muestra una alerta clara: mientras el sitio esté suspendido nadie se verifica; es solo un interruptor de emergencia.
- **Gateway, límite de tasa y datos del cliente (Configuración):** además de proveedor, sitekey y failover, el gateway tiene el **puntaje mínimo de reCAPTCHA v3** (0 a 1) y **cuándo se ve el widget del proveedor** (`appearance`), los **bits extra de PoW** del desafío local endurecido si el proveedor falla en el navegador (0 a 8). La sección **Límite de tasa por sitio e IP** (opcional; vacío = solo el límite global) tiene tres campos por minuto (emisiones, resoluciones y canjes, verificaciones). La sección **Datos del cliente en los eventos** trae dos casillas encendidas por defecto ("Guardar la IP en claro…", "Guardar el User-Agent en claro…"), la retención propia de los eventos del sitio (días) y un **aviso de datos personales** (base legal y retención a cargo de quien opera el sitio) visible mientras alguna esté activa (o lo estuviera al abrir). El botón **"Borrar IP y User-Agent ya guardados"** pide confirmación, llama al endpoint de borrado (auditado) y avisa cuántos eventos se limpiaron; no aparece en solo lectura. Estas secciones viajan en el mismo `PATCH` con motivo y `If-Match`, y los errores del servidor (`gateway.minScore`, `rateLimit.*`, `events.*`) se muestran traducidos.
- **Escalada por volumen (Configuración):** sección con casilla de activación y seis campos: ventana (60 a 3600 s), escalar cada N pasos (2 a 1000), bits de PoW por tramo (0 a 8), exigir el gateway desde N pasos (vacío = nunca), bloquear con 429 desde N pasos (vacío = sin bloqueo) y cupo de failover del navegador (0 a 20). Cada campo tiene su ayuda (botón "i"); la de la sección explica que la **PoW es un costo y no una prueba de humanidad** y que, con gateway configurado, al llegar al umbral se fuerza el proveedor. Valida en el cliente los mismos rangos que el servidor (incluido `blockAt` mayor que el umbral del gateway), avisa si se define el umbral del gateway sin tener gateway, y viaja en el mismo `PATCH` con motivo y `If-Match`. Textos en es, en y pt. Los códigos de razón (`volume-escalated`, `gateway-forced`, `volume-blocked`, `gateway-client-failover-denied`) aparecen tal cual en la columna de código del log de eventos.
- **Resumen:** datos de solo lectura (nombre, estado, modo, proveedor, casilla, hostnames, alta y versión de la configuración), botón para copiar la sitekey y si las credenciales del proveedor están configuradas. La API no informa fecha de última modificación ni autor: se consultan en Auditoría de datos.
- **Eventos:** log paginado (50 por página, "Cargar más") con **total** de coincidencias. **Período** preestablecido (todo, última hora, 24 h, 7 o 30 días) o personalizado (Desde/Hasta); filtros por resultado (varios, con ayuda por cada uno), hostname, acción y proveedor y, en **Más filtros**, tipo de desafío, escalón, código de error, navegador, sistema, IP exacta, prefijo (`192.168.` o `2001:db8:`) y "User-Agent contiene" (estos tres se aplican con un botón). **Limpiar filtros** vuelve al inicio. Hacer click en la fecha de un evento abre la **cadena del desafío** (filtra por `cid`): todos sus eventos en orden, con el tiempo desde el primero. **Exportar CSV** descarga `GET .../events/export` con los filtros activos (lo arma el servidor y queda auditado). La tabla muestra resultado como etiqueta, código de error en palabras, IP (solo si hay datos), navegador y sistema desplegables con el User-Agent completo, proveedor, tiempo de resolución con unidad y la acción "Misma IP" (filtra por el id del evento; el hash incluye la fecha, así que coincide solo dentro del mismo día UTC). Debajo, **Orígenes con más fallos** (`GET .../events/top`) agrupa por IP, User-Agent o hash de IP del día; por IP y User-Agent ofrece filtrar el log. Nunca aparece el hash salvo en esa agrupación.
- **Analytics:** rango (24 horas, 7 o 30 días, o personalizado de hasta 30 días) y filtros de acción, hostname, navegador, sistema operativo, **proveedor** (`local`, `turnstile`, `hcaptcha`, `recaptcha`) y **nivel** (`pow`, `arithmetic`, `riddle`, `slider`, `gateway`, `bypass`, `failover`); totales del servidor (`totals=true`) por resultado, cada uno con ayuda, tasas de resolución y de escalamiento, y la serie en una tabla con **solo los períodos con actividad**: por hora, o por día si el rango supera las 48 horas. Cada celda tiene una barra proporcional decorativa junto a la cifra.
- **Integración:** pestañas **Instalación** (paquetes y variables de entorno del backend), **HTML implícito**, **HTML explícito**, **React**, **Next.js**, **NestJS**, **Java (Spring Boot)** y **Migrar desde Turnstile**, con la sitekey y las URLs del sitio (la URL del servidor se puede editar; por defecto, el origen de la consola), más la **CSP de tu página** (suma los dominios del proveedor si el sitio lo dibuja en la página). Cada bloque tiene su botón **Copiar**. Nunca muestra la secreta: lleva un marcador `<SECRETA_DEL_SITIO>`.

- **Precarga:** hace `GET` del sitio y rellena **todo** el formulario con la `config` devuelta; guarda `version` (el `ETag`).
- **Secciones:** casilla (`interaction`), pesos de señales (`scoring`), widget, comportamiento suspendido (`onSuspended`), escalera (escalones `minScore` + tipo), bits de pow, slider, tiempos mínimos por tipo, puntos por fallo, acciones obligatorias, `bindIp`, idioma por defecto, gateway (provider, sitekey, failover, puntaje mínimo y bits extra; la secreta del proveedor nunca se muestra: ver abajo), límite de tasa por sitio, datos del cliente en los eventos y banco de adivinanzas.
- **Secreta del proveedor (sección Gateway):** campo de solo escritura (contraseña, nunca precargado) con su **motivo** y el botón **Cargar secreta** o **Reemplazar secreta**. Se envía aparte del resto del formulario (`PUT .../gateway-secret` con `If-Match`; exige step-up), se limpia al terminar y conserva los cambios sin guardar. Sin `captcha:update` no se muestra.
- **Adivinanzas:** tabla de preguntas con textos en `es`, `en`, `pt` (los demás idiomas que traiga el servidor se preservan). Las respuestas son **de solo escritura**: cada pregunta existente lista "Respuesta N (oculta)" con un botón para quitarla y un campo para agregar nuevas (una por línea). Si no se toca nada de las respuestas, no se manda `answers` ni `keepAnswers` y se conservan; si se tocan, se manda `keepAnswers` con las referencias que quedan más `answers` con las nuevas. Una pregunta nueva exige respuestas.
- **Guardar:** calcula qué secciones cambiaron; si ninguna, avisa "Sin cambios" y **no envía nada**. Si hay cambios, muestra el resumen (antes → después; en adivinanzas solo conteos, nunca respuestas), exige el **motivo** (`reason`, obligatorio, hasta 200) y envía solo las secciones cambiadas con `If-Match: "<version>"`. Si cambió algo de `riddles`, manda la lista completa.
- **Errores:** 412 avisa que otro administrador cambió la configuración y ofrece recargar (se descartan los cambios sin guardar); 422 muestra la lista de problemas del servidor (`reasons`, traducidos) junto al formulario.
- **Seguridad:** las respuestas nunca se guardan en el almacenamiento del navegador ni se registran, se limpian al guardar bien, y todo se renderiza como texto. La vista "JSON avanzada" es de solo lectura y muestra las secciones que se enviarían con las respuestas ocultas (`***`).
- **Endpoints:** `GET` y `PATCH /v1/admin/tenants/:tenantId/captcha-sites/:siteId`, `PUT .../gateway-secret` ([4b §8.1](04b-api-administracion.md)), `GET .../events` ([4b §8.2](04b-api-administracion.md)) y `GET .../metrics` con filtros.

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

Eventos de seguridad con filtros por código, actor, rango, `traceId` e idioma de los textos del catálogo (por defecto, el de la consola), y la opción "incluir cambios de datos" (vista unificada, requiere `data-audit:read`). Con `audit:verify` aparece el botón de verificación de la cadena hash. "Exportar CSV" descarga lo filtrado (ver 6.2.1). Endpoints: `GET /v1/admin/tenants/:tenantId/audit` y `POST .../audit/verify`.

### Auditoría de datos — `admin-data-audit`

Cambios de configuración (tabla, registro, actor, rango) con el diff antes/después (`gd-diff`, sin secretos: las columnas sensibles están redactadas). **"Ver diff"** abre un diálogo al estilo GitHub/GitLab: una línea resumen («3 columnas cambiadas», con plural en es/en/pt; «añadidas» en un alta y «quitadas» en una baja), la columna **Antes** con fondo rojo suave y **Después** con verde suave (colores con contraste AA en tema claro y oscuro: `--gd-diff-del-*` y `--gd-diff-add-*`), prefijo **−/+** en cada valor y una etiqueta por fila (cambiada, añadida, quitada) para que el color no sea la única señal; `null`, cadena vacía y columna inexistente se distinguen, y los valores largos ajustan y hacen scroll dentro de la celda. En pantallas angostas la tabla scrollea dentro del diálogo. Con `data-audit:verify`, verifica las dos cadenas. "Exportar CSV" descarga lo filtrado, sin el antes y el después (ver 6.2.1). Endpoints: `GET /v1/admin/tenants/:tenantId/data-audit` y `POST /v1/admin/platform/data-audit/verify`.

### Aprobaciones — `admin-approvals`

Arriba, la **política de doble control del tenant**: si está activo (o rige la variable de entorno) y para qué acciones (`tenant.create`, `role.assign`, `permission.grant`, `notification-provider.create|update`); las de master key son siempre obligatorias y se listan aparte. Las acciones se muestran con una etiqueta legible en es/en/pt ("Asignar rol", "Otorgar permiso"…) y, si llegara una acción desconocida, con su código. Guardar o volver a los valores por defecto exige `maker-checker:configure` y step-up. Debajo, las solicitudes pendientes: aprobar o rechazar (permiso `maker-checker:approve`); el solicitante no puede aprobar lo suyo. Endpoints bajo `/v1/admin/tenants/:tenantId/maker-checker` (y `.../policy`).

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
