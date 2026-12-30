# THEMING — personalización de las UI de guardian

Este documento es **API pública versionada**: describe lo que se puede personalizar de `login-ui`, `admin-console`, el widget de captcha y las plantillas de notificación, sin reconstruir imágenes y sin debilitar la CSP.

| Versión                                                     | Qué versiona                                                                         |
| ----------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| `THEME_API_VERSION = 1` (`@josepanz/guardian-react`)        | Variables CSS `--gd-*`, atributos `data-gd-*` y clases `gd-*` de las tablas de abajo |
| `SCREEN_CATALOG_VERSION = 7` (`SCREEN_IDS` del auth-server) | Catálogo cerrado de `screenId`                                                       |

Reglas de compatibilidad: agregar una variable, clase o pantalla es compatible y sube la versión menor del catálogo; renombrar o quitar algo de las tablas es un cambio incompatible y sube la mayor. Un `screenId` nunca se reutiliza. Lo que **no** está en este documento (clases sin prefijo `gd-`, estructura del DOM, orden de los elementos) no es API y puede cambiar.

## 1. Tres capas, de menos a más control

1. **Branding por API** (tokens). Un administrador los edita en la admin-console (pantalla Branding, con vista previa en vivo) o por `PUT /v1/admin/tenants/:tenantId/branding` (tenant) y `PUT /v1/admin/platform/branding` (plataforma). Los lee la UI de `GET /v1/tenants/:slug/branding` (login-ui) y `GET /v1/platform/branding` (admin-console, público y de solo lectura). Se aplican **solo** con `style.setProperty` sobre variables CSS: nunca hay CSS, HTML ni `style=""` del tenant.
2. **Overrides por pantalla** (`screens.<screenId>` dentro del mismo documento): un subconjunto de tokens y `texts` que se mezcla, campo a campo, sobre el global en la raíz de esa pantalla.
3. **`custom.css` montado**: CSS propio del operador, servido por nginx en `/theme/custom.css`, cargado **después** de `styles.css`. Es la salida de escape para todo lo que los tokens no cubren, con las clases y variables de este documento.

## 2. Tokens del branding

El documento completo reemplaza al anterior en cada `PUT`; un campo ausente usa el valor por defecto. Se valida en el servidor (422 con razones cerradas, sin eco del valor) y se vuelve a validar en el cliente antes de aplicarlo.

| Token                            | Valores                                                                                                   | Variable / efecto                                                                                                                                                                 |
| -------------------------------- | --------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `logoUrl`, `faviconUrl`          | https, sin credenciales, hasta 500 caracteres                                                             | `<img class="gd-logo">` y `<link rel="icon">` (el origen debe estar en `GUARDIAN_CSP_IMG_ORIGINS`)                                                                                |
| `palette.light` / `palette.dark` | `primary`, `accent`, `bg`, `surface`, `text`, `muted`, `danger` (`#RRGGBB`), las 7                        | `--gd-primary`, `--gd-accent`, `--gd-bg`, `--gd-surface`, `--gd-text`, `--gd-muted`, `--gd-danger`. Contraste AA (4.5:1) de `text` sobre `bg` y sobre `surface`, 422 si no cumple |
| `colorScheme`                    | `light`, `dark`, `auto`                                                                                   | Elige la paleta efectiva (`auto` sigue `prefers-color-scheme`) y fija `data-gd-scheme` y `color-scheme` en `<html>`                                                               |
| `radius`                         | entero 0 a 24 (px)                                                                                        | `--gd-radius`                                                                                                                                                                     |
| `spacing`                        | 0.75 a 1.5                                                                                                | `--gd-spacing` (multiplicador de rellenos y separaciones)                                                                                                                         |
| `shadow`                         | `none`, `sm`, `md`                                                                                        | `--gd-shadow`                                                                                                                                                                     |
| `buttonStyle`                    | `solid`, `outline`                                                                                        | `data-gd-button` (`outline` deja los botones primarios transparentes con borde)                                                                                                   |
| `logoPosition`                   | `top`, `left`                                                                                             | `data-gd-logo`                                                                                                                                                                    |
| `fontFamily`                     | letras, números, espacios, `,`, `_`, `-` (hasta 120)                                                      | `--gd-font-family`                                                                                                                                                                |
| `fontCssUrl`                     | https, con origen en `GUARDIAN_BRANDING_FONT_ORIGINS`                                                     | `<link rel="stylesheet">` en el `<head>`, solo si además el origen está en la allowlist del cliente (`/theme/config.json`)                                                        |
| `texts.<lang>`                   | `loginTitle`, `loginSubtitle`, `consentTitle`, `footer` (hasta 200 caracteres, sin caracteres de control) | Textos de login-ui; React los escapa                                                                                                                                              |
| `notificationTexts.<lang>`       | `emailSubject`, `emailHeader`, `emailFooter`, `smsPrefix`                                                 | Solo servidor (ver sección 8); siempre escapados                                                                                                                                  |
| `primaryColor`, `accentColor`    | `#RRGGBB`                                                                                                 | Compatibilidad: valen cuando no hay paleta                                                                                                                                        |

`--gd-on-primary` (texto sobre el color primario, `#ffffff` o `#111111`) lo calcula el cliente por luminancia: no es un token, pero es variable pública.

Los valores por defecto (claro y oscuro) viven en `styles.css` de cada app; un token ausente **limpia** la variable para que valga el CSS por defecto.

> **Idiomas de la consola.** Los textos de admin-console no se personalizan por branding: vienen de diccionarios `es`/`en`/`pt` y el usuario elige idioma con el selector del encabezado (`?lang=`, `localStorage` `gd-admin-lang`, navegador; ver `docs/guide/06-pantallas.md`, sección 6.2). El selector usa las clases `gd-field`, `gd-lang` y `gd-select`, estilables como el resto. Además del idioma, la consola guarda los flags booleanos de "tutorial ya visto" en `gd-admin-tours:v1`.

## 3. Catálogo de pantallas (`screenId`)

Cada pantalla marca su raíz con `data-gd-screen="<screenId>"`.

| `screenId`                                                                                                                                                                                                                                                                                                                                                                                                                                                      | Dónde             | Qué es                                                                                                                                                                                                                                                                                             |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `login`                                                                                                                                                                                                                                                                                                                                                                                                                                                         | login-ui          | Inicio de sesión; también registro y verificación de correo                                                                                                                                                                                                                                        |
| `mfa`                                                                                                                                                                                                                                                                                                                                                                                                                                                           | login-ui          | Segundo factor, step-up y alta de factores                                                                                                                                                                                                                                                         |
| `passkey`                                                                                                                                                                                                                                                                                                                                                                                                                                                       | login-ui          | Sección de passkey dentro de `login` (`.gd-passkey`)                                                                                                                                                                                                                                               |
| `recovery`                                                                                                                                                                                                                                                                                                                                                                                                                                                      | login-ui          | Restablecer contraseña                                                                                                                                                                                                                                                                             |
| `consent`                                                                                                                                                                                                                                                                                                                                                                                                                                                       | login-ui          | Consentimiento de scopes                                                                                                                                                                                                                                                                           |
| `account`                                                                                                                                                                                                                                                                                                                                                                                                                                                       | login-ui          | Mi cuenta (factores, sesiones, contraseña)                                                                                                                                                                                                                                                         |
| `error`                                                                                                                                                                                                                                                                                                                                                                                                                                                         | login-ui          | Pantalla de error genérico                                                                                                                                                                                                                                                                         |
| `logout`                                                                                                                                                                                                                                                                                                                                                                                                                                                        | login-ui          | Cierre de sesión                                                                                                                                                                                                                                                                                   |
| `device`                                                                                                                                                                                                                                                                                                                                                                                                                                                        | login-ui          | Ingreso del código de un dispositivo (device grant, RFC 8628): campo `user_code` (con `?user_code=` precargado) y los finales "conectado" y "rechazado". El consentimiento de un dispositivo sigue siendo `consent`.                                                                               |
| `terms`                                                                                                                                                                                                                                                                                                                                                                                                                                                         | login-ui          | Aceptación de términos tras autenticar (oleada 19d): lista de documentos legales con su texto corto, enlace https y una casilla por documento obligatorio; "Aceptar y continuar" y "Rechazar" (`access_denied`). Clases `gd-legal`, `gd-legal-item`, `gd-legal-name`, `gd-legal-text`, `gd-check`. |
| `admin-home`, `admin-tenants`, `admin-users`, `admin-roles`, `admin-sources`, `admin-consumers`, `admin-clients`, `admin-captcha`, `admin-approvals`, `admin-audit`, `admin-master-keys`, `admin-providers`, `admin-login-policy`, `admin-branding`, `admin-data-audit`, `admin-oauth-clients`, `admin-trusted-issuers`, `admin-webhooks`, `admin-signing-keys`, `admin-maintenance`, `admin-email-rules`, `admin-resources`, `admin-legal`, `admin-attributes` | admin-console     | Una por página (la raíz es `.gd-shell`); `admin-sources` es Identidades, `admin-providers` es Notificaciones y `admin-oauth-clients` es Clientes OAuth (`admin-clients` son los API Clients)                                                                                                       |
| `captcha-widget`                                                                                                                                                                                                                                                                                                                                                                                                                                                | widget de captcha | El iframe del captcha y su ranura en login-ui (`.gd-captcha`)                                                                                                                                                                                                                                      |
| `email`                                                                                                                                                                                                                                                                                                                                                                                                                                                         | notificaciones    | Plantilla HTML del email                                                                                                                                                                                                                                                                           |
| `sms`                                                                                                                                                                                                                                                                                                                                                                                                                                                           | notificaciones    | Prefijo del SMS                                                                                                                                                                                                                                                                                    |

Un override por pantalla admite: `logoUrl`, `palette`, `radius`, `spacing`, `shadow`, `buttonStyle`, `logoPosition` y `texts`. Un `screenId` fuera del catálogo se rechaza (422 `UNKNOWN_SCREEN`).

Un test de la admin-console compara esta lista con `SCREEN_IDS` del auth-server: no pueden desfasarse.

## 4. Variables CSS y atributos

| Nombre                                                                                                                | Dónde se fija                     | Notas                                                                                                    |
| --------------------------------------------------------------------------------------------------------------------- | --------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `--gd-primary`, `--gd-on-primary`, `--gd-accent`, `--gd-bg`, `--gd-surface`, `--gd-text`, `--gd-muted`, `--gd-danger` | `<html>` y la raíz de la pantalla | Colores del esquema efectivo                                                                             |
| `--gd-radius`, `--gd-spacing`, `--gd-shadow`, `--gd-font-family`                                                      | ídem                              | Forma, ritmo, elevación y fuente                                                                         |
| `data-gd-scheme`                                                                                                      | `<html>`                          | `light` o `dark` (esquema efectivo); antes de cargar el branding no existe y rige `prefers-color-scheme` |
| `data-gd-button`, `data-gd-logo`                                                                                      | `<html>` y la raíz de la pantalla | `solid`/`outline` y `top`/`left`                                                                         |
| `data-gd-screen`                                                                                                      | raíz de cada pantalla             | `screenId`                                                                                               |
| `--gd-line`                                                                                                           | `:root`, `.gd-page` y `.gd-shell` | Línea fina derivada de `--gd-muted` y `--gd-surface` (se puede redefinir)                                |
| `--gd-success`, `--gd-warning`, `--gd-info`                                                                           | `:root` (admin-console)           | Tonos de estado (claro y oscuro, AA sobre su fondo). No son tokens de branding: se pisan en `custom.css` |
| `--gd-tint`                                                                                                           | `:root` y `.gd-shell`             | Realce suave derivado de `--gd-primary` (ítem activo del menú)                                           |
| `data-gd-captcha-status`                                                                                              | fila de estado del captcha        | `verifying`, `interaction`, `verified` o `failed`                                                        |

Las variables inline que pone el branding **ganan** a las del CSS por defecto; para pisarlas desde `custom.css` hay que usar `!important` (o mejor, cambiar el token por API).

## 5. Clases estables

**login-ui** (raíz `.gd-page`): `gd-page`, `gd-skip-link`, `gd-card`, `gd-card--wide`, `gd-logo`, `gd-title`, `gd-footer`, `gd-lang`, `gd-lang-label`, `gd-lang-select`, `gd-field`, `gd-input`, `gd-field-error`, `gd-button`, `gd-button--secondary`, `gd-actions`, `gd-links`, `gd-alert`, `gd-alert-region`, `gd-notice`, `gd-hint`, `gd-muted`, `gd-federation`, `gd-passkey`, `gd-captcha`, `gd-captcha-status`, `gd-captcha-mark`, `gd-captcha-retry`, `gd-methods`, `gd-qr`, `gd-recovery-codes`, `gd-list`, `gd-profile`, `gd-scopes`, `gd-stepup`.

Desde 1.13.0 login-ui suma las clases `gd-captcha-*`, la variable `--gd-line` y el atributo `data-gd-captcha-status`, y cambia los valores por defecto de los tokens (cambio compatible: mismos nombres, sin `screenId` nuevos).

**admin-console** (raíz `.gd-shell`): `gd-shell`, `gd-topbar`, `gd-who`, `gd-nav`, `gd-main`, `gd-skip-link`, `gd-title`, `gd-card`, `gd-logo`, `gd-table`, `gd-field`, `gd-input`, `gd-select`, `gd-check`, `gd-button`, `gd-button--secondary`, `gd-button--danger`, `gd-actions`, `gd-row-actions`, `gd-confirm`, `gd-filters`, `gd-chips`, `gd-alert`, `gd-alert-region`, `gd-alert-inline`, `gd-notice`, `gd-hint`, `gd-stepup`, `gd-secret`, `gd-secret-row`, `gd-profile`, `gd-branding`, `gd-preview`, `gd-diff`, `gd-label-row`, `gd-infotip`, `gd-infotip-button`, `gd-infotip-text`, `gd-tour-overlay`, `gd-tour-spot`, `gd-tour-popover`, `gd-tour-title`, `gd-tour-progress`.

Desde 1.13.0 admin-console suma `gd-nav-group`, `gd-nav-label`, `gd-scheme`, `gd-badge` (`--neutral`, `--info`, `--success`, `--warning`, `--danger`), `gd-button--quiet`, `gd-link`, `gd-warning`, `gd-toolbar`, `gd-results-bar`, `gd-total`, `gd-outcomes`, `gd-more`, `gd-field--wide`, `gd-input-row`, `gd-chip`, `gd-chip-remove`, `gd-num`, `gd-stats`, `gd-stats--rates`, `gd-bar`, `gd-bar-cell`, `gd-chain`, `gd-ua`, `gd-summary`, `gd-skeleton`, `gd-skeleton-line`, `gd-tabs`, `gd-tab`, `gd-code` y `gd-table--narrow`, y cambia los valores por defecto de los tokens para acompañar a login-ui (cambio compatible: mismos nombres, sin `screenId` nuevos). El botón `gd-button--secondary` pasa a contorno neutro.

Los tutoriales de la consola posicionan el resaltado y el popover con las variables `--gd-tour-top`, `--gd-tour-left` y `--gd-tour-spot-top|left|width|height`, que escribe el JavaScript por CSSOM (la CSP no admite estilos en línea): se pueden leer en `custom.css`, no definir. Cambio compatible (clases nuevas).

Selector típico: `[data-gd-screen="login"] .gd-button`.

## 6. `custom.css` montado

Las dos imágenes nginx sirven `/theme/custom.css`, vacío por defecto, con `Cache-Control: no-cache`. Se carga después de `styles.css`, así que a igual especificidad gana.

### Ejemplo global

```css
/* Cambia la tipografía y los títulos de toda la UI */
.gd-title {
  letter-spacing: 0.02em;
  font-weight: 700;
}
.gd-card {
  border: 1px solid var(--gd-muted);
}
```

### Ejemplos por pantalla

```css
/* login-ui: botones en mayúsculas solo en el login */
[data-gd-screen="login"] .gd-button {
  text-transform: uppercase;
}

/* login-ui: oculta el pie en el consentimiento */
[data-gd-screen="consent"] .gd-footer {
  display: none;
}

/* admin-console: tabla de auditoría más compacta */
[data-gd-screen="admin-audit"] .gd-table {
  font-size: 0.85rem;
}

/* El widget de captcha dentro del login */
[data-gd-screen="captcha-widget"] {
  margin-top: 1rem;
}
```

Fuentes e imágenes propias del CSS deben venir de orígenes permitidos por la CSP (sección 7): `@import url(https://…)` o `@font-face` con un origen no listado queda bloqueado por el navegador.

### Montaje con Docker Compose

```yaml
services:
  login-ui:
    environment:
      GUARDIAN_CSP_STYLE_ORIGINS: https://fonts.example.com
      GUARDIAN_CSP_FONT_ORIGINS: https://fonts.example.net
      GUARDIAN_CSP_IMG_ORIGINS: https://cdn.example.com
    volumes:
      - ./theme/login-ui/custom.css:/usr/share/nginx/html/theme/custom.css:ro
```

El archivo debe ser legible por el usuario no-root del contenedor (uid 101).

### Montaje en Kubernetes

`deploy/k8s/base/ui-theme.yaml` trae los ConfigMap `guardian-login-ui-theme` y `guardian-admin-console-theme` (clave `custom.css`) montados de solo lectura en `/usr/share/nginx/html/theme`, y `guardian-ui-csp` con los tres `GUARDIAN_CSP_*`. Un overlay los reemplaza con `configMapGenerator` o un parche; un cambio de ConfigMap llega al pod sin reiniciarlo (el kubelet lo propaga), y los `GUARDIAN_CSP_*` exigen reiniciar (se leen al arrancar).

## 7. CSP por entorno

La CSP la envía nginx como **cabecera** y se arma al arrancar el contenedor (`deploy/docker/nginx/guardian-csp.envsh` valida, `envsubst` renderiza `security-headers.conf.template`). Base: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src 'self'` (`'none'` en la consola); `object-src 'none'; base-uri 'none'; frame-ancestors 'none'`.

| Variable                     | Se suma a   | Uso típico                                                                                                                                     |
| ---------------------------- | ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `GUARDIAN_CSP_STYLE_ORIGINS` | `style-src` | Hoja de estilos de una fuente (`fontCssUrl`); además se publica en `/theme/config.json` como lista de orígenes de fuente que el cliente acepta |
| `GUARDIAN_CSP_FONT_ORIGINS`  | `font-src`  | Archivos de fuente que carga esa hoja                                                                                                          |
| `GUARDIAN_CSP_IMG_ORIGINS`   | `img-src`   | Logo y favicon del branding                                                                                                                    |

Validación al arrancar (el contenedor **no arranca** si falla): cada entrada es `https://host[:puerto]` exacta, separadas por espacios, hasta 20 por variable; se rechazan `http:`, rutas, `*` (cualquier comodín), `data:`, `https:` genérico, comillas y `;`. `img-src` ya no acepta `https:` genérico: sin `GUARDIAN_CSP_IMG_ORIGINS`, un logo remoto no se muestra. Para una fuente remota hacen falta las tres piezas: `GUARDIAN_BRANDING_FONT_ORIGINS` en el auth-server (validación del token), y `GUARDIAN_CSP_STYLE_ORIGINS` y `GUARDIAN_CSP_FONT_ORIGINS` en la UI.

## 8. Widget de captcha, notificaciones y UI propia

- **Widget** (`@josepanz/guardian-captcha-widget`): atributos `theme` (`light`, `dark`, `auto`), `primary` (`#RRGGBB`) y `radius` (0 a 24), validados en el widget, en el servidor y en el iframe, y aplicados solo por CSSOM. En login-ui salen de `screens.captcha-widget`. Ver el README del paquete.
- **Entrada headless** (`@josepanz/guardian-captcha-widget/headless`): solo la lógica (`runHeadlessCaptcha`), para quien dibuja su propio captcha.
- **Email** (`screens.email` y `notificationTexts`): el servidor arma un HTML con estilos en línea (en email está permitido; los clientes de correo ignoran CSS externo) con el logo, la paleta clara, el radio y los textos del tenant. Los textos se **escapan siempre**; los códigos y enlaces los arma el servidor, nunca el tenant. El cuerpo en texto plano sigue yendo como alternativa. Para SMS solo aplica `smsPrefix`.
- **UI propia sin las apps** (`@josepanz/guardian-react`): hooks headless `useLogin`, `useMfa`, `usePasskey` y `useAccount` con la lógica y el estado de las pantallas, sin una etiqueta ni clase, y `applyBranding` para aplicar el mismo branding a una UI propia.

## 9. Límites de seguridad

- Ningún token inyecta CSS, HTML ni `style=""`: solo variables por CSSOM y un `<link>` de fuente, y solo de orígenes permitidos.
- `custom.css` lo controla el operador del despliegue, no el tenant: un tenant no puede subir CSS. Tratalo como código de la UI.
- La CSP no se relaja desde el branding: lo que un token pide fuera de la allowlist lo bloquea el navegador aunque el servidor lo aceptara.
- El contraste AA de las paletas se exige en el servidor; `custom.css` puede romperlo y es responsabilidad de quien lo escribe.
- Los textos del tenant (React y notificaciones) se escapan; nunca se interpretan como HTML ni como plantilla.
