# 7. Theming

Guía práctica para que `login-ui`, `admin-console`, el widget de captcha y las notificaciones se vean como tu producto, **sin reconstruir imágenes y sin debilitar la CSP**. La referencia normativa (tokens, catálogo de `screenId`, variables CSS, clases estables y versionado) es [`docs/THEMING.md`](../THEMING.md): este capítulo no la repite, la usa. Las pantallas y sus `screenId` están en [6. Pantallas](06-pantallas.md).

> **Ayudas y tutoriales de la consola.** Los tutoriales guiados y las ayudas contextuales de admin-console usan clases `gd-*` estables nuevas (`gd-tour-overlay`, `gd-tour-spot`, `gd-tour-popover`, `gd-tour-title`, `gd-tour-progress`, `gd-infotip`, `gd-infotip-button`, `gd-infotip-text`, `gd-label-row`; ver [`docs/THEMING.md`](../THEMING.md), sección 5). Se estilan con `custom.css` como el resto. Las variables `--gd-tour-*` las escribe el JavaScript con CSSOM para posicionar el popover: no las definas en `custom.css`.

## 7.1 Las tres capas

```mermaid
flowchart TB
  subgraph API["1. Branding por API (tokens)"]
    T["PUT /v1/admin/tenants/:tenantId/branding<br/>(login-ui, por tenant)"]
    P["PUT /v1/admin/platform/branding<br/>(admin-console, plataforma)"]
  end
  subgraph SCR["2. Overrides por pantalla"]
    O["screens.&lt;screenId&gt; dentro del mismo documento"]
  end
  subgraph CSS["3. custom.css montado"]
    C["/theme/custom.css<br/>(volumen o ConfigMap)"]
  end
  API --> SCR --> CSS
  CSP["CSP por entorno<br/>GUARDIAN_CSP_*"] -. limita .-> CSS
  CSP -. limita .-> API
  API -->|"GET /v1/tenants/:slug/branding<br/>GET /v1/platform/branding"| UI["UI: applyBranding()<br/>style.setProperty, sin estilos en línea"]
  CSS --> UI
```

1. **Tokens por API**: colores, radio, espaciado, sombra, fuente, logo y textos. Es lo que edita la pantalla Branding de la consola (con vista previa en vivo) o lo que hacés con `curl`.
2. **Overrides por pantalla**: `screens.<screenId>` pisa campo a campo el global en esa pantalla.
3. **`custom.css`**: CSS del operador del despliegue, para lo que los tokens no cubren.

Usá la capa más baja que alcance: los tokens se validan (contraste AA, https, allowlists), el `custom.css` no.

## 7.2 Tokens por API

Permisos: `branding:read` y `branding:update` (tenant) y `platform-settings:update` (plataforma). El `PUT` **reemplaza el documento completo**; un campo ausente vuelve a su valor por defecto. La lectura pública (sin autenticar) es `GET /v1/tenants/:slug/branding` y `GET /v1/platform/branding`, con `?screen=<screenId>` opcional y `Cache-Control: public, max-age=60` (un cambio puede tardar hasta un minuto en verse).

### Branding de un tenant

```bash
curl -sS -X PUT "https://auth.example.com/v1/admin/tenants/$TENANT_ID/branding" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "logoUrl": "https://cdn.example.com/logo.svg",
    "faviconUrl": "https://cdn.example.com/favicon.png",
    "colorScheme": "auto",
    "palette": {
      "light": { "primary": "#1d4ed8", "accent": "#0e7490", "bg": "#ffffff", "surface": "#f1f5f9",
                 "text": "#0f172a", "muted": "#475569", "danger": "#b91c1c" },
      "dark":  { "primary": "#60a5fa", "accent": "#22d3ee", "bg": "#0b1220", "surface": "#111c30",
                 "text": "#e5edf7", "muted": "#9fb0c7", "danger": "#f87171" }
    },
    "radius": 8,
    "spacing": 1.0,
    "shadow": "sm",
    "buttonStyle": "solid",
    "logoPosition": "top",
    "fontFamily": "Inter, system-ui, sans-serif",
    "fontCssUrl": "https://fonts.example.com/css?family=Inter",
    "texts": {
      "es": { "loginTitle": "Ingresá a Acme", "loginSubtitle": "Usá tu cuenta corporativa",
              "consentTitle": "Autorizar acceso", "footer": "Soporte: soporte@example.com" },
      "en": { "loginTitle": "Sign in to Acme" }
    }
  }'
```

Respuesta `200` con el documento tal como quedó guardado. Si el logo viaja con `http:` o con credenciales, o si la fuente no está en la allowlist, el servidor responde `422`.

### Branding de la plataforma (admin-console)

```bash
curl -sS -X PUT "https://auth.example.com/v1/admin/platform/branding" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{ "colorScheme": "dark",
        "palette": { "dark": { "primary": "#60a5fa", "accent": "#22d3ee", "bg": "#0b1220",
                               "surface": "#111c30", "text": "#e5edf7", "muted": "#9fb0c7",
                               "danger": "#f87171" } },
        "radius": 4 }'
```

> En los `PUT` de la API, `$ADMIN_TOKEN` es un access token de un admin con el permiso indicado. La consola hace esto mismo desde su pantalla Branding, por la sesión BFF.

### Error 422 por contraste

Un texto gris claro sobre fondo blanco no cumple AA (4.5:1) y se rechaza:

```bash
curl -sS -X PUT "https://auth.example.com/v1/admin/tenants/$TENANT_ID/branding" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{ "palette": { "light": { "primary": "#1d4ed8", "accent": "#0e7490", "bg": "#ffffff",
        "surface": "#ffffff", "text": "#aaaaaa", "muted": "#475569", "danger": "#b91c1c" } } }'
```

```http
HTTP/1.1 422 Unprocessable Entity
Content-Type: application/problem+json

{
  "type": "about:blank",
  "title": "Entidad no procesable",
  "status": 422,
  "code": "BRANDING_INVALID",
  "reasons": ["CONTRAST:text-on-bg:palette.light", "CONTRAST:text-on-surface:palette.light"],
  "traceId": "..."
}
```

Los `reasons` son códigos cerrados, **nunca eco del valor enviado**. Los más comunes: `PALETTE_INCOMPLETE:<ruta>` (falta una de las 7 claves), `COLOR_INVALID:<ruta>` (no es `#RRGGBB`), `UNKNOWN_SCREEN:<id>`, `UNKNOWN_FIELD:<ruta>` y los de contraste. Se resuelven corrigiendo el body; no hay forma de forzar un valor.

## 7.3 Overrides por pantalla

El mismo documento admite `screens.<screenId>` con un subconjunto de tokens (`logoUrl`, `palette`, `radius`, `spacing`, `shadow`, `buttonStyle`, `logoPosition`, `texts`). Se mezcla campo a campo sobre el global y se aplica solo en la raíz de esa pantalla. El catálogo de `screenId` está en la versión 7 (`SCREEN_CATALOG_VERSION`): la 3 sumó `device`, la pantalla del device grant (`/device`, el ingreso del código de un dispositivo; la del consentimiento de ese flujo sigue siendo `consent`), y la 4 suma `admin-email-rules`, la pantalla de reglas de email de la consola, la 5 suma `admin-resources`, la pantalla de recursos (APIs) y sus permisos, y la 6 suma `terms`, la aceptación de términos dentro del login, y `admin-legal`, la pantalla de documentos legales de la consola, y la 7 suma `admin-attributes`, la pantalla de atributos extensibles de la consola. Un `screenId` nuevo es compatible: sube la versión y nunca se reutiliza. Un `screenId` fuera del catálogo da `422` con `UNKNOWN_SCREEN`.

```json
{
  "radius": 8,
  "palette": {
    "light": {
      "primary": "#1d4ed8",
      "accent": "#0e7490",
      "bg": "#ffffff",
      "surface": "#f1f5f9",
      "text": "#0f172a",
      "muted": "#475569",
      "danger": "#b91c1c"
    }
  },
  "screens": {
    "consent": {
      "buttonStyle": "outline",
      "texts": { "es": { "consentTitle": "¿Autorizás este acceso?" } }
    },
    "captcha-widget": {
      "radius": 0,
      "palette": {
        "light": {
          "primary": "#b45309",
          "accent": "#0e7490",
          "bg": "#ffffff",
          "surface": "#f1f5f9",
          "text": "#0f172a",
          "muted": "#475569",
          "danger": "#b91c1c"
        }
      }
    },
    "admin-audit": { "spacing": 0.75 }
  }
}
```

Para ver el resultado de una pantalla puntual, `GET /v1/tenants/:slug/branding?screen=consent`.

## 7.4 Modo oscuro

`colorScheme` elige la paleta efectiva: `light`, `dark` o `auto` (sigue `prefers-color-scheme` del navegador y reacciona a cambios). Hay que definir `palette.light` y `palette.dark` completas si querés ambas. La app fija `data-gd-scheme` y `color-scheme` en `<html>`, y en `custom.css` podés apuntar a un esquema:

```css
[data-gd-scheme="dark"] .gd-card {
  box-shadow: none;
  border: 1px solid var(--gd-muted);
}
```

## 7.5 Fuentes y CSP por entorno

Para usar una fuente remota hacen falta **tres piezas coordinadas**, porque cada una defiende algo distinto:

| Pieza                                       | Dónde               | Qué valida                                                              |
| ------------------------------------------- | ------------------- | ----------------------------------------------------------------------- |
| `GUARDIAN_BRANDING_FONT_ORIGINS`            | auth-server         | Que `fontCssUrl` del `PUT` tenga un origen permitido (si no, 422)       |
| `GUARDIAN_CSP_STYLE_ORIGINS`                | contenedor de la UI | Suma a `style-src` y se publica en `/theme/config.json` para el cliente |
| `GUARDIAN_CSP_FONT_ORIGINS`                 | contenedor de la UI | Suma a `font-src` (los archivos de fuente que carga esa hoja)           |
| `GUARDIAN_CSP_IMG_ORIGINS` (logo y favicon) | contenedor de la UI | Suma a `img-src`; sin ella un logo remoto no se muestra                 |

Formato de las `GUARDIAN_CSP_*`: `https://host[:puerto]` exacto, separados por **espacios**, hasta 20 por variable; sin `http:`, rutas, comodines, `data:` ni `https:` genérico. Un valor inválido **hace fallar el arranque** del contenedor (fallo cerrado). `GUARDIAN_BRANDING_FONT_ORIGINS` en el auth-server es una lista separada por **comas** de orígenes https (ver [3. Configuración](03-configuracion.md)).

Ejemplo coherente:

```bash
# auth-server
GUARDIAN_BRANDING_FONT_ORIGINS=https://fonts.example.com
# login-ui y admin-console
GUARDIAN_CSP_STYLE_ORIGINS=https://fonts.example.com
GUARDIAN_CSP_FONT_ORIGINS=https://fonts.example.net
GUARDIAN_CSP_IMG_ORIGINS=https://cdn.example.com
```

```mermaid
flowchart LR
  PUT["PUT branding con fontCssUrl"] -->|"origen en GUARDIAN_BRANDING_FONT_ORIGINS?"| OK{"auth-server"}
  OK -- no --> E["422"]
  OK -- sí --> DOC["documento guardado"]
  DOC --> UI["UI lee /theme/config.json<br/>(de GUARDIAN_CSP_STYLE_ORIGINS)"]
  UI -- "origen permitido" --> LINK["&lt;link rel=stylesheet&gt;"]
  UI -- "no permitido" --> IGN["se ignora la fuente"]
  LINK --> NAV["el navegador aplica la CSP<br/>(style-src y font-src)"]
```

## 7.6 `custom.css` montado

Las dos imágenes nginx sirven `/theme/custom.css` (vacío por defecto, `Cache-Control: no-cache`), cargado **después** de `styles.css`. Se reemplaza montando un archivo; el contenedor corre como usuario no-root (uid 101), así que el archivo debe ser legible por ese usuario.

### Docker Compose

El `docker-compose.yml` del repo ya trae el comentario del volumen. Un override de ejemplo:

```yaml
services:
  login-ui:
    environment:
      GUARDIAN_CSP_STYLE_ORIGINS: https://fonts.example.com
      GUARDIAN_CSP_FONT_ORIGINS: https://fonts.example.net
      GUARDIAN_CSP_IMG_ORIGINS: https://cdn.example.com
    volumes:
      - ./theme/login-ui/custom.css:/usr/share/nginx/html/theme/custom.css:ro
  admin-console:
    volumes:
      - ./theme/admin-console/custom.css:/usr/share/nginx/html/theme/custom.css:ro
```

Un cambio del archivo se ve al recargar (no hay caché). Un cambio de `GUARDIAN_CSP_*` exige recrear el contenedor.

### Kubernetes (ConfigMap)

`deploy/k8s/base/ui-theme.yaml` trae los ConfigMap `guardian-login-ui-theme`, `guardian-admin-console-theme` (clave `custom.css`) y `guardian-ui-csp` (los tres `GUARDIAN_CSP_*`). En un overlay se reemplazan así:

```yaml
# deploy/k8s/overlays/prod/kustomization.yaml (fragmento)
configMapGenerator:
  - name: guardian-login-ui-theme
    behavior: replace
    files:
      - custom.css=theme/login-ui.css
  - name: guardian-ui-csp
    behavior: merge
    literals:
      - GUARDIAN_CSP_STYLE_ORIGINS=https://fonts.example.com
      - GUARDIAN_CSP_FONT_ORIGINS=https://fonts.example.net
      - GUARDIAN_CSP_IMG_ORIGINS=https://cdn.example.com
generatorOptions:
  disableNameSuffixHash: true
```

El cambio de un ConfigMap de tema llega al pod sin reiniciarlo (lo propaga el kubelet, con una pequeña demora); los `GUARDIAN_CSP_*` se leen al arrancar y requieren reinicio (`kubectl rollout restart`).

### Ejemplos de `custom.css`

```css
/* Global: aire en los títulos y borde en las tarjetas */
.gd-title {
  letter-spacing: 0.02em;
}
.gd-card {
  border: 1px solid var(--gd-muted);
}

/* Solo el login */
[data-gd-screen="login"] .gd-button {
  text-transform: uppercase;
}

/* El widget de captcha embebido en el login */
[data-gd-screen="captcha-widget"] {
  margin-top: 1rem;
}
```

Las variables que fija el branding son inline y ganan al CSS por defecto: para pisarlas desde `custom.css` hace falta `!important` (mejor, cambiá el token por API).

## 7.7 Textos de email y SMS

Se configuran en el mismo documento, bajo `notificationTexts.<idioma>` (idioma de dos letras, hasta 10 idiomas; los textos propios de guardian existen en `es`, `en` y `pt`, con `es` como respaldo), y se aplican solo del lado servidor:

| Clave          | Máx. | Efecto                |
| -------------- | ---- | --------------------- |
| `emailSubject` | 120  | Asunto del email      |
| `emailHeader`  | 200  | Encabezado del cuerpo |
| `emailFooter`  | 300  | Pie del cuerpo        |
| `smsPrefix`    | 30   | Prefijo del SMS       |

```json
{
  "notificationTexts": {
    "es": {
      "emailSubject": "Tu código de acceso",
      "emailHeader": "Hola",
      "emailFooter": "Equipo de Acme",
      "smsPrefix": "Acme"
    }
  }
}
```

El email es HTML con estilos en línea (los clientes de correo ignoran CSS externo) y toma de `screens.email` el logo, la paleta clara y el radio; el SMS toma `screens.sms`. Los textos se **escapan siempre**; los códigos y enlaces los arma el servidor, nunca el tenant. Los proveedores que envían los mensajes se configuran en [3. Configuración](03-configuracion.md) y desde la pantalla Notificaciones.

## 7.8 Widget de captcha

`<guardian-captcha>` (y `GuardianCaptcha` de React) aceptan los mismos tokens por atributo, validados en el widget, en el servidor y en el iframe, y aplicados solo por CSSOM:

```html
<guardian-captcha
  sitekey="gck_..."
  base-url="https://auth.example.com"
  theme="dark"
  primary="#2563eb"
  radius="8"
></guardian-captcha>
```

| Atributo  | Valores                 | Efecto                    |
| --------- | ----------------------- | ------------------------- |
| `theme`   | `light`, `dark`, `auto` | Modo del iframe           |
| `primary` | `#RRGGBB`               | Handle del slider y botón |
| `radius`  | entero 0 a 24           | Radio de los controles    |

La casilla "No soy un robot" (cuando el sitio la exige) toma los mismos tokens: `primary` colorea el borde de foco, el spinner y el check; `radius` redondea la casilla; `theme` elige la paleta clara u oscura. Como la CSP del iframe prohíbe estilos en línea, todo se aplica por CSSOM, incluido el anillo de foco (`:focus-visible` se evalúa en JS y se refleja como `outline`), y el spinner usa la Web Animations API. No hay clases `gd-*` dentro del iframe: el aspecto se controla con estos tres tokens (y con la opción `size`: `normal`, `compact` o `flexible`).

Dentro de login-ui estos valores salen de `screens.captcha-widget`. Para una UI de captcha totalmente propia usá `@josepanz/guardian-captcha-widget/headless` (`runHeadlessCaptcha`); ver [9. Librerías Node](09-librerias-node.md).

## 7.9 UI propia con los hooks headless

Si ni siquiera querés las apps, `@josepanz/guardian-react` exporta la lógica de las pantallas sin una etiqueta ni clase: `useLogin`, `useMfa`, `usePasskey` y `useAccount`, más `applyBranding` y `loadThemeConfig` para aplicar el mismo branding a tu UI. Instalación y `.npmrc`: ver [9. Librerías Node](09-librerias-node.md).

Ejemplo completo de una pantalla de login con segundo factor y branding del tenant:

```tsx
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import {
  applyBranding,
  loadThemeConfig,
  parseBrandingTokens,
  useLogin,
  useMfa,
  type NextStep,
} from "@josepanz/guardian-react";

/** Navega según el siguiente paso que indica el auth-server. */
function go(step: NextStep | undefined, setScreen: (s: "mfa" | "consent") => void): void {
  if (step === undefined) return;
  if (step.next === "mfa") setScreen("mfa");
  else if (step.next === "consent") setScreen("consent");
  else if (step.next === "resume") window.location.assign(step.resumeUrl);
  else window.location.assign(step.redirectUrl);
}

/** Aplica el branding público del tenant sobre <html>; si falla, queda el tema por defecto. */
export function useTenantBranding(slug: string | undefined): void {
  useEffect(() => {
    if (slug === undefined) return;
    void (async () => {
      const [{ fontOrigins }, res] = await Promise.all([
        loadThemeConfig(),
        fetch(`/v1/tenants/${encodeURIComponent(slug)}/branding`),
      ]);
      if (!res.ok) return;
      const doc = parseBrandingTokens(await res.json());
      applyBranding(document.documentElement, doc, { fontOrigins, screen: "login" });
    })();
  }, [slug]);
}

function MfaStep(props: {
  interactionId: string;
  onNext: (s: NextStep | undefined) => void;
}): ReactNode {
  const mfa = useMfa({ interactionId: props.interactionId });
  const [code, setCode] = useState("");
  if (mfa.state === undefined) return <p>Cargando…</p>;
  const totp = mfa.state.methods.find((m) => m.type === "totp");
  return (
    <form
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        void mfa.verify("totp", code, totp?.id).then(props.onNext);
      }}
    >
      <label>
        Código de tu app autenticadora
        <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" />
      </label>
      <button type="submit" disabled={mfa.status === "busy"}>
        Verificar
      </button>
      {mfa.status === "error" && <p role="alert">No pudimos verificar el código.</p>}
    </form>
  );
}

export function CustomLogin(props: { interactionId: string }): ReactNode {
  const login = useLogin({ interactionId: props.interactionId });
  const [screen, setScreen] = useState<"login" | "mfa" | "consent">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  useTenantBranding(login.view?.tenant.slug);

  if (screen === "mfa") {
    return (
      <MfaStep
        interactionId={props.interactionId}
        onNext={(s) => {
          go(s, setScreen);
        }}
      />
    );
  }
  if (screen === "consent") return <p>Mostrá tu pantalla de consentimiento.</p>;
  return (
    <form
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        void login.submit(email, password).then((s) => {
          go(s, setScreen);
        });
      }}
    >
      <h1>{login.view?.tenant.name ?? "Ingresar"}</h1>
      <input
        type="email"
        value={email}
        onChange={(e) => setEmail(e.target.value)}
        autoComplete="username"
      />
      <input
        type="password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        autoComplete="current-password"
      />
      <button type="submit" disabled={login.status === "busy"}>
        Ingresar
      </button>
      {login.status === "error" && <p role="alert">Credenciales inválidas.</p>}
    </form>
  );
}
```

Notas: el CSRF de la interacción lo maneja el cliente headless (token en memoria, un reintento ante 403); los errores se reducen a estado, `traceId` y razones cerradas. `usePasskey` necesita la ceremonia del navegador (`startAuthentication` de `@simplewebauthn/browser`) y `useAccount` recibe el `fetch` de `GuardianHttp` (CSRF y refresh de la sesión BFF). Con una UI propia en otro origen, el auth-server tiene que permitirlo en `CORS_ALLOWED_ORIGINS`.

## 7.10 Límites de seguridad

- Ningún token inyecta CSS, HTML ni `style=""`: solo variables CSS por CSSOM y un `<link>` de fuente de un origen permitido.
- `custom.css` lo controla el **operador del despliegue**, no el tenant: un tenant no puede subir CSS. Tratalo como código de la UI y revisalo igual.
- El branding no relaja la CSP: lo que un token pide fuera de la allowlist lo bloquea el navegador aunque el servidor lo hubiera aceptado.
- El contraste AA se exige en el servidor para la paleta; un `custom.css` puede romperlo y es responsabilidad de quien lo escribe.
- Los textos del tenant (UI y notificaciones) se escapan; nunca se interpretan como HTML ni como plantilla.
- `logoUrl`, `faviconUrl` y `fontCssUrl` son solo `https:` y sin credenciales embebidas.
