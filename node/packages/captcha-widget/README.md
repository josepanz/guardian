# @josepanz/guardian-captcha-widget

Widget del captcha propio de guardian: web component `<guardian-captcha>`, adapter React, prueba de trabajo en Web Workers y un iframe aislado que habla con el auth-server por `postMessage` con origen verificado. Incluye una superficie compatible con Turnstile.

## Instalación

Se publica en GitHub Packages (registro privado, scope `@josepanz`). Configurá el `.npmrc` como indica [`docs/install-node.md`](../../../docs/install-node.md) y después:

```bash
pnpm add @josepanz/guardian-captcha-widget
```

Requiere Node `^22.24.0 || >=24.24.0`.

Peer opcional: `react` (>=18), solo para el adapter `/react`.

## Uso mínimo

Web component:

```ts
import { defineGuardianCaptcha } from "@josepanz/guardian-captcha-widget";

defineGuardianCaptcha();
// <guardian-captcha sitekey="SITEKEY" base-url="https://auth.example.com"></guardian-captcha>
```

El elemento agrega un `<input type="hidden" name="guardian-captcha-response">` y emite `gdn-captcha-token`, `gdn-captcha-error` y `gdn-captcha-expired`. Atributos: `sitekey`, `base-url`, `action`, `locale` y los tokens de tema `theme`, `primary` y `radius` (ver más abajo).

React:

```tsx
import { GuardianCaptcha } from "@josepanz/guardian-captcha-widget/react";

<GuardianCaptcha
  sitekey="SITEKEY"
  baseUrl="https://auth.example.com"
  onToken={(token) => setToken(token)}
/>;
```

El token se verifica en el servidor contra `POST /captcha/v1/siteverify` (ver [`@josepanz/guardian-express/captcha`](../express/README.md) y `@josepanz/guardian-nestjs/captcha`). También se sirve como script desde el propio auth-server (`GET /captcha/v1/api.js`), que es el bundle `./iife`.

Desde 1.13.0: render implícito con `data-callback`, `data-error-callback`, `data-expired-callback` y `data-cdata`; y, si el sitio usa `providerRender: "host"`, el proveedor externo se dibuja en tu página (CSP y protocolo en [`docs/guide/09-librerias-node.md`](../../../docs/guide/09-librerias-node.md), sección 9.7).

Desde 1.14.0, con `providerRender: "host"` el proveedor recibe `theme`, `providerSize` (`provider-size`: `normal`, `compact`, `flexible`) y el idioma de `locale`; `setTheme(theme)` cambia el tema sin remontar el widget.

Próxima versión: tarjeta sobria con los estados "verificando" (spinner del color `primary`) y "completo" (escudo con check que se dibuja), región `aria-live`, respeto de `prefers-reduced-motion`, tiempo mínimo visible por sitio (`widget.minVerifyingMs`, el token llega al terminar la animación) y pie opcional por sitio (`widget.footer`, texto plano y enlace `https`; el `sandbox` del iframe suma `allow-popups` para abrirlo). `locale` acepta etiquetas BCP 47 y se envía solo el idioma base (`es-PY` → `es`). Textos: es "Verificando que no seas un robot" / "Verificación completa", en "Verifying you are human" / "Verification complete", pt "Verificando que você não é um robô" / "Verificação concluída". Detalle en [`docs/guide/09-librerias-node.md`](../../../docs/guide/09-librerias-node.md), sección 9.7.

## Exports

- `.`: `CaptchaWidget`, `defineGuardianCaptcha`, `GuardianCaptchaElement`, `createApi`, `solvePow`, helpers del protocolo del iframe.
- `./react`: `GuardianCaptcha`.
- `./headless`: solo la lógica, sin iframe ni DOM propio (`runHeadlessCaptcha`, `CaptchaApi`, `solvePow`, `parseThemeTokens`, protocolo). Ver "Modo headless".
- `./iife`: bundle `guardian-captcha.iife.js`.

## Configuración

Opciones del widget (`WidgetOptions`): `sitekey`, `baseUrl`, `action`, `locale`, `theme` (`light`, `dark`, `auto`), `primary`, `radius`, `refreshBeforeSeconds`, `callback`, `onError`, `onExpired`.

## Tema del widget

El widget acepta los mismos tokens que el branding (ver [`docs/THEMING.md`](../../../docs/THEMING.md)), por atributo del web component, prop de React u opción de `WidgetOptions`:

| Atributo  | Valores                 | Efecto                                                |
| --------- | ----------------------- | ----------------------------------------------------- |
| `theme`   | `light`, `dark`, `auto` | Modo del iframe (`auto` sigue `prefers-color-scheme`) |
| `primary` | `#RRGGBB`               | Color del handle del slider, del botón y del spinner  |
| `radius`  | entero 0 a 24 (px)      | Radio de borde de los controles                       |

```html
<guardian-captcha sitekey="gck_..." theme="dark" primary="#2563eb" radius="8"></guardian-captcha>
```

Los valores se validan tres veces (el widget, el DTO del servidor y el iframe) y se aplican solo por CSSOM: un valor fuera de forma se descarta, nunca se interpola en CSS ni en una URL. El `screenId` del widget en el catálogo de branding es `captcha-widget`.

## Modo headless

`@josepanz/guardian-captcha-widget/headless` expone solo la lógica, para UIs propias:

```ts
import { runHeadlessCaptcha } from "@josepanz/guardian-captcha-widget/headless";

const result = await runHeadlessCaptcha({
  sitekey: "gck_...",
  baseUrl: "https://auth.example.com",
  host: "app.example.com",
  action: "login",
  // El PoW se resuelve solo; esto se llama para aritmética, acertijo, slider o gateway.
  answer: (challenge) => askTheUser(challenge),
});
// result?.token se envía en la cabecera X-Captcha-Token (GCT-1: un solo uso)
```

Debe correr en el origen del servidor de captcha o con CORS habilitado por la política del sitio. El servidor verifica todo; el modo headless no relaja ninguna validación.

## Más información

- [Instalación de las librerías Node](../../../docs/install-node.md)
- [Arquitectura](../../../docs/ARCHITECTURE.md) y [modelo de seguridad](../../../docs/SECURITY-MODEL.md)
- [Especificación GCT-1](../../../spec/GCT-1.md)
- [Guía para asistentes de código](../../../AGENTS.md)
- Licencia Apache-2.0 ([`LICENSE`](../../../LICENSE)).
