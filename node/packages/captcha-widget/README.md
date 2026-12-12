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

El elemento agrega un `<input type="hidden" name="guardian-captcha-response">` y emite `gdn-captcha-token`, `gdn-captcha-error` y `gdn-captcha-expired`. Atributos: `sitekey`, `base-url`, `action`, `locale`, `theme`.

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

## Exports

- `.`: `CaptchaWidget`, `defineGuardianCaptcha`, `GuardianCaptchaElement`, `createApi`, `solvePow`, helpers del protocolo del iframe.
- `./react`: `GuardianCaptcha`.
- `./iife`: bundle `guardian-captcha.iife.js`.

## Configuración

Opciones del widget (`WidgetOptions`): `sitekey`, `baseUrl`, `action`, `locale`, `theme` (`light`, `dark`, `auto`), `refreshBeforeSeconds`, `callback`, `onError`, `onExpired`.

## Más información

- [Instalación de las librerías Node](../../../docs/install-node.md)
- [Arquitectura](../../../docs/ARCHITECTURE.md) y [modelo de seguridad](../../../docs/SECURITY-MODEL.md)
- [Especificación GCT-1](../../../spec/GCT-1.md)
- [Guía para asistentes de código](../../../AGENTS.md)
- Licencia Apache-2.0 ([`LICENSE`](../../../LICENSE)).
