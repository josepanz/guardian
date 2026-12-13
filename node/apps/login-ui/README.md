# @josepanz/guardian-login-ui

Pantallas hospedadas del auth-server (React + Vite): login, registro, verificación de email, reseteo de contraseña, MFA (TOTP, OTP, passkeys), consentimiento, logout y "Mi cuenta". Es una aplicación (`private`); se sirve detrás del mismo dominio que el auth-server (patrón BFF) para que las cookies `__Host-` funcionen. Usa [`@josepanz/guardian-react`](../../packages/react/README.md) y el [widget de captcha](../../packages/captcha-widget/README.md).

## Correr

```bash
cd node && pnpm install
pnpm --filter @josepanz/guardian-login-ui dev      # http://localhost:5174
pnpm --filter @josepanz/guardian-login-ui build
pnpm --filter @josepanz/guardian-login-ui test
```

El proxy de `vite.config.ts` manda `/oauth2`, `/v1` y `/.well-known` al auth-server en `http://localhost:3000`, conservando el `Host` (el BFF elige el `redirect_uri` registrado por el host de la request). Con compose, el perfil `full` la publica en `127.0.0.1:5174` tras nginx.

## Configuración

Sin variables propias: el auth-server publica el origen de la UI en `LOGIN_UI_URL` (ver [`.env.template`](../auth-server/.env.template)). La marca por tenant se lee de `GET /v1/tenants/:slug/branding`. La CSP la envía nginx como cabecera (la define [`csp.ts`](csp.ts) y la arma el contenedor al arrancar); el build ya no la incrusta como `<meta>`.

Variables del contenedor (imagen `guardian-login-ui`):

| Variable                     | Default                   | Efecto                                                                                                                                    |
| ---------------------------- | ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `AUTH_SERVER_UPSTREAM`       | `http://auth-server:3000` | Destino del proxy same-origin (BFF)                                                                                                       |
| `GUARDIAN_CSP_FONT_ORIGINS`  | vacío                     | Orígenes https que se suman a `font-src`                                                                                                  |
| `GUARDIAN_CSP_STYLE_ORIGINS` | vacío                     | Orígenes https que se suman a `style-src` (hojas de fuentes); también los publica `/theme/config.json` como orígenes de fuente permitidos |
| `GUARDIAN_CSP_IMG_ORIGINS`   | vacío                     | Orígenes https que se suman a `img-src` (logo y favicon del branding)                                                                     |

Las listas son orígenes `https://host[:puerto]` separados por espacios, sin ruta ni comodines; un valor inválido hace que el contenedor no arranque. `img-src` ya no acepta `https:` genérico: sin `GUARDIAN_CSP_IMG_ORIGINS`, un logo remoto no se muestra. La imagen sigue siendo no-root y compatible con raíz de solo lectura (las plantillas se escriben en `/etc/nginx/conf.d`, un tmpfs o `emptyDir`).

## Branding y personalización

- **Tokens:** paleta clara y oscura (`colorScheme` `auto`, `light` o `dark`), radio, espaciado, sombra, estilo de botón, posición del logo, favicon y fuente (solo de orígenes permitidos). Se aplican con `style.setProperty` sobre variables `--gd-*`: sin estilos en línea.
- **Por pantalla:** la raíz de cada pantalla es `.gd-page[data-gd-screen="<screenId>"]` (`login`, `mfa`, `passkey`, `recovery`, `consent`, `account`, `error`, `logout`; el slot del captcha es `captcha-widget`) y los `screens.<screenId>` del branding se mezclan sobre el global en esa raíz.
- **`custom.css` sin reconstruir la imagen:** nginx sirve `/theme/custom.css` (vacío por defecto), cargado DESPUÉS de `styles.css`. Montá un volumen o un ConfigMap en `/usr/share/nginx/html/theme` (ejemplos en [`docker-compose.yml`](../../../docker-compose.yml) y [`deploy/k8s`](../../../deploy/k8s/base/ui.yaml)).
- **Contrato:** catálogo de pantallas, clases `gd-*` y variables CSS en [`docs/THEMING.md`](../../../docs/THEMING.md).

## Más información

- [auth-server](../auth-server/README.md), [arquitectura](../../../docs/ARCHITECTURE.md) y [operación](../../../docs/OPERATIONS.md)
- [Guía para asistentes de código](../../../AGENTS.md)
