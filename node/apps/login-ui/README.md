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

Sin variables propias: el auth-server publica el origen de la UI en `LOGIN_UI_URL` (ver [`.env.template`](../auth-server/.env.template)). La marca por tenant se lee de `GET /v1/tenants/:slug/branding`. La CSP se inyecta en el build desde [`csp.ts`](csp.ts).

## Más información

- [auth-server](../auth-server/README.md), [arquitectura](../../../docs/ARCHITECTURE.md) y [operación](../../../docs/OPERATIONS.md)
- [Guía para asistentes de código](../../../AGENTS.md)
