# Ejemplo: SPA React con guardian

SPA mínima con `@josepanz/guardian-react`: sesión BFF por cookies HttpOnly (sin tokens en JS), CSRF automático y permisos para la UI (`useHasPermission`, `<RequirePermission>`).

## Correr

```bash
cd node && pnpm install
pnpm --filter example-react-spa dev        # http://localhost:5175
pnpm --filter example-react-spa build
```

El proxy de `vite.config.ts` manda `/userinfo`, `/oauth2` y `/v1` al auth-server (`GUARDIAN_URL`, default `http://localhost:3000`), así la SPA y el servidor comparten origen y las cookies `__Host-` y el token CSRF funcionan same-site.

## Notas

- La SPA pide la sesión a `/userinfo` (el auth-server lo resuelve con la cookie de acceso) y el token CSRF a `/v1/session/csrf`; el token CSRF vive solo en memoria.
- El refresh se hace contra `refreshPath` (default `/v1/session/refresh`): es un endpoint del BFF de TU aplicación; el auth-server no expone uno todavía. Sin él, un 401 termina la sesión (la SPA queda anónima).
- Los permisos en la UI solo guían qué se muestra; la autorización real la decide siempre el servidor.

## Fuera del monorepo

Reemplazar `workspace:*` por la versión publicada y configurar GitHub Packages (ver `docs/install-node.md`).
