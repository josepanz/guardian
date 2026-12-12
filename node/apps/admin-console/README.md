# @josepanz/guardian-admin-console

Consola de administración del auth-server (React + Vite), con sesión BFF por cookies HttpOnly: ningún token vive en JavaScript. Es una aplicación (`private`). Páginas: inicio, tenants, usuarios, roles, clients, consumers, identidades, captcha, notificaciones, master keys, auditoría y aprobaciones (maker-checker). Cada ítem del menú depende de un permiso (`tenants:read`, `users:read`, ...), pero la autoridad real es siempre el servidor. Usa [`@josepanz/guardian-react`](../../packages/react/README.md).

## Correr

```bash
cd node && pnpm install
pnpm --filter @josepanz/guardian-admin-console dev      # http://localhost:5175
pnpm --filter @josepanz/guardian-admin-console build
pnpm --filter @josepanz/guardian-admin-console test
```

El proxy de `vite.config.ts` manda las rutas del auth-server a `http://localhost:3000`. Con compose, el perfil `full` la publica en `127.0.0.1:5175`. El auth-server la conoce por `ADMIN_CONSOLE_URL` y el seed crea el cliente BFF `guardian-console`.

## Configuración

Sin variables propias. Consume la API `/v1/admin/*` del auth-server con un token cuya audiencia es `ADMIN_API_AUDIENCE`. Ver [`docs/OPERATIONS.md`](../../../docs/OPERATIONS.md), sección "Consola, Mi cuenta y sesión BFF".

## Más información

- [auth-server](../auth-server/README.md), [arquitectura](../../../docs/ARCHITECTURE.md)
- [Guía para asistentes de código](../../../AGENTS.md)
