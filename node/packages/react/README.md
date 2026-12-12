# @josepanz/guardian-react

SDK React de guardian para SPAs con sesión BFF: los tokens viven en cookies HttpOnly (el JavaScript nunca los ve), el refresh es single-flight entre pestañas (Web Locks), el CSRF se agrega solo y hay helpers de permisos para la UI. Corre en el navegador y no usa criptografía.

## Instalación

Se publica en GitHub Packages (registro privado, scope `@josepanz`). Configurá el `.npmrc` como indica [`docs/install-node.md`](../../../docs/install-node.md) y después:

```bash
pnpm add @josepanz/guardian-react
```

Requiere Node `^22.24.0 || >=24.24.0`.

Peers: `react` y `react-dom` (>=18).

## Uso mínimo

```tsx
import { GuardianProvider, RequirePermission, useSession } from "@josepanz/guardian-react";

function Header() {
  const state = useSession();
  return state.status === "authenticated" ? (
    <p>{state.session.subject}</p>
  ) : (
    <a href="/v1/bff/login">Entrar</a>
  );
}

export const App = () => (
  <GuardianProvider sessionPath="/userinfo">
    <Header />
    <RequirePermission permission="orders:read" fallback={<p>Sin acceso</p>}>
      <Orders />
    </RequirePermission>
  </GuardianProvider>
);
```

## API

- **Provider y hooks:** `GuardianProvider`, `useGuardian` (incluye `fetch` con CSRF y refresh), `useSession`, `useHasPermission`, `RequirePermission`.
- **HTTP:** `GuardianHttp` (opciones `baseUrl`, `csrfPath`, `refreshPath`, `refreshClientId`, `onSessionLost`).
- **Permisos:** `hasPermission`, `permissionMatches`. Guían qué se muestra; la autorización real la decide siempre el servidor.
- **Refresh:** `RefreshCoordinator`.

## Configuración

`GuardianProvider` pide la sesión a `sessionPath` (default `/v1/session`, un endpoint de TU BFF; contra el auth-server de guardian usá `sessionPath="/userinfo"`, que resuelve la cookie de acceso) y el token CSRF a `csrfPath` (default `/v1/session/csrf`, servido por el auth-server). La SPA y el auth-server deben compartir origen para que las cookies `__Host-` funcionen; el proxy de desarrollo de [`examples/react-spa`](../../../examples/react-spa/README.md) lo resuelve.

## Más información

- [Instalación de las librerías Node](../../../docs/install-node.md)
- [Arquitectura](../../../docs/ARCHITECTURE.md) y [modelo de seguridad](../../../docs/SECURITY-MODEL.md)
- [Ejemplo React SPA](../../../examples/react-spa/README.md)
- [Guía para asistentes de código](../../../AGENTS.md)
- Licencia Apache-2.0 ([`LICENSE`](../../../LICENSE)).
