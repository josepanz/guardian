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
- **Branding:** `applyBranding`, `parseBrandingTokens`, `resolveScreenTokens`, `loadThemeConfig`, `THEME_API_VERSION` (ver "Branding").
- **Hooks headless de las pantallas:** `useLogin`, `useMfa`, `usePasskey`, `useAccount` (ver "Hooks headless").

## Configuración

`GuardianProvider` pide la sesión a `sessionPath` (default `/v1/session`, un endpoint de TU BFF; contra el auth-server de guardian usá `sessionPath="/userinfo"`, que resuelve la cookie de acceso) y el token CSRF a `csrfPath` (default `/v1/session/csrf`, servido por el auth-server). La SPA y el auth-server deben compartir origen para que las cookies `__Host-` funcionen; el proxy de desarrollo de [`examples/react-spa`](../../../examples/react-spa/README.md) lo resuelve.

## Hooks headless

Para quien quiera su propia UI completa sin las apps hospedadas (`login-ui`): los hooks traen la lógica y el estado, sin una sola etiqueta ni clase. El siguiente paso (`next`) lo decide siempre el servidor; el CSRF y los reintentos viven en el cliente.

```tsx
import { useLogin, usePasskey } from "@josepanz/guardian-react";
import { startAuthentication } from "@simplewebauthn/browser";

function Login({ interactionId }: { interactionId: string }) {
  const login = useLogin({ interactionId });
  const passkey = usePasskey({ interactionId, startAuthentication });
  // login.view (tenant, federación, passkeyLogin), login.status, login.error (HeadlessError)
  // login.submit(email, password, captchaToken?) -> NextStep: "mfa" | "consent" | "resume" | "redirect"
  // passkey.authenticate() -> NextStep (la ceremonia WebAuthn se inyecta, el SDK no la importa)
}
```

- `useLogin({ interactionId })`: `view`, `submit`, `federate`.
- `useMfa({ interactionId })`: `state` (métodos enmascarados), `sendOtp`, `verify` (`totp`, `otp`, `recovery`).
- `usePasskey({ interactionId, startAuthentication, purpose? })`: passkey como primer factor (`login`) o WebAuthn como segundo factor (`mfa`).
- `useAccount({ fetch })`: "Mi cuenta" sobre la sesión BFF (pasale el `fetch` de `GuardianHttp`): factores, sesiones, `changePassword`, `regenerateRecoveryCodes`, `revokeSession`.

Los errores son `HeadlessError` (estado, `traceId` y razones de un conjunto cerrado): el cuerpo del servidor nunca se propaga. Un 401 con `insufficient_user_authentication` (step-up) llega como razón `step_up_required`.

## Branding

`applyBranding(root, doc, { fontOrigins, screen })` aplica el branding de la API a `root` con `style.setProperty` (variables `--gd-*`), sin CSS en línea ni HTML del tenant (CSP estricta): paleta clara u oscura (`colorScheme` `auto`, `light`, `dark`), radio, espaciado, sombra, fuente, favicon y overrides por pantalla (`screens.<screenId>`). La fuente solo se carga si su origen está en `fontOrigins` (`loadThemeConfig()` lo lee de `/theme/config.json`, que publica el contenedor nginx). Detalle y catálogo en [`docs/THEMING.md`](../../../docs/THEMING.md).

## Más información

- [Instalación de las librerías Node](../../../docs/install-node.md)
- [Arquitectura](../../../docs/ARCHITECTURE.md) y [modelo de seguridad](../../../docs/SECURITY-MODEL.md)
- [Ejemplo React SPA](../../../examples/react-spa/README.md)
- [Guía para asistentes de código](../../../AGENTS.md)
- Licencia Apache-2.0 ([`LICENSE`](../../../LICENSE)).
