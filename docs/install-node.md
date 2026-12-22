# Instalación de las librerías Node

Los paquetes `@josepanz/guardian-*` se publican en **GitHub Packages** (registro privado, scope `@josepanz`). Requieren Node `^22.24.0 || >=24.24.0`. Todos comparten versión (lockstep).

> Si el dueño activó la publicación en npmjs (ver [Publicar en registros públicos](PUBLICACION.md)), basta `npm install @josepanz/guardian-<paquete>` sin `.npmrc` ni token.

## 1. Acceso al registro

Un token personal (classic) con el permiso `read:packages`, **solo por entorno**:

```bash
export GITHUB_TOKEN=<tu-token>   # nunca en el repo
```

`.npmrc` en la raíz del proyecto consumidor (se commitea; no contiene el token):

```ini
@josepanz:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

Luego `npm install`, `pnpm add` o `yarn add` funcionan igual. En CI, `GITHUB_TOKEN` del job alcanza si el repo tiene acceso al paquete.

## 2. Qué paquete usar

| Caso                                                       | Paquete                             | Peers (instalalos vos)                                       |
| ---------------------------------------------------------- | ----------------------------------- | ------------------------------------------------------------ |
| API NestJS que acepta tokens, API keys o requests firmadas | `@josepanz/guardian-nestjs`         | `@nestjs/common`, `@nestjs/core`, `reflect-metadata`, `rxjs` |
| API Express (o Connect) con los mismos controles           | `@josepanz/guardian-express`        | `express`                                                    |
| Llamar a APIs protegidas (backend a backend)               | `@josepanz/guardian-client`         | ninguno (usa `fetch`)                                        |
| SPA React con sesión BFF                                   | `@josepanz/guardian-react`          | `react`, `react-dom`                                         |
| Widget de captcha en formularios                           | `@josepanz/guardian-captcha-widget` | `react` (solo el adapter `/react`)                           |
| Algoritmos propios (GKD-1, GAK-1, GRS-1...) a mano         | `@josepanz/guardian-core`           | ninguno                                                      |

`nestjs`, `express` y `client` traen `@josepanz/guardian-core` como dependencia. `react` no (corre en el navegador y no usa criptografía).

Subpaths con peers **opcionales** (el paquete raíz nunca los importa): `/captcha`, `/mfa` y `/passport` en `nestjs` y `express`. Quien no usa Passport no instala `passport`.

## 3. Pipeline de credenciales

Todos los adapters comparten un pipeline: `CredentialExtractor` (lee la credencial del request) → `CredentialVerifier` (verifica con el core) → `PrincipalResolver` (arma el `Principal`). Se configura con una lista de credenciales; agregar un tipo es registrar otra.

| Credencial             | Cómo viaja                | Fábrica                                                     |
| ---------------------- | ------------------------- | ----------------------------------------------------------- |
| JWT con JWKS remota    | `Authorization: Bearer`   | `jwtCredential({ jwksUri, issuer, audience })`              |
| Introspección RFC 7662 | `Authorization: Bearer`   | `introspectionCredential({ introspectionUrl, clientAuth })` |
| API key GAK-1          | `x-api-key`               | `apiKeyCredential({ ring, statusUrl, validatorAuth })`      |
| Basic `gcs1_`          | `Authorization: Basic`    | `basicCredential({ ring, directory })`                      |
| Request firmada GRS-1  | `Authorization: GRS1-...` | `grsCredential({ keys, store })`                            |

Usá **un** verificador por tipo (`jwtCredential` o `introspectionCredential`, no ambos). Las cachés de verificación valen como máximo 60 s y se invalidan con `RevocationFeed` (feed de revocaciones del auth-server). Sin configuración válida el módulo no arranca y, ante cualquier duda (JWKS o store caído), se rechaza.

La API key GAK-1 necesita un `KeyDeriver` (un subárbol GKD-1 delegado al validador) para recalcular el secreto; el estado, los scopes y el entorno salen de `GET /v1/credentials/status`.

## 4. NestJS

```ts
// app.module.ts
@Module({
  imports: [
    GuardianModule.forRoot({
      credentials: [
        jwtCredential({ jwksUri: `${issuer}/.well-known/jwks.json`, issuer, audience }),
      ],
    }),
  ],
  controllers: [OrdersController],
})
export class AppModule {}

// orders.controller.ts: el guard es global y falla cerrado (sin declaración, 403)
@Controller("orders")
export class OrdersController {
  @Get()
  @RequirePermissions("orders:read")
  list(@CurrentPrincipal() who: Principal) {
    /* ... */
  }

  @Get("export")
  @anyOf({ permissions: ["orders:export"] }, { scopes: ["orders:export"] })
  export() {
    /* usuario con permiso O cliente con scope */
  }

  @Post("refund")
  @RequireAcr("urn:guardian:acr:2", 900) // 401 RFC 9470 si falta MFA reciente
  refund() {
    /* ... */
  }

  @Get("health")
  @Public()
  health() {
    /* ... */
  }
}
```

Captcha, step-up independiente y Passport:

```ts
import { GuardianCaptchaModule, RequireCaptcha } from "@josepanz/guardian-nestjs/captcha";
import { StepUp } from "@josepanz/guardian-nestjs/mfa";
import { GuardianPassportStrategy } from "@josepanz/guardian-nestjs/passport";
// GuardianCaptchaModule.forRoot({ siteverifyUrl, secret })   y   @RequireCaptcha() en la ruta
// passport.use("guardian", new GuardianPassportStrategy(pipeline))   (UNA clase para todos los tipos)
```

Para requests GRS-1 con cuerpo que no es JSON, registrá `app.use(grsRawBodyMiddleware({ limitBytes }))` antes de los parsers (y `rawBody: true` o `rawBodySaver` para JSON).

## 5. Express

```ts
const guardian = createGuardian({ credentials: [jwtCredential({ jwksUri, issuer, audience })] });

app.use(grsRawBodyMiddleware({ limitBytes: 1_048_576 })); // solo si aceptás GRS-1 no JSON
app.use(express.json({ verify: rawBodySaver }));

app.get("/orders", guardian.requirePermissions("orders:read"), handler);
app.get(
  "/export",
  guardian.anyOf({ permissions: ["orders:export"] }, { scopes: ["orders:export"] }),
  handler,
);
app.post("/refund", guardian.requireAcr("urn:guardian:acr:2", 900), handler);
```

Express no tiene deny por defecto global: cada ruta protegida monta su middleware (una política vacía deniega). `/captcha` (`captcha({ siteverifyUrl, secret })`), `/mfa` (`stepUp({ acr, maxAge })`) y `/passport` son los subpaths opcionales.

## 6. Cliente saliente

```ts
const api = createClient({
  baseUrl: "https://api.example.com",
  auth: clientCredentials({
    tokenUrl: "https://auth.example.com/oauth2/token",
    clientId,
    clientSecret, // desde el gestor de secretos, nunca en el código
  }),
});
const res = await api.request("/v1/orders");
```

Estrategias: `none`, `basic`, `apiKey`, `bearer`, `clientCredentials` (caché, refresh antes de vencer y single-flight), `grs1` (firma el cuerpo crudo de cualquier content-type, incluido multipart) y `composite(...)`. Reintenta con backoff solo métodos idempotentes (GET, HEAD, OPTIONS, PUT, DELETE).

## 7. React

```tsx
<GuardianProvider sessionPath="/userinfo">
  <App />
</GuardianProvider>;

const { fetch } = useGuardian(); // cookies + CSRF automático + refresh transparente
const canEdit = useHasPermission("orders:write");
<RequirePermission permission="orders:write" fallback={null}>
  <EditButton />
</RequirePermission>;
```

La sesión viaja por cookies HttpOnly (sin tokens en JS). El refresh es single-flight y, entre pestañas, usa `navigator.locks` (con respaldo para navegadores sin locks). Los permisos solo guían la UI: el servidor decide.

## 8. Ejemplos

`examples/node-nestjs`, `examples/node-express` y `examples/react-spa` funcionan contra el auth-server de `docker compose` (`http://localhost:3000`). Ver el README de cada uno.

## 9. Servidor: master key en base (opcional)

El auth-server carga las ROOT de GKD-1 por `env` (desarrollo), `file` o, desde esta versión, `db`: ROOT cifradas en la base con una KEK externa (`MASTER_KEY_PROVIDER=db`, `GUARDIAN_KEK_FILES`, y `GUARDIAN_MASTER_KEY_BOOTSTRAP=true` solo en el primer arranque de un entorno nuevo). Las librerías cliente y los adapters no cambian. Pasos de migración en `docs/MIGRATION-MASTER-KEY-DB.md`, operación en `docs/OPERATIONS.md` §3b.
