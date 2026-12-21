# 11. Casos completos

Casos paso a paso, de cero a una prueba que falla o pasa. Cada uno indica qué instalar, qué configurar en guardian, el código y cómo comprobar el resultado. Los fragmentos TypeScript son autocontenidos y salen de [`examples/`](../../examples/) o se compilan junto con la guía.

| Caso                                                                                                                               | Qué resuelve                                                                                    |
| ---------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| [11.1 SPA React con BFF](#111-spa-react-con-bff)                                                                                   | Login de una SPA sin tokens en JavaScript                                                       |
| [11.2 API NestJS protegida](#112-api-nestjs-protegida)                                                                             | Usuarios, clientes máquina y step-up en una API NestJS                                          |
| [11.3 API Express](#113-api-express)                                                                                               | Lo mismo con Express                                                                            |
| [11.4 M2M Node a Node](#114-m2m-node-a-node-client_credentials-y-grs-1)                                                            | Un servicio llama a otro con `client_credentials` o con requests firmadas                       |
| [11.5 Federación con un IdP externo](#115-federación-con-un-idp-externo)                                                           | Login con tu IdP OIDC                                                                           |
| [11.6 Captcha propio en un formulario](#116-captcha-propio-en-un-formulario)                                                       | Widget más `siteverify`                                                                         |
| [11.7 Perfil post-cuántico híbrido](#117-perfil-post-cuántico-híbrido)                                                             | Firma y cifrado híbridos con el core                                                            |
| [11.8 Validar el email en el alta de usuarios](#118-validar-el-email-en-el-alta-de-usuarios-de-mi-sistema)                         | Un ruleset de email (allowlist/denylist) que decide quién puede registrarse                     |
| [11.9 Proteger el alta pública con reglas propias](#119-proteger-el-alta-pública-de-guardian-con-reglas-propias)                   | El auto-registro y el alta por la API de administración aplican un ruleset (sin alias)          |
| [11.10 App de servicios con API, backoffice y móvil](#1110-app-de-servicios-con-api-backoffice-y-móvil)                            | Permisos propios de la API por recurso, en roles y en el token (con y sin librerías)            |
| [11.11 App móvil nativa con esquema propio](#1111-app-móvil-nativa-con-esquema-propio-o-app-links)                                 | Cliente nativo (RFC 8252): esquema propio o App Links, PKCE y consentimiento                    |
| [11.12 Entrar con Google o con Apple](#1112-entrar-con-google-o-con-apple-web-y-móvil)                                             | Botones de marca, preset de Google y de Apple (form_post), vínculo por email y límites en móvil |
| [11.13 Exigir la aceptación de términos y política de privacidad](#1113-exigir-la-aceptación-de-términos-y-política-de-privacidad) | Documento versionado, aceptación en el login y en el alta, reaceptación y evento al CRM         |
| Microservicio Spring Boot que consume y expone M2M                                                                                 | En Java: [`08-librerias-java.md#m2m-java`](./08-librerias-java.md#m2m-java)                     |

Convenciones de los ejemplos: `$AS` es el origen del auth-server (`https://auth.example.com`), `$T` el id público del tenant, `$ADMIN_TOKEN` un access token de administrador (audiencia `<ISSUER_URL>/v1/admin`) y la audiencia de tu API es `https://api.example.com`. Los endpoints de administración están en [API de administración](./04b-api-administracion.md) y los flujos en [Flujos](./05-flujos.md). Para elegir el modo de integración que corresponde, mirá [Modos de integración](./10-modos-de-integracion.md).

## 11.1 SPA React con BFF

**Objetivo:** una SPA donde el JavaScript nunca ve un token. El navegador guarda cookies `HttpOnly` (`__Host-gdn_at` y `__Secure-gdn_rt`); el login es authorization code con PKCE S256 hecho por el auth-server (el "BFF"); el CSRF viaja en un header que la SPA guarda solo en memoria.

```mermaid
sequenceDiagram
  autonumber
  participant B as Navegador
  participant N as nginx de la SPA (mismo origen)
  participant AS as auth-server
  participant API as Tu API
  B->>N: GET /v1/bff/login?client_id=portal-web
  N->>AS: proxy (conserva Host)
  AS-->>B: 302 a /oauth2/authorize y cookie __Host-gdn_bff
  B->>AS: login en login-ui (email, contraseña, MFA)
  AS-->>B: 302 a /v1/bff/callback?code&state
  B->>AS: GET /v1/bff/callback
  AS-->>B: Set-Cookie HttpOnly de acceso y refresh, 302 a la SPA
  B->>N: GET /userinfo (cookie)
  N->>AS: proxy
  AS-->>B: sub y permissions
  B->>N: POST /api/orders con X-CSRF-Token
  N->>API: Authorization Bearer (sacado de la cookie)
  API-->>B: 201
```

### Requisitos

- La SPA y el auth-server comparten **origen** (por ejemplo `https://app.example.com`): el nginx de la SPA reenvía `/oauth2`, `/v1`, `/userinfo`, `/captcha` y `/.well-known` al auth-server y conserva el header `Host` (`proxy_set_header Host $http_host`). La [imagen de login-ui](../../deploy/docker/nginx/default.conf.template) ya trae esa configuración y sirve de modelo.
- El login es por redirección, no por popup ni `fetch`: es una navegación de primer nivel.

### Paso 1. Permisos, rol y usuario

```bash
curl -sS -X POST "$AS/v1/admin/permissions" -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" -d '{"key":"orders:read","description":"Ver pedidos"}'

curl -sS -X POST "$AS/v1/admin/tenants/$T/roles" -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"vendedor","permissions":["orders:read"]}'

curl -sS -X POST "$AS/v1/admin/tenants/$T/users" -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"email":"ana@example.com","displayName":"Ana","password":"una-contraseña-larga-y-unica"}'

curl -sS -X PUT "$AS/v1/admin/tenants/$T/users/$USER_ID/roles/$ROLE_ID" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" -d '{}'
```

### Paso 2. Registrar el cliente BFF

El BFF solo sirve a clientes **públicos** con `cookieSession`, `authorization_code` y un `redirect_uri` cuyo path sea `/v1/bff/callback` en el host de la SPA. Se registra por API (`POST /v1/admin/tenants/$T/clients`, permiso `clients:create`, step-up) o en la consola (pantalla "Clientes OAuth"); el `clientId` lo genera el servidor. Las redirect URIs son de **coincidencia exacta** (sin comodines) y `https` en producción:

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/clients" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{
    "name": "Portal web", "type": "public", "cookieSession": true,
    "grantTypes": ["authorization_code", "refresh_token"],
    "redirectUris": ["https://app.example.com/v1/bff/callback"],
    "postLogoutRedirectUris": ["https://app.example.com/"],
    "allowedOrigins": ["https://app.example.com"],
    "scopes": ["openid", "profile", "email"],
    "audiences": ["https://api.example.com"]
  }'
# 201 {"clientId":"cl_...", ...}   -> es el client_id que usa la SPA
```

En los ejemplos de este caso `portal-web` representa ese `clientId` (el valor `cl_...` que devolvió la API).

La audiencia (`audiences`) es la que tu API exigirá en el token. El resto toma sus valores por defecto (TTL del access token de 600 s, refresh idle de 7 días).

### Paso 3. La SPA

```bash
pnpm add @josepanz/guardian-react react react-dom
```

(La instalación desde GitHub Packages con `.npmrc` está en [Librerías Node](./09-librerias-node.md).)

```tsx
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import {
  GuardianProvider,
  RequirePermission,
  useGuardian,
  useSession,
} from "@josepanz/guardian-react";

function App(): React.ReactNode {
  const state = useSession();
  const { fetch: guardianFetch } = useGuardian();

  if (state.status === "loading") return <p>Cargando sesión…</p>;
  if (state.status === "anonymous") {
    // Navegación completa: el BFF arma state y PKCE y deja todo en cookies.
    return <a href="/v1/bff/login?client_id=portal-web&return_to=/">Entrar</a>;
  }
  return (
    <main>
      <h1>Hola, {state.session.subject}</h1>
      <RequirePermission permission="orders:read" fallback={<p>Sin permiso para ver pedidos.</p>}>
        <button
          type="button"
          onClick={() => {
            // CSRF automático en métodos no seguros; refresh transparente ante un 401.
            void guardianFetch("/api/orders", { method: "POST" });
          }}
        >
          Crear pedido
        </button>
      </RequirePermission>
    </main>
  );
}

const root = document.getElementById("root");
if (root === null) throw new Error("falta #root");

createRoot(root).render(
  <StrictMode>
    <GuardianProvider sessionPath="/userinfo" refreshClientId="portal-web">
      <App />
    </GuardianProvider>
  </StrictMode>,
);
```

Qué hace cada opción: `sessionPath="/userinfo"` pregunta quién es el usuario al auth-server (que lee la cookie); `refreshClientId` renueva contra `/oauth2/token` con el refresh token de la cookie (que JavaScript nunca ve) y CSRF firmado; sin esa opción el refresh va a `/v1/session/refresh`, un endpoint que tiene que montar tu propio BFF (`bff()` de `@josepanz/guardian-express/bff` o el módulo de `@josepanz/guardian-nestjs/bff`). Los permisos en la UI solo guían qué se muestra; la autorización real la decide siempre el servidor.

El [ejemplo del repo](../../examples/react-spa/src/App.tsx) es la versión mínima de esto y se ejecuta con `pnpm --filter example-react-spa dev`.

### Paso 4. nginx: de la cookie al Bearer para tu API

Tu API valida tokens `Bearer`. Las cookies `HttpOnly` solo las ve el servidor, así que el proxy de la SPA las traduce para `/api/`:

```nginx
map $http_cookie $gdn_access_token {
  default "";
  "~(?:^|;\s*)__Host-gdn_at=(?<tok>[^;]+)" $tok;
}

location /api/ {
  proxy_pass http://api:4001/;
  proxy_set_header Host $http_host;
  proxy_set_header Authorization "Bearer $gdn_access_token";
}
```

Como el access token viaja por cookie, una escritura cross-site podría reutilizarla: las cookies de guardian son `SameSite=Strict` por defecto (`COOKIE_SAME_SITE`, ver [Configuración](./03-configuracion.md)) y la SPA manda `X-CSRF-Token`. Para defensa en profundidad, validá el `Origin` en tu API con `checkOrigin` de `@josepanz/guardian-core`.

### Paso 5. La API

Es el caso [11.3](#113-api-express) con `audience: "https://api.example.com"`.

### Comprobar

1. Abrí `https://app.example.com`: "Entrar" lleva a login-ui. Después del login volvés a la SPA con "Hola, ana@example.com" (el `subject` es el id del usuario).
2. En las herramientas del navegador, **Application, Cookies**: `__Host-gdn_at` y `__Secure-gdn_rt` marcadas `HttpOnly` y `Secure`. Ningún token en `localStorage` ni en memoria.
3. "Crear pedido" devuelve 201 con el rol `vendedor`; sin el permiso, la API devuelve 403 y la SPA ni muestra el botón.

Si el login vuelve a `/?login=failed`, revisá: que el cliente sea `public` con `cookie_session`, que el `redirect_uri` coincida exactamente con el host con el que entrás (por eso el proxy debe conservar `Host`), y que el login pase por HTTPS.

## 11.2 API NestJS protegida

**Objetivo:** una API NestJS que acepta usuarios (JWT), clientes máquina (JWT de `client_credentials`) y exige MFA reciente para una operación sensible. Es [`examples/node-nestjs`](../../examples/node-nestjs/README.md).

```bash
pnpm add @josepanz/guardian-nestjs @nestjs/common @nestjs/core reflect-metadata rxjs
```

El guard es global y **falla cerrado**: toda ruta debe declarar `@Public()` o una exigencia de acceso, y una ruta sin decoradores responde 401.

```ts
import { Controller, Get, Module } from "@nestjs/common";
import {
  CurrentPrincipal,
  GuardianModule,
  Public,
  RequireAcr,
  RequirePermissions,
  anyOf,
  jwtCredential,
  type Principal,
} from "@josepanz/guardian-nestjs";

const issuer = process.env.GUARDIAN_ISSUER ?? "https://auth.example.com";

@Controller()
export class OrdersController {
  @Get("health")
  @Public()
  health(): { ok: true } {
    return { ok: true };
  }

  /** Un usuario con el permiso `orders:read` en su token. */
  @Get("orders")
  @RequirePermissions("orders:read")
  list(@CurrentPrincipal() who: Principal): { subject: string } {
    return { subject: who.subject };
  }

  /** Un usuario con permiso O un cliente máquina con el scope. */
  @Get("reports")
  @anyOf({ permissions: ["reports:read"] }, { scopes: ["reports:read"] })
  reports(@CurrentPrincipal() who: Principal): { kind: string } {
    return { kind: who.kind };
  }

  /** Step-up: MFA y autenticación de hace menos de 15 minutos (401 RFC 9470 si no alcanza). */
  @Get("orders/refund")
  @RequireAcr("urn:guardian:acr:2", 900)
  refund(): { ok: true } {
    return { ok: true };
  }
}

@Module({
  imports: [
    GuardianModule.forRoot({
      credentials: [
        jwtCredential({
          jwksUri: `${issuer}/.well-known/jwks.json`,
          issuer,
          audience: process.env.GUARDIAN_AUDIENCE ?? "https://api.example.com",
        }),
      ],
    }),
  ],
  controllers: [OrdersController],
})
export class AppModule {}
```

`main.ts`:

```ts nocheck
import "reflect-metadata";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module.js";

const app = await NestFactory.create(AppModule);
await app.listen(Number(process.env.PORT ?? 4000));
```

Si firmás requests con GRS-1 y el cuerpo no es JSON (multipart, binario), registrá `app.use(grsRawBodyMiddleware({ limitBytes: 1_048_576 }))` (exportado por el mismo paquete) antes de los parsers. Para aceptar también API keys GAK-1 de integradores, agregá `remoteApiKeyCredential` con un `RemoteCredentialClient` (se verifican contra `POST /v1/credentials/verify`; ejemplo completo en el [`app.module.ts`](../../examples/node-nestjs/src/app.module.ts) del repo).

### Comprobar

Con un cliente máquina de [11.4](#114-m2m-node-a-node-client_credentials-y-grs-1) que tenga el scope `reports:read` y la audiencia `https://api.example.com`:

```bash
TOKEN=$(curl -sS -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials \
  -d scope=reports:read "$AS/oauth2/token" | jq -r .access_token)

curl -i http://localhost:4000/health                              # 200
curl -i http://localhost:4000/orders                              # 401 sin credencial
curl -i -H "Authorization: Bearer $TOKEN" http://localhost:4000/reports   # 200 {"kind":"client"}
curl -i -H "Authorization: Bearer $TOKEN" http://localhost:4000/orders    # 403: el cliente no tiene el permiso
curl -i -H "Authorization: Bearer $USER_TOKEN" http://localhost:4000/orders/refund
# 401 con WWW-Authenticate: Bearer error="insufficient_user_authentication" si el token no tiene MFA reciente
```

## 11.3 API Express

**Objetivo:** lo mismo que 11.2 con middlewares de Express (`examples/node-express`).

```bash
pnpm add @josepanz/guardian-express express
```

```ts
import express from "express";
import {
  createGuardian,
  currentPrincipal,
  grsRawBodyMiddleware,
  jwtCredential,
  rawBodySaver,
} from "@josepanz/guardian-express";

const issuer = process.env.GUARDIAN_ISSUER ?? "https://auth.example.com";

const guardian = createGuardian({
  credentials: [
    jwtCredential({
      jwksUri: `${issuer}/.well-known/jwks.json`,
      issuer,
      audience: process.env.GUARDIAN_AUDIENCE ?? "https://api.example.com",
    }),
  ],
});

const app = express();
// Cuerpo crudo para GRS-1: antes de los parsers, y `verify` en JSON y urlencoded.
app.use(grsRawBodyMiddleware({ limitBytes: 1_048_576 }));
app.use(express.json({ verify: rawBodySaver }));

app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

app.get("/orders", guardian.requirePermissions("orders:read"), (req, res) => {
  res.json({ subject: currentPrincipal(req).subject });
});

// Usuario con permiso O cliente máquina con scope.
app.get(
  "/reports",
  guardian.anyOf({ permissions: ["reports:read"] }, { scopes: ["reports:read"] }),
  (req, res) => {
    res.json({ kind: currentPrincipal(req).kind });
  },
);

// Step-up (RFC 9470): 401 con WWW-Authenticate si el token no tiene MFA reciente.
app.post("/orders/refund", guardian.requireAcr("urn:guardian:acr:2", 900), (_req, res) => {
  res.json({ ok: true });
});

app.listen(Number(process.env.PORT ?? 4001));
```

Diferencias respecto de NestJS: las rutas no son públicas por defecto (cada ruta decide qué middleware lleva; sin `guardian.*` la ruta queda abierta, así que montá `guardian.authenticated()` como `app.use` global si querés fallo cerrado) y no hay decoradores. `createGuardian` lanza al construirse si no hay credenciales.

La comprobación es la misma que en 11.2 (puerto 4001).

## 11.4 M2M Node a Node (`client_credentials` y GRS-1)

**Objetivo:** un servicio llama a una API protegida sin usuario. Hay dos formas que se habilitan por cliente:

| Forma                | Cómo viaja                                                           | Cuándo                                                  |
| -------------------- | -------------------------------------------------------------------- | ------------------------------------------------------- |
| `client_credentials` | Token OAuth de 5 a 15 minutos (`Bearer`)                             | Lo más común; la API solo valida un JWT                 |
| `signed` (GRS-1)     | Cada request lleva una firma HMAC o asimétrica con timestamp y nonce | Integradores externos, o cuando querés firmar el cuerpo |

### Paso 1. Consumer y API Client

El API Client es la credencial de un `Consumer` (el sistema que llama). Todo por API; el secreto se muestra **una sola vez**.

```bash
CONSUMER_ID=$(curl -sS -X POST "$AS/v1/admin/tenants/$T/consumers" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"facturacion","description":"Servicio de facturación"}' | jq -r .id)

curl -sS -X POST "$AS/v1/admin/tenants/$T/api-clients" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d "{
    \"name\": \"facturacion-prod\",
    \"consumerId\": \"$CONSUMER_ID\",
    \"allowedAuthModes\": [\"client_credentials\", \"api_key\"],
    \"scopes\": [\"reports:read\"],
    \"audiences\": [\"https://api.example.com\"],
    \"rateLimitPerMinute\": 120,
    \"burst\": 20
  }"
```

Respuesta (201), recortada:

```json
{
  "client": {
    "id": "...",
    "clientId": "facturacion-prod",
    "allowedAuthModes": ["client_credentials", "api_key"],
    "scopes": ["reports:read"],
    "status": "active"
  },
  "credentials": {
    "secret": { "secret": "gcs1_...", "generation": 1, "hint": "...." },
    "apiKey": {
      "key": "gdn_live_<kid>_<secreto>_<check>",
      "kid": "<kid>",
      "hint": "....",
      "generation": 1
    }
  }
}
```

Guardá `credentials.secret.secret` (para `client_credentials`) y `credentials.apiKey.key` (para GRS-1). Sin `audiences`, el token se emite para `<ISSUER_URL>/v1/client`. Con `allowedIps` (CIDR, hasta 50) podés restringir desde dónde se usa. Rotación, regeneración con período de gracia y revocación: [API de administración](./04b-api-administracion.md).

### Paso 2. `client_credentials` con `@josepanz/guardian-client`

```bash
pnpm add @josepanz/guardian-client
```

```ts
import { clientCredentials, createClient } from "@josepanz/guardian-client";

const issuer = process.env.GUARDIAN_ISSUER ?? "https://auth.example.com";

const api = createClient({
  baseUrl: "https://api.example.com",
  auth: clientCredentials({
    tokenUrl: `${issuer}/oauth2/token`,
    clientId: process.env.GUARDIAN_CLIENT_ID ?? "",
    clientSecret: process.env.GUARDIAN_CLIENT_SECRET ?? "",
    scope: "reports:read",
    audience: "https://api.example.com",
  }),
});

export async function leerReporte(): Promise<unknown> {
  const res = await api.request("/reports");
  if (!res.ok) throw new Error(`HTTP_${String(res.status)}`);
  return res.json();
}
```

La estrategia cachea el token, lo renueva 30 s antes de que venza y hace single-flight (una sola petición de token aunque haya muchas llamadas concurrentes). Ante un 401 con token cacheado, lo invalida y reintenta una vez. Reintenta solo métodos idempotentes ante errores de red y 429/502/503/504, con backoff y `Retry-After`.

La API es la de [11.2](#112-api-nestjs-protegida) o [11.3](#113-api-express): el cliente máquina llega con `principal.kind === "client"` y sus scopes.

### Paso 3. GRS-1 con la API key

La API key GAK-1 (`gdn_live_<kid>_<secreto>_<check>`) contiene el `kid` y un secreto del que ambos lados derivan la clave HMAC de GRS-1 (el secreto nunca viaja en las requests). Probar contra el endpoint que devuelve cómo ve guardian al cliente, `GET /v1/client/whoami` (modo `signed` requiere habilitarlo en `allowedAuthModes`):

```bash
curl -sS -X PATCH "$AS/v1/admin/tenants/$T/api-clients/$CLIENT_ID" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"allowedAuthModes":["client_credentials","api_key","signed"]}'
```

```ts
import { apiKeySigningKey, parseApiKey } from "@josepanz/guardian-core";
import { createClient, grs1 } from "@josepanz/guardian-client";

const apiKey = process.env.GUARDIAN_API_KEY ?? "";
const { kid, secret } = parseApiKey(apiKey);

const firmado = createClient({
  baseUrl: process.env.GUARDIAN_ISSUER ?? "https://auth.example.com",
  auth: grs1({ kid, key: { alg: "hmac", key: apiKeySigningKey(secret) } }),
});

export async function quienSoy(): Promise<unknown> {
  const res = await firmado.request("/v1/client/whoami");
  return res.json();
}
```

Resultado esperado: `{"clientId":"facturacion-prod","tenantId":"...","mode":"signed","scopes":["reports:read"],"profile":null}`. Cada intento firma con un nonce nuevo; un nonce repetido o un `ts` fuera del skew (`GRS_SKEW_SECONDS`, 300 por defecto) da 401. Para firmar con una clave asimétrica (ES256, Ed25519 o ML-DSA-65) registrá la clave **pública** en el alta (`publicJwk`) y usá `key: { alg: "ed25519", privateKey }`; el caso [11.7](#117-perfil-post-cuántico-híbrido) lo hace con ML-DSA-65.

Una API propia (no el auth-server) acepta GRS-1 con `grsCredential` de `guardian-express` o `guardian-nestjs`; ver [Librerías Node](./09-librerias-node.md).

### Comprobar

```bash
curl -sS -u "facturacion-prod:$CLIENT_SECRET" -d grant_type=client_credentials \
  -d audience=https://api.example.com "$AS/oauth2/token"
# {"access_token":"eyJ...","token_type":"Bearer","expires_in":600,"scope":"reports:read"}
```

Un `client_id` o un secreto equivocados dan el mismo 401 genérico (con el mismo tiempo de respuesta: no se puede enumerar clientes). Equivalente en Java (microservicio Spring Boot que consume y expone M2M): [`#m2m-java`](./08-librerias-java.md#m2m-java).

## 11.5 Federación con un IdP externo

**Objetivo:** que los usuarios de tu IdP OIDC entren a tus aplicaciones por guardian. guardian orquesta el login contra el IdP, aprovisiona al usuario (JIT con reglas) y emite sus propios tokens.

```mermaid
sequenceDiagram
  autonumber
  participant U as Usuario
  participant LUI as login-ui
  participant AS as auth-server
  participant IDP as Tu IdP
  U->>LUI: Elige "Entrar con tu IdP"
  LUI->>AS: POST /v1/interactions/:id/federate {sourceId}
  AS-->>LUI: redirectUrl con state, nonce y PKCE S256
  LUI-->>U: Redirige al IdP
  U->>IDP: Se autentica
  IDP-->>U: 302 a /v1/federation/callback?code&state
  U->>AS: GET /v1/federation/callback
  AS->>IDP: Canjea el código (token endpoint, con code_verifier)
  IDP-->>AS: id_token
  AS->>AS: Valida iss, aud, exp, nonce y firma (JWKS del IdP), aplica JIT y política MFA
  AS-->>U: 302 a login-ui o a la app con sesión SSO
```

### Paso 1. En tu IdP

Registrá a guardian como cliente OIDC confidencial con:

- Redirect URI: `https://auth.example.com/v1/federation/callback` (el `ISSUER_URL` de guardian más `/v1/federation/callback`).
- Scopes `openid email profile`, PKCE S256 y la firma del `id_token` en `RS256`, `ES256` o `EdDSA`.

Anotá `clientId`, `client secret`, los endpoints de autorización, token y JWKS.

### Paso 2. Permitir el host en guardian

El token endpoint y la JWKS del IdP son llamadas de salida y deben estar en la allowlist: `OUTBOUND_ALLOWED_HOSTS=idp.example.org` (formato `host` o `host:puerto`, sin esquema). Ver [Configuración](./03-configuracion.md).

### Paso 3. Registrar la fuente y las reglas

```bash
SRC=$(curl -sS -X POST "$AS/v1/admin/tenants/$T/identity-sources" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{
    "kind": "oidc_federation",
    "name": "idp-corporativo",
    "secret": "client-secret-del-idp",
    "federatedMfaPolicy": "require_local_mfa",
    "config": {
      "issuer": "https://idp.example.org",
      "clientId": "guardian",
      "authorizationEndpoint": "https://idp.example.org/oauth2/authorize",
      "tokenEndpoint": "https://idp.example.org/oauth2/token",
      "jwksUri": "https://idp.example.org/.well-known/jwks.json",
      "tokenAuthMethod": "client_secret_basic",
      "jit": { "enabled": true, "defaultEffect": "deny" }
    }
  }' | jq -r .id)

curl -sS -X POST "$AS/v1/admin/tenants/$T/identity-sources/$SRC/rules" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"effect":"allow","field":"domain","operator":"equals","pattern":"example.org"}'
```

Todas las claves de `config` están explicadas en [Modos de integración, 10.3.3](./10-modos-de-integracion.md#1033-oidc_federation). Requiere step-up MFA del administrador (hasta 15 minutos desde su autenticación).

### Paso 4. Probar

1. Abrí una aplicación que use guardian (por ejemplo la SPA de [11.1](#111-spa-react-con-bff)). En login-ui debería aparecer el acceso a tu IdP.
2. Entrá con un usuario de `example.org`. Si es la primera vez, se crea el usuario (JIT) con membresía al tenant y **sin roles**: asignale uno por API (`PUT /v1/admin/tenants/$T/users/$USER_ID/roles/$ROLE_ID`, permiso `roles:assign`).
3. Con `require_local_mfa` (por defecto), guardian pide su propio segundo factor aunque el IdP ya lo haya hecho. Con `trust_idp_amr` confía en el `amr` del IdP.

Si falla, el navegador vuelve a login-ui con `error=federation_failed` (nunca se reenvía el error del IdP). El motivo exacto queda en el log (`FEDERATION_ISS`, `FEDERATION_AUD`, `FEDERATION_NONCE`, `FEDERATION_EXP`, `FEDERATION_NO_ID_TOKEN`, entre otros) y en la auditoría (`jit` con `JIT_RULE_DENIED` o `JIT_EMAIL_CONFLICT`). Ese último significa que ya existía un usuario con ese email que no está vinculado a esta fuente: guardian no vincula por coincidencia de email salvo que la fuente declare, de forma explícita y auditada, `linkByVerifiedEmail` ([04b, 6.0](./04b-api-administracion.md#60-plantillas-google-y-apple-sign-in-with-apple)). Con un dominio de Google Workspace restringido por `hd`, el motivo del log es `FEDERATION_HD`.

## 11.6 Captcha propio en un formulario

**Objetivo:** proteger un formulario público (contacto, registro, recuperación) con el captcha de guardian. El widget corre en un iframe aislado, resuelve el desafío (prueba de trabajo por defecto, y aritmética, acertijo o slider si el riesgo sube) y entrega un token de **un solo uso** que tu backend confirma con `siteverify`, compatible con Turnstile.

```mermaid
sequenceDiagram
  autonumber
  participant B as Navegador
  participant W as Widget (iframe)
  participant AS as auth-server
  participant F as Tu backend
  B->>W: Carga el formulario con el widget
  W->>AS: POST /captcha/v1/issue (sitekey, host)
  AS-->>W: Desafío
  W->>W: Resuelve el desafío
  W->>AS: POST /captcha/v1/solve y /captcha/v1/redeem
  AS-->>W: Token GCT-1
  B->>F: POST /contact con X-Captcha-Token
  F->>AS: POST /captcha/v1/siteverify (secret, response)
  AS-->>F: success true
  F-->>B: 202
```

### Paso 1. Crear el sitio

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/captcha-sites" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"formulario-contacto","allowedHosts":["app.example.com"]}'
```

Permiso `captcha:create`. La respuesta trae `siteKey` (pública, `gck_...`) y `secret` (`gcs....`, **una sola vez**). `allowedHosts` limita en qué páginas puede mostrarse el widget (y arma el `frame-ancestors` del iframe, nunca `*`). La escalera de dificultad, los acertijos y el modo gateway (Turnstile, hCaptcha, reCAPTCHA con failover al motor local) se configuran en `config`; los detalles están en [API de administración](./04b-api-administracion.md). Para cambiarlos sin `PATCH` a mano, usá la pantalla "Configurar" del sitio en la consola ([6. Pantallas](./06-pantallas.md)): edita por secciones, conserva las respuestas de las adivinanzas (que nunca se muestran) y exige un motivo auditado.

### Paso 2. El formulario (React)

```bash
pnpm add @josepanz/guardian-captcha-widget react react-dom
```

```tsx
import { useState } from "react";
import { GuardianCaptcha } from "@josepanz/guardian-captcha-widget/react";

export function ContactForm(): React.ReactNode {
  const [token, setToken] = useState<string | undefined>();

  const send = async (): Promise<void> => {
    if (token === undefined) return;
    await fetch("/contact", {
      method: "POST",
      headers: { "content-type": "application/json", "x-captcha-token": token },
      body: JSON.stringify({ message: "Hola" }),
    });
    setToken(undefined); // el token es de un solo uso: el widget emite otro al renovarse
  };

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        void send();
      }}
    >
      <GuardianCaptcha
        sitekey="gck_XXXXXXXXXXXXXXXXXXXX"
        baseUrl="https://auth.example.com"
        action="contact"
        locale="es"
        onToken={setToken}
        onExpired={() => {
          setToken(undefined);
        }}
      />
      <button type="submit" disabled={token === undefined}>
        Enviar
      </button>
    </form>
  );
}
```

Sin React, el web component hace lo mismo y agrega un `<input type="hidden" name="guardian-captcha-response">` al formulario:

```html
<script src="https://auth.example.com/captcha/v1/api.js"></script>
<guardian-captcha
  sitekey="gck_XXXXXXXXXXXXXXXXXXXX"
  base-url="https://auth.example.com"
  action="contact"
></guardian-captcha>
```

El tema (`theme`, `primary`, `radius`) y el modo headless para una UI propia están en [Theming](./07-theming.md) y en [Librerías Node](./09-librerias-node.md).

### Paso 3. El backend (Express)

```ts
import express from "express";
import { captcha } from "@josepanz/guardian-express/captcha";

const issuer = process.env.GUARDIAN_ISSUER ?? "https://auth.example.com";

const app = express();
app.use(express.json());

app.post(
  "/contact",
  captcha({
    siteverifyUrl: `${issuer}/captcha/v1/siteverify`,
    secret: process.env.CAPTCHA_SECRET ?? "",
  }),
  (_req, res) => {
    res.status(202).end();
  },
);

app.listen(Number(process.env.PORT ?? 4300));
```

El middleware lee `X-Captcha-Token`, llama a `siteverify` y **falla cerrado**: sin token, sin secreta, rechazo o auth-server caído no pasan (401 o 503). Montalo después de tus controles de CSRF y Origin para no gastar un token de un solo uso con una request inválida. En NestJS: `GuardianCaptchaModule.forRoot({ siteverifyUrl, secret })` y `@RequireCaptcha()` desde `@josepanz/guardian-nestjs/captcha`.

### Comprobar

```bash
curl -sS -X POST "$AS/captcha/v1/siteverify" \
  -d "secret=$CAPTCHA_SECRET" -d "response=$TOKEN"
# {"success":true,"challenge_ts":"2026-12-13T10:00:00.000Z","hostname":"app.example.com","error-codes":[],"action":"contact","cdata":"","metadata":{"kind":"pow","level":0}}

# El mismo token por segunda vez:
# {"success":false,"error-codes":["timeout-or-duplicate"]}
```

Otros códigos: `missing-input-secret`, `invalid-input-secret`, `missing-input-response`, `invalid-input-response` e `internal-error`. Los endpoints `issue`, `solve`, `redeem` y `siteverify` tienen límite de frecuencia propio.

## 11.7 Perfil post-cuántico híbrido

**Objetivo:** proteger datos y firmas de larga vida contra un atacante que guarda hoy lo que descifrará mañana ("harvest now, decrypt later"), sin renunciar a lo clásico.

### Qué existe y qué no

Los perfiles están en el registro de `@josepanz/guardian-core` (`PQ_PROFILES`) y en [`spec/PQ-PROFILES.md`](../../spec/PQ-PROFILES.md):

| Perfil                  | Firma de tokens                | KEM (sobres GHE-1) | Notas                                |
| ----------------------- | ------------------------------ | ------------------ | ------------------------------------ |
| `classic` (por defecto) | `ES256`                        | ninguno            |                                      |
| `hybrid`                | `ES256` y `ML-DSA-65` a la vez | `xwing`            | Recomendado para datos de larga vida |
| `pq`                    | `ML-DSA-65`                    | `mlkem1024`        |                                      |

Lo simétrico (AES-256, HMAC-SHA256, HKDF) no cambia: ya resiste a un atacante cuántico.

**Lo que el auth-server expone hoy:** el servidor firma sus access e ID tokens según el **perfil** del cliente o del tenant (`tokenProfile`, por defecto `classic` con `SIGNING_ALG`): con `hybrid` emite ES256 con la firma ML-DSA-65 en el header `pqs`, y con `pq` un JWS `ML-DSA-65`; las claves PQ van en GKB-1 y la JWKS las publica como `AKP`. Cómo se configura está en [5.18](05-flujos.md#518-perfiles-de-firma-de-tokens-classic-hybrid-y-pq) y [04b](04b-api-administracion.md); cómo se verifica en tu API, con `profile: "hybrid"` en `jwtCredential` o `guardian.profile` en Spring ([9.3.7](09-librerias-node.md#937-jwt-jwks-y-verificación-de-access-tokens), [8](08-librerias-java.md)). ML-DSA-65 también sirve como clave pública de un API Client en modo `signed` (esquema `GRS1-MLDSA65`). El resto del perfil híbrido (JWS con dos firmas, sobres con X-Wing) se usa con el core en tus propias aplicaciones, que es lo que muestra este caso. Las librerías Node 22.16 o anteriores usan el backend de software; en Node 24.7 o posterior `detectNativePq()` informa si `node:crypto` tiene ML-KEM y ML-DSA (los bytes son los mismos en ambos casos).

### Paso 1. Política y perfil por tenant y cliente

```ts
import { resolveProfile, validatePolicy } from "@josepanz/guardian-core";

// Se valida al cargarla (fallo cerrado): un perfil desconocido no llega al primer uso.
const policy = validatePolicy({
  default: "classic",
  tenants: { acme: "hybrid" },
  clients: { acme: { portal: "pq" } },
});

export const perfil = resolveProfile(policy, { tenant: "acme", client: "billing" }); // "hybrid"
```

La resolución es `clients[tenant][client] ?? tenants[tenant] ?? default ?? classic`.

### Paso 2. Firma híbrida (JWS con ES256 y ML-DSA-65)

```ts
import { generateKeyPairSync } from "node:crypto";
import {
  b64uDecode,
  mldsa65GenerateSeed,
  mldsa65KeyPairFromSeed,
  signJwsJson,
  verifyJws,
} from "@josepanz/guardian-core";

const es = generateKeyPairSync("ec", { namedCurve: "P-256" });
const pqSeed = mldsa65GenerateSeed();
const esJwk = es.publicKey.export({ format: "jwk" });
if (esJwk.x === undefined || esJwk.y === undefined) throw new Error("JWK sin coordenadas");
const x = b64uDecode(esJwk.x);
const y = b64uDecode(esJwk.y);
const pqPublic = mldsa65KeyPairFromSeed(pqSeed).publicKey;

const payload = new TextEncoder().encode(JSON.stringify({ sub: "u-123", exp: 1893456000 }));

// Dos firmas sobre el mismo payload: ES256 primero y después ML-DSA-65.
const token = signJwsJson(
  payload,
  "at+jwt",
  { kid: "es-1", privateKey: es.privateKey },
  { kid: "pq-1", seed: pqSeed },
);

// El verificador exige el perfil de SU política, no el que diga el token.
const verificado = verifyJws({
  token,
  profile: "hybrid",
  keys: (kid) => {
    if (kid === "es-1") return { alg: "ES256", x, y };
    if (kid === "pq-1") return { alg: "ML-DSA-65", publicKey: pqPublic };
    return undefined;
  },
});

export const algoritmos = verificado.algorithms; // ["ES256", "ML-DSA-65"]
```

Quitar la firma PQ de un token `hybrid` y verificarlo con perfil `hybrid` falla (`PQ_SIGNATURE_MISSING`); verificarlo con perfil `classic` pasa, por diseño: por eso la **política del verificador** decide, nunca el emisor. Para clientes que solo aceptan JWS compacto existe `signJwsCompactPqs` (ES256 con la firma ML-DSA-65 en el header `pqs`; el header crece unos 4,4 KB, verificá el límite de headers de tu proxy).

### Paso 3. Cifrado híbrido de un secreto (GHE-1 con X-Wing)

```ts
import { gheGenerateKeyPair, gheOpen, gheSeal } from "@josepanz/guardian-core";

const destinatario = gheGenerateKeyPair("xwing");

const sobre = gheSeal({
  kemId: "xwing",
  recipientPublicKey: destinatario.publicKey,
  plaintext: new TextEncoder().encode("dato de larga vida"),
  context: "archivo.v1",
  profile: "hybrid", // con "classic" lanza PROFILE_FORBIDS: no ofrece KEM
});

export const abierto = gheOpen({
  envelope: sobre,
  recipientPrivateKey: destinatario.privateKey,
  context: "archivo.v1",
  profile: "hybrid",
}).toString("utf8");
```

La semilla privada (`destinatario.privateKey`) va a tu gestor de secretos y se borra de memoria con `wipe` al terminar.

### Paso 4. ML-DSA-65 contra el auth-server (modo `signed`)

Un servicio puede autenticarse con una clave **post-cuántica**. La clave pública se registra en el API Client y la privada (semilla de 32 bytes) nunca sale del servicio.

```ts
import { akpJwkFromSeed, mldsa65GenerateSeed } from "@josepanz/guardian-core";

const seed = mldsa65GenerateSeed(); // guardala en tu gestor de secretos
export const publicJwk = akpJwkFromSeed(seed, "svc-1", false); // sin "priv"
console.log(JSON.stringify(publicJwk));
```

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/api-clients" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d "{
    \"name\": \"servicio-pq\",
    \"consumerId\": \"$CONSUMER_ID\",
    \"allowedAuthModes\": [\"signed\"],
    \"scopes\": [\"reports:read\"],
    \"publicJwk\": $PUBLIC_JWK
  }"
# credentials.publicKey = { "kid": "<kid>", "alg": "ML-DSA-65" }
```

```ts
import { mldsa65GenerateSeed } from "@josepanz/guardian-core";
import { createClient, grs1 } from "@josepanz/guardian-client";

// En producción la semilla sale de tu gestor de secretos (la misma de la que salió la clave pública).
const seed = mldsa65GenerateSeed();

const cliente = createClient({
  baseUrl: process.env.GUARDIAN_ISSUER ?? "https://auth.example.com",
  auth: grs1({ kid: process.env.GUARDIAN_KID ?? "", key: { alg: "mldsa65", seed } }),
});

export async function quienSoy(): Promise<unknown> {
  const res = await cliente.request("/v1/client/whoami");
  return res.json(); // { clientId, mode: "signed", scopes, ... }
}
```

El `Authorization` lleva el esquema `GRS1-MLDSA65` y la firma pesa unos 3,3 KB.

### Comprobar

- `verifyJws` con `profile: "hybrid"` devuelve los dos algoritmos; con un token al que le sacaste la firma ML-DSA, lanza.
- `gheOpen` con otro `context` o con la semilla de otro destinatario lanza (el contexto está autenticado).
- La llamada a `/v1/client/whoami` con ML-DSA-65 devuelve 200 con `mode: "signed"`; con un `ts` fuera de skew o un nonce repetido, 401.

Para migrar de `classic` a `hybrid`, el orden seguro es: primero que todos los verificadores acepten `hybrid` (política), después que los emisores empiecen a firmar con dos algoritmos, y recién entonces endurecer a `hybrid` obligatorio. Más contexto en [Modos de integración, modo 4](./10-modos-de-integracion.md#105-modo-4-solo-librerías-sin-auth-server).

## 11.8 Validar el email en el alta de usuarios de mi sistema

**Objetivo:** mi sistema (una API que da de alta usuarios) acepta solo emails de los dominios de la empresa más un par de excepciones, y guardian decide con un **ruleset de email** que administra el equipo de seguridad: sin redesplegar nada, con prueba previa, kill switch y auditoría.

```mermaid
sequenceDiagram
  autonumber
  participant U as Usuario
  participant S as Mi sistema (API de altas)
  participant G as guardian (/v1/email-rules/evaluate)
  participant A as Administrador (consola)
  A->>G: crea el ruleset alta-usuarios, reglas, prueba y activa
  U->>S: POST /usuarios { email }
  S->>G: evaluate(alta-usuarios, email) (M2M, scope email-rules:evaluate)
  G-->>S: { decision, reason, version }
  alt allow
    S-->>U: 201
  else deny
    S-->>U: 422 email_not_allowed (genérico)
  end
```

### Paso 1. Permisos y el cliente M2M

El administrador necesita `email-rules:read` y `email-rules:write` (el rol `admin` ya trae `email-rules:*`). Mi sistema necesita un API Client con el scope `email-rules:evaluate` ([4b, sección 7](04b-api-administracion.md)):

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/api-clients" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"svc-altas","consumerId":"<id del consumer>","allowedAuthModes":["basic"],"scopes":["email-rules:evaluate"]}'
# guardá el secreto: se muestra una sola vez
```

### Paso 2. El ruleset y las reglas

```bash
# allowlist: lo que no coincide con ninguna regla se niega
curl -sS -X POST "$AS/v1/admin/tenants/$T/email-rulesets" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"code":"alta-usuarios","name":"Alta de usuarios","mode":"allowlist"}'

# 1) los dominios de la empresa (incluye subdominios)
curl -sS -X POST "$AS/v1/admin/tenants/$T/email-rulesets/alta-usuarios/rules" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"target":"domain","operator":"equals","pattern":"example.com","matchSubdomains":true,"effect":"allow","priority":100}'

# 2) una excepción puntual: un consultor externo, solo hasta fin de año
curl -sS -X POST "$AS/v1/admin/tenants/$T/email-rulesets/alta-usuarios/rules" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"target":"email","operator":"equals","pattern":"consultor@example.org","effect":"allow","validUntil":"2027-01-01T00:00:00Z"}'

# 3) un bloqueo que gana sobre todo (prioridad menor = se evalúa antes)
curl -sS -X POST "$AS/v1/admin/tenants/$T/email-rulesets/alta-usuarios/rules" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"target":"email","operator":"glob","pattern":"no-reply@*","effect":"deny","priority":10}'
```

Lo mismo se hace en la pantalla **Reglas de email** de la consola ([6](06-pantallas.md#reglas-de-email--admin-email-rules)), o por CSV (`rules/import`, primero con `dryRun`).

### Paso 3. Probar antes de publicar

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/email-rulesets/alta-usuarios/test" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"email":"Ana@Mail.Example.COM"}'
# {"decision":"allow","reason":"rule","ruleId":"...","normalizedEmail":"Ana@mail.example.com","trace":[...]}
```

La traza muestra regla por regla por qué se decidió así. Con `draftRule` probás una regla nueva **sin guardarla**.

### Paso 4. Mi sistema (NestJS, con el cliente de Node)

```ts
import { Body, Controller, Module, Post } from "@nestjs/common";
import { basic, createEmailRulesClient } from "@josepanz/guardian-client";
import { CheckEmail, EmailRulesModule } from "@josepanz/guardian-nestjs";

const emailRules = createEmailRulesClient({
  connection: {
    baseUrl: "https://auth.example.com",
    auth: basic(process.env.GUARDIAN_CLIENT_ID ?? "", process.env.GUARDIAN_CLIENT_SECRET ?? ""),
  },
  mode: "shadow", // semana 1: observar
  failMode: "closed",
});

@Controller("usuarios")
class UsuariosController {
  @Post()
  @CheckEmail({ ruleset: "alta-usuarios" })
  alta(@Body() body: { email: string; nombre: string }) {
    return { ok: true, email: body.email };
  }
}

@Module({
  imports: [EmailRulesModule.forRoot({ client: emailRules })],
  controllers: [UsuariosController],
})
export class AppModule {}
```

En Java con Spring Boot es una propiedad (`guardian.email-rules.*`) y `emailRules.assertAllowed("alta-usuarios", email)` ([08, reglas de email en Java](08-librerias-java.md#reglas-de-email-en-java)).

### Paso 5. Salir a producción sin sorpresas

1. **`mode: "shadow"`**: mi sistema consulta y registra la decisión, pero **nunca bloquea**. Compará los logs con lo que aceptaba antes (el log no incluye emails).
2. Cuando las decisiones cierran, pasá a **`mode: "enforce"`**. `failMode: "closed"` bloquea si guardian no responde y no hay caché; usá `open` solo si preferís disponibilidad a control.
3. Para cambiar el ruleset a `denylist` conservando el resultado: `PATCH .../email-rulesets/alta-usuarios` con `{"mode":"denylist","invertEffects":true}` (agrega un catch-all).
4. **Kill switch**: `PATCH .../email-rulesets/alta-usuarios` con `{"status":"suspended"}` hace que guardian responda `allow` con `ruleset-suspended` a las consultas nuevas; lo que mi sistema ya tiene cacheado dura, como mucho, su TTL (60 s un deny). Reactivar es `{"status":"active"}`.

### Comprobar

- `curl` a `/v1/email-rules/evaluate` con el cliente de mi sistema: `ana@example.com` da `allow` (`reason: "rule"`); `x@gmail.example` da `deny` (`reason: "default"`); `no-reply@example.com` da `deny` por la regla de prioridad 10; `no-es-un-email` da `deny` (`malformed`).
- Con un API Client **sin** el scope: 403. Con un ruleset de otro tenant o inexistente: 404.
- Cada cambio queda en **Auditoría** (`Regla de email cambiada`, `Reglas de email importadas`) y en la auditoría de datos.

## 11.9 Proteger el alta pública de guardian con reglas propias

**Objetivo:** el auto-registro de un tenant (`POST /v1/tenants/:slug/register`) y el alta de usuarios por la API de administración solo aceptan emails de los dominios de la empresa y **sin alias** (`ana+promo@...`), con las mismas reglas que ya administra el equipo de seguridad y sin escribir código en ningún sistema: guardian usa el evaluador **internamente** (sin HTTP ni API Client).

```mermaid
sequenceDiagram
  autonumber
  participant U as Persona
  participant G as guardian (register)
  participant R as Ruleset altas-publicas
  participant A as Auditoría
  U->>G: POST /v1/tenants/demo/register { email, password }
  G->>R: evaluar (política de alias + reglas)
  alt permitido
    G-->>U: 202 {} (y el email de verificación)
  else no permitido (enforce)
    G->>A: EMAIL_RULES_FLOW_BLOCKED (emailHash, sin el email)
    G-->>U: 202 vacío (idéntico, no se crea ni se envía nada)
  end
```

### Paso 1. El ruleset, con la política de alias en `deny`

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/email-rulesets" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"code":"altas-publicas","name":"Altas públicas","mode":"allowlist","aliasPolicy":"deny"}'
curl -sS -X POST "$AS/v1/admin/tenants/$T/email-rulesets/altas-publicas/rules" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"target":"domain","operator":"equals","pattern":"example.com","matchSubdomains":true,"effect":"allow","reason":"Dominios de la empresa"}'
```

Con `aliasPolicy: "deny"`, `ana+promo@example.com` se rechaza (`alias-not-allowed`) aunque el dominio esté permitido; y como las reglas de email se comparan también contra la forma canónica, un `deny` sobre `spam@example.com` bloquea también `spam+1@example.com`. Probalo en la consola o con `.../email-rulesets/altas-publicas/test`.

### Paso 2. Aplicarlo en los flujos propios, primero en `shadow`

```bash
curl -sS -X PUT "$AS/v1/admin/tenants/$T/email-rules-flows" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"register":{"ruleset":"altas-publicas","mode":"shadow"},"adminCreate":{"ruleset":"altas-publicas","mode":"shadow"}}'
```

En `shadow` todo sigue pasando, pero cada email que las reglas habrían rechazado deja un evento **`Email que las reglas habrían rechazado`** (`EMAIL_RULES_FLOW_SHADOW`) con el `flow`, el ruleset, `matchedBy` y `emailHash` (nunca el email). Revisá la auditoría una semana.

### Paso 3. Pasar a `enforce`

```bash
curl -sS -X PUT "$AS/v1/admin/tenants/$T/email-rules-flows" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"register":{"ruleset":"altas-publicas","mode":"enforce"},"adminCreate":{"ruleset":"altas-publicas","mode":"enforce"}}'
```

### Comprobar

- Registro con `ana@example.com`: `202 {}` y llega el email de verificación. Con `x@gmail.example` o `ana+promo@example.com`: **la misma respuesta `202 {}`**, sin cuenta ni email (no se puede usar el registro para probar qué emails existen ni qué reglas hay).
- `POST /v1/admin/tenants/$T/users` con un email no permitido: `422` con `code: "EMAIL_NOT_ALLOWED"` y `reasons: []`.
- Auditoría: `EMAIL_RULES_FLOW_BLOCKED` por cada rechazo, con `emailHash` y sin el email en claro.
- Si borrás o renombrás el ruleset estando en `enforce`, el alta se **rechaza** (fallo cerrado) y queda el log de error y `EMAIL_RULES_FLOW_CONFIG_ERROR`: corregí la configuración o pasá el flujo a `off`.
- **Kill switch**: suspender el ruleset (`{"status":"suspended"}`) deja pasar todo sin tocar la configuración de los flujos.

Detalle del contrato en [4b, 21.1](04b-api-administracion.md#211-reglas-de-email-en-los-flujos-propios-de-guardian-por-tenant). Las invitaciones por email no existen en guardian (no hay flujo `invite`) y el aprovisionamiento JIT ya tiene sus reglas por fuente de identidad.

## 11.10 App de servicios con API, backoffice y móvil

**Objetivo:** una app de servicios (nombres genéricos) con tres piezas: una **API backend** (`https://api.example.com`), un **backoffice** web para el personal (`https://backoffice.example.org`, sesión BFF) y una **app móvil** para los clientes (PKCE, enlaces de app en `https://app.example.com`). Los permisos de la API (`orders:*`) son **de la app**, no de guardian: se definen en un catálogo, se asignan a roles y el access token los lleva solo cuando se pide **ese** recurso. Referencia: [04b, sección 22](04b-api-administracion.md#22-recursos-apis-y-permisos-de-aplicación-por-tenant-oleada-18b), [04a](04a-api-publica.md#recursos-y-el-claim-permissions) y [5.19](05-flujos.md#519-permisos-por-recurso-en-el-token).

```mermaid
flowchart LR
  M[App movil clientes] -->|PKCE resource orders| AS[auth-server]
  B[Backoffice personal BFF] -->|code y cookies resource orders| AS
  AS -->|aud y permissions del recurso| API[API https://api.example.com]
  M -->|Bearer| API
  B -->|Bearer desde el BFF| API
```

### Paso 1. Registrar la API con su catálogo

En la consola: **Recursos (APIs)** → _Nuevo recurso_; o por API (necesita `resources:create` y no pide step-up para crear):

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/resources" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"identifier":"https://api.example.com","name":"Orders API","permissions":[
        {"key":"orders:read","description":{"es":"Ver pedidos","en":"View orders","pt":"Ver pedidos"}},
        {"key":"orders:create"},{"key":"orders:cancel"},{"key":"orders:items:read"},{"key":"reports:read"}]}'
# 201 {"id":"<RESOURCE>","identifier":"https://api.example.com","status":"active","permissionsCount":5, ...}
```

### Paso 2. Roles y asignación

Dos roles del tenant: `customer` (clientes de la app móvil) y `operator` (personal del backoffice). El PUT **reemplaza** lo que el rol tiene de este recurso y pide MFA reciente:

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/roles" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" -d '{"name":"customer"}'   # 201 {"id":"<CUSTOMER>"}
curl -sS -X POST "$AS/v1/admin/tenants/$T/roles" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" -d '{"name":"operator"}'   # 201 {"id":"<OPERATOR>"}

curl -sS -X PUT "$AS/v1/admin/tenants/$T/resources/$RESOURCE/roles/$CUSTOMER/permissions" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"permissions":["orders:read","orders:create","orders:cancel"]}'
curl -sS -X PUT "$AS/v1/admin/tenants/$T/resources/$RESOURCE/roles/$OPERATOR/permissions" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"permissions":["orders:read","orders:items:read","reports:read"]}'

# asignar el rol a una persona (ya existía)
curl -sS -X PUT "$AS/v1/admin/tenants/$T/users/$USER/roles/$CUSTOMER" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" -d '{}'
```

### Paso 3. Un cliente OAuth por superficie, con su allowlist

Cada cliente declara **a qué recursos puede pedir token** (`audiences`) y **qué permisos puede pedir** (`scopes`, solo para acotarlos; sin pedir `scope` del catálogo recibe todos los que su usuario tenga):

```bash
# App móvil: pública, PKCE, enlaces de app
curl -sS -X POST "$AS/v1/admin/tenants/$T/clients" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" -d '{
  "name":"Mobile app","type":"public","grantTypes":["authorization_code","refresh_token"],
  "redirectUris":["https://app.example.com/callback"],
  "scopes":["openid","orders:read","orders:create","orders:cancel"],
  "audiences":["https://api.example.com"]}'

# Backoffice: sesión BFF (cookies HttpOnly), MFA obligatorio solo para este cliente
curl -sS -X POST "$AS/v1/admin/tenants/$T/clients" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" -d '{
  "name":"Backoffice","type":"public","cookieSession":true,"grantTypes":["authorization_code","refresh_token"],
  "redirectUris":["https://backoffice.example.org/v1/bff/callback"],
  "scopes":["openid","orders:read","orders:items:read","reports:read"],
  "audiences":["https://api.example.com"],
  "mfa":{"mode":"required"}}'
```

En la consola, el alta del cliente muestra los recursos registrados como casillas (**Recursos a los que puede pedir token**): lo marcado se suma a `audiences`.

### Paso 4. Pedir el token para el recurso

La app móvil agrega `resource` en `/oauth2/authorize` (el canje en `/oauth2/token` no repite nada más):

```text
GET /oauth2/authorize?response_type=code&client_id=<MOBILE>&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback
    &scope=openid%20orders%3Aread%20orders%3Acreate&resource=https%3A%2F%2Fapi.example.com
    &code_challenge=<S256>&code_challenge_method=S256&state=<STATE>
```

El access token decodificado (una clienta con el rol `customer`; `aud` incluye el issuer solo porque se pidió `openid`):

```json
{
  "iss": "https://auth.example.com",
  "sub": "usr_EXAMPLE",
  "aud": ["https://api.example.com", "https://auth.example.com"],
  "client_id": "<MOBILE>",
  "scope": "openid orders:read orders:create",
  "permissions": ["orders:create", "orders:read"]
}
```

Fijate que `orders:cancel` **no** está: el cliente pidió `scope=... orders:read orders:create`, y el claim se acota a lo pedido. Un `operator` entrando por el backoffice recibe `["orders:items:read","orders:read","reports:read"]` (lo que su rol tiene, acotado a lo que el backoffice pidió). Un `resource` que el cliente no tiene en `audiences` responde `invalid_target`.

### Paso 5. La API valida `aud` y `permissions`

Con la librería Express (otros frameworks: [9.5](09-librerias-node.md#permisos-de-recurso-requireresourcepermissions) y [8](08-librerias-java.md)):

```ts
import express from "express";
import { createGuardian, currentPrincipal, jwtCredential } from "@josepanz/guardian-express";

const issuer = "https://auth.example.com";
const audience = "https://api.example.com";

const guardian = createGuardian({
  credentials: [jwtCredential({ jwksUri: `${issuer}/.well-known/jwks.json`, issuer, audience })],
});

const app = express();
app.use(express.json());

app.get("/orders", guardian.requireResourcePermissions(audience, "orders:read"), (req, res) => {
  res.json({ subject: currentPrincipal(req).subject, orders: [] });
});

app.post("/orders", guardian.requireResourcePermissions(audience, "orders:create"), (_req, res) => {
  res.status(201).json({ ok: true });
});

app.get("/reports", guardian.requireResourcePermissions(audience, "reports:read"), (_req, res) => {
  res.json({ rows: [] });
});
```

### Paso 5b. Sin librerías de guardian (cualquier backend)

Con proyectos completos y verificados en CI para Node, Java, Go, Python, .NET y Dart (más la guía de Flutter), ver [10.8](./10-modos-de-integracion.md#108-validar-tokens-sin-las-librerías-de-guardian). Lo que sigue es la lista de comprobaciones y la versión mínima en Node.

Es OIDC estándar: alcanza con un verificador JWT del lenguaje. Las comprobaciones, en este orden y todas obligatorias (fallar cualquiera es 401, y 403 si solo falta el permiso):

```text
1. Descargá y cacheá la JWKS de https://auth.example.com/.well-known/jwks.json (respetá Cache-Control).
2. Verificá la firma con la clave cuyo kid está en el header. El header typ debe ser at+jwt.
3. alg debe ser ES256 (o el perfil que uses). Nunca aceptes alg none ni el alg que diga el token si no lo esperás.
4. iss == https://auth.example.com
5. aud contiene exactamente https://api.example.com
6. exp en el futuro y nbf en el pasado (con una tolerancia de reloj corta, por ejemplo 30 s)
7. permissions es un arreglo y contiene el permiso de la ruta
   (un permiso con comodín final, como orders:*, cubre los que empiezan con orders:)
```

Con solo la biblioteca estándar de Node (sin dependencias; ES256 con `node:crypto`, para clave EC P-256):

```ts
import { createPublicKey, verify, type JsonWebKey } from "node:crypto";

const ISSUER = "https://auth.example.com";
const AUDIENCE = "https://api.example.com";

interface Jwks {
  keys: (JsonWebKey & { kid?: string })[];
}

const b64 = (s: string): Buffer => Buffer.from(s, "base64url");

/** Cubre `required` con `granted`: igualdad, o comodín final por prefijo (orders:* cubre orders:read). */
function covers(granted: string, required: string): boolean {
  return (
    granted === required || (granted.endsWith(":*") && required.startsWith(granted.slice(0, -1)))
  );
}

export async function authorize(token: string, required: string): Promise<boolean> {
  const [h, p, s] = token.split(".");
  if (h === undefined || p === undefined || s === undefined) return false;
  const header = JSON.parse(b64(h).toString("utf8")) as {
    alg?: string;
    kid?: string;
    typ?: string;
  };
  if (header.alg !== "ES256" || header.typ !== "at+jwt") return false;

  const jwks = (await (await fetch(`${ISSUER}/.well-known/jwks.json`)).json()) as Jwks;
  const jwk = jwks.keys.find((k) => k.kid === header.kid);
  if (jwk === undefined) return false;
  const key = createPublicKey({ key: jwk, format: "jwk" });
  const signed = Buffer.from(`${h}.${p}`);
  if (!verify("sha256", signed, { key, dsaEncoding: "ieee-p1363" }, b64(s))) return false;

  const claims = JSON.parse(b64(p).toString("utf8")) as {
    iss?: string;
    aud?: string | string[];
    exp?: number;
    nbf?: number;
    permissions?: unknown;
  };
  const now = Math.floor(Date.now() / 1000);
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (claims.iss !== ISSUER || !aud.includes(AUDIENCE)) return false;
  if (typeof claims.exp !== "number" || claims.exp + 30 < now) return false;
  if (typeof claims.nbf === "number" && claims.nbf - 30 > now) return false;
  const granted = Array.isArray(claims.permissions) ? claims.permissions : [];
  return granted.some((g) => typeof g === "string" && covers(g, required));
}
```

En un servicio real cacheá la JWKS (y volvé a pedirla si aparece un `kid` desconocido, por la rotación de claves) en lugar de pedirla en cada request. Un token con perfil `hybrid` o `pq` ([04a](04a-api-publica.md#perfil-de-firma-de-los-tokens)) necesita un verificador que conozca ML-DSA-65: con las librerías de guardian lo tenés resuelto.

En Java con Spring Security estándar (resource server de Spring), `aud` y `permissions` se validan con un `OAuth2TokenValidator` y un convertidor que mapea el claim a authorities `PERM_*`; con el starter de guardian es `@PreAuthorize("@guardianAuthz.hasResourcePermission('orders:read')")` ([8](08-librerias-java.md)).

### Comprobar

- Con el rol `customer`: `GET /orders` con el token de la app móvil → 200; `POST /orders` → 200/201; `GET /reports` → **403** (no tiene `reports:read`).
- Un token pedido para **otro** recurso (o sin `resource` en un cliente con varias audiencias) no trae `permissions`: la API responde 403 aunque la firma sea válida.
- Sacale `orders:create` al rol `customer` (PUT con la lista nueva): la persona sigue con su token hasta que vence (≤ 15 minutos) y en el siguiente access token (o `refresh_token`) el permiso ya no está.
- Deshabilitá el recurso (`PATCH { "status": "disabled" }`): los tokens nuevos salen sin `permissions` y la API rechaza todo con 403.
- Auditoría: cada cambio de catálogo y de asignaciones queda como `CONFIG_*` con el verbo `admin.resources.*`, y en la auditoría de datos (`resource_server`, `resource_permission`, `role_resource_permission`).

---

## 11.11 App móvil nativa con esquema propio o App Links

**Objetivo:** una app Flutter (Android e iOS) que inicia sesión con Authorization Code + PKCE contra guardian, con el redirect de esquema propio `com.example.app:/oauth2redirect` (o, si preferís, un App Link `https`).

```mermaid
flowchart LR
  A[App Flutter] -->|abre el navegador del sistema| AS[auth-server]
  AS -->|302 com.example.app:/oauth2redirect con code| A
  A -->|POST /oauth2/token con code_verifier| AS
  A -->|Bearer| API[API https://api.example.com]
```

### Paso 1. Registrar el cliente nativo

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/clients" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"App móvil","type":"public","applicationType":"native",
       "grantTypes":["authorization_code","refresh_token"],
       "redirectUris":["com.example.app:/oauth2redirect"],
       "postLogoutRedirectUris":["com.example.app:/logout"],
       "scopes":["openid","profile"],"audiences":["https://api.example.com"]}'
# 201 {"clientId":"cl_...","applicationType":"native","requireConsent":true, ...}  -> client_id de la app
```

En admin-console es **Clientes OAuth → Nuevo cliente** con _Tipo de aplicación_ = nativa; el formulario marca en vivo cada línea de redirect que no cumple (esquema sin punto, `localhost`, `javascript:`...).

### Paso 2. La app

La guía completa de Flutter (configuración de Android e iOS, refresh, step-up y logout) está en [10.9](./10-modos-de-integracion.md#109-apps-flutter-ios-y-android). El fragmento está en [`flutter_login.dart.txt`](../examples/no-libs/dart/lib/flutter_login.dart.txt): `flutter_appauth` con el `clientId` del paso 1, el mismo redirect registrado y `issuer` apuntando al auth-server. En Android, `appAuthRedirectScheme: 'com.example.app'` en `build.gradle`; en iOS, el esquema `com.example.app` en `CFBundleURLTypes` del `Info.plist`. Para un App Link, registrá `https://app.example.com/callback` y usalo en su lugar (más seguro: ver [4b](./04b-api-administracion.md#clientes-nativos-apps-móviles-y-de-escritorio-rfc-8252)).

### Comprobar

- La primera vez aparece la pantalla de **consentimiento** (los nativos la piden por defecto); aprobar vuelve a la app por el esquema propio con `code`, `state` e `iss`.
- Un `redirect_uri` distinto del registrado (otro esquema, otra ruta, mayúsculas) responde **400** sin redirigir.
- Sin `code_challenge` (o con `plain`) vuelve a la app con `error=invalid_request`.
- Reusar un refresh token ya rotado revoca toda la familia ([5.7](05-flujos.md#57-refresh-con-rotación-y-detección-de-reuso)).
- **Salvedad de seguridad:** otra app del dispositivo puede registrar el mismo esquema (RFC 8252 §8.6); PKCE impide que canjee el código y el consentimiento muestra quién pide acceso. Para apps de alto riesgo preferí App Links / Universal Links.

## 11.12 Entrar con Google o con Apple (web y móvil)

**Objetivo:** que los usuarios entren con su cuenta de Google o de Apple, tanto desde la web como desde una app móvil que abre guardian en el navegador del sistema (el flujo de [11.11](#1111-app-móvil-nativa-con-esquema-propio-o-app-links)). guardian sigue siendo el emisor de los tokens de tu app.

### Paso 1. En Google y en Apple

- **Google** (consola de Google Cloud, _Credenciales_): cliente OAuth tipo "Aplicación web", redirect `https://auth.example.com/v1/federation/callback`. Anotá el ID y el secreto de cliente.
- **Apple** (Apple Developer): un **Services ID** (será el `clientId`) con "Sign in with Apple" habilitado y el dominio y la _Return URL_ `https://auth.example.com/v1/federation/callback`; una **Key** con "Sign in with Apple" (descargás una sola vez el `.p8` y anotás su **Key ID**) y tu **Team ID**. El dominio debe ser público y con HTTPS: Apple no acepta `localhost`.

### Paso 2. Permitir los hosts

`OUTBOUND_ALLOWED_HOSTS=accounts.google.com,oauth2.googleapis.com,www.googleapis.com,appleid.apple.com` ([12.9](./12-operacion.md)).

### Paso 3. Registrar las fuentes

Los dos `curl` de [04b, 6.0](./04b-api-administracion.md#60-plantillas-google-y-apple-sign-in-with-apple) (`preset: "google"` y `preset: "apple"`), más una regla JIT que permita tu dominio:

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/identity-sources/$SRC/rules" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"effect":"allow","field":"domain","operator":"equals","pattern":"example.com"}'
```

Sin regla que lo permita, el JIT rechaza (`jit.defaultEffect` puede cambiarlo, explícito). En la consola es **Fuentes de identidad → Nueva fuente → Plantilla de proveedor**.

### Paso 4. Probar

1. login-ui muestra **Continuar con Google** y **Continuar con Apple** (la marca viene de la plantilla, no del nombre que pongas a la fuente).
2. Con Apple, el POST de vuelta llega a `/v1/federation/callback` y guardian responde `303`; ver [5.8](./05-flujos.md). Si elegís _ocultar mi email_, el usuario se crea con un correo `privaterelay.appleid.com`: es un reenvío, no la dirección real.
3. Una cuenta local con el mismo email **no** se vincula (queda rechazada y auditada) salvo que enciendas `linkByVerifiedEmail`.

### Móvil: qué funciona hoy y qué no

- **Funciona:** la app Flutter o nativa abre `/oauth2/authorize` en el navegador del sistema (como en 11.11) y en login-ui el usuario toca "Continuar con Google/Apple"; el resultado vuelve a la app por el redirect de esquema propio con el `code` de guardian. Es el camino recomendado: no requiere nada extra en la app.
- **No funciona todavía: el botón nativo de Apple o de Google dentro de la app** (el SDK devuelve un `id_token` local y la app quiere canjearlo por tokens de guardian sin abrir el navegador). `jwt-bearer` y `token-exchange` existen, pero solo admiten **clientes confidenciales**, validan contra la JWKS **registrada a mano** del emisor de confianza (guardian no la descarga, y Apple y Google la rotan) y no comprueban un `nonce` de la app; una app móvil pública no puede guardar un secreto de cliente. Registrar Apple o Google como `trusted_issuer` para ese caso **no es seguro con lo que hay hoy**, así que no se documenta como receta. Queda como recorte para la **oleada 20 (login nativo)**, que traerá el intercambio de `id_token` nativo para clientes públicos con JWKS remota por la allowlist y `nonce`.

## 11.13 Exigir la aceptación de términos y política de privacidad

**Objetivo:** que nadie use tu app sin haber aceptado la versión vigente de tus términos y de tu política de privacidad, tener la evidencia de quién aceptó qué versión y cuándo, y enterarte en tu CRM cuando ocurre. Funciona igual para el login con contraseña, el SSO, Google y Apple y el alta autoservicio ([5.20](./05-flujos.md#520-aceptación-de-términos-en-el-login)).

### Paso 1. Publicar la versión 1

Con un administrador que tenga `legal:create` y MFA reciente (la consola: **Documentos legales → Publicar una versión nueva**):

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/legal/documents" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"type":"terms","content":{"es":{"url":"https://example.com/terminos"},"en":{"url":"https://example.com/terms"}}}'
curl -sS -X POST "$AS/v1/admin/tenants/$T/legal/documents" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"type":"privacy","content":{"es":{"url":"https://example.com/privacidad","text":"Guardamos lo mínimo."}}}'
```

Desde ese momento, el próximo inicio de sesión de cada persona pasa por la pantalla de términos (también el SSO: quien ya tenía sesión la ve al volver a pedir un código). Para tenants nuevos o entornos de prueba podés declararlos en el `seed.json` (`legalDocuments`, solo crea la versión 1 de un tipo que nunca tuvo documento).

### Paso 2. Probar el login

1. Iniciá sesión: aparece **Aceptación de términos** con una casilla por documento y los enlaces (https, pestaña nueva). "Aceptar y continuar" sigue al consentimiento o a tu app.
2. "Rechazar" te devuelve a tu app con `error=access_denied` (la app debe mostrar un mensaje, igual que ante un consentimiento denegado).
3. Con `prompt=none` (renovación silenciosa), mientras falte aceptar la app recibe `error=consent_required`: abrí el flujo interactivo para que la persona acepte.
4. En el alta (`/register?tenant=...`) las casillas son obligatorias; sin ellas el botón no se habilita y la API responde 422 `TERMS_REQUIRED`.

### Paso 3. Cambiar los términos

Publicá otra versión (el número lo asigna el servidor; la 1 queda como evidencia). Con `effectiveFrom` programás cuándo rige; hasta entonces sigue la anterior. Si es obligatoria, **todas** las personas la ven en su próximo inicio de sesión. Si el cambio es menor y no querés frenar a nadie, publicala con `"required": false` (informativa).

### Paso 4. Evidencia y CRM

- **Conteos:** `GET .../legal/documents` (`acceptedCount` por versión). **Quién aceptó:** `GET .../legal/documents/$DOC/acceptances` (`legal:users`) y el CSV `.../acceptances/export` (`legal:export`, auditado).
- **Webhook:** un endpoint suscripto a `consent.accepted` ([14](./14-eventos-webhooks.md)) recibe `{ id, documentType, documentId, version, acceptedAt }` por cada aceptación, firmado y con reintentos, para guardarlo en tu CRM.
- **"Mi cuenta"** muestra a cada persona lo que aceptó.

### Qué no hace

No guarda IP ni User-Agent, no agrega claims al token y no permite aceptar en nombre de otra persona. Detalle en [4b.23](./04b-api-administracion.md#23-documentos-legales-y-aceptación-de-términos-por-tenant-oleada-19d).
