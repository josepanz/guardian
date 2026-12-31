# 9. Librerías Node

Esta es la referencia de las seis librerías Node `@josepanz/guardian-*`. Para las librerías Java ver [08-librerias-java.md](08-librerias-java.md). Los flujos completos (qué pasa en el auth-server en cada paso) están en [05-flujos.md](05-flujos.md); las combinaciones de librerías según cómo integres guardian, en [10-modos-de-integracion.md](10-modos-de-integracion.md), y los casos de punta a punta, en [11-casos.md](11-casos.md). Las variables del auth-server que mencionan algunos ejemplos están en [03-configuracion.md](03-configuracion.md).

## 9.1 Qué librería va en qué proceso

```mermaid
flowchart LR
  subgraph Navegador
    SPA["SPA<br/>guardian-react<br/>guardian-captcha-widget"]
  end
  subgraph "Backend de la app"
    BFF["BFF<br/>guardian-nestjs/bff o<br/>guardian-express/bff"]
    API["API protegida<br/>guardian-nestjs o guardian-express"]
    M2M["Servicio que llama a otras APIs<br/>guardian-client"]
  end
  AS["auth-server"]
  SPA -- "cookies HttpOnly + CSRF" --> BFF
  BFF -- "authorization code, refresh, /userinfo" --> AS
  SPA -- "Bearer o cookie" --> API
  API -- "JWKS, introspección, verify" --> AS
  M2M -- "client_credentials, API key o GRS-1" --> API
  M2M -- "token endpoint" --> AS
```

Dependencias entre paquetes:

```mermaid
flowchart TD
  core["guardian-core<br/>criptografía y pipeline de acceso"]
  nest["guardian-nestjs"] --> core
  expr["guardian-express"] --> core
  cli["guardian-client"] --> core
  react["guardian-react"]
  widget["guardian-captcha-widget"]
  react -. "sin criptografía: corre en el navegador" .- widget
```

`guardian-react` y `guardian-captcha-widget` no dependen de `core`: corren en el navegador y nunca ven una clave.

## 9.2 Instalación común (GitHub Packages)

Los seis paquetes se publican en GitHub Packages, scope `@josepanz`, con la misma versión (lockstep). Requieren Node `^22.24.0 || >=24.24.0` y se publican en ESM y CJS (`exports` condicionales `import`/`require`, con tipos).

Un token personal (classic) con el permiso `read:packages`, **solo por variable de entorno**:

```bash
export GITHUB_TOKEN=<tu-token>   # nunca en el repo
```

`.npmrc` en la raíz del proyecto consumidor (se commitea: no contiene el token):

```ini
@josepanz:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

Luego, según el caso:

```bash
pnpm add @josepanz/guardian-core        # o npm install / yarn add
pnpm add @josepanz/guardian-nestjs @nestjs/common @nestjs/core reflect-metadata rxjs
pnpm add @josepanz/guardian-express express
pnpm add @josepanz/guardian-client
pnpm add @josepanz/guardian-react react react-dom
pnpm add @josepanz/guardian-captcha-widget
```

En CI, el `GITHUB_TOKEN` del job alcanza si el repo tiene acceso al paquete. El detalle de la instalación está también en [install-node.md](../install-node.md).

| Paquete                             | Peers                                                                               | Subpaths                                         |
| ----------------------------------- | ----------------------------------------------------------------------------------- | ------------------------------------------------ |
| `@josepanz/guardian-core`           | ninguno                                                                             | `.`, `./access`                                  |
| `@josepanz/guardian-nestjs`         | `@nestjs/common`, `@nestjs/core`, `reflect-metadata`, `rxjs`; `passport` (opcional) | `.`, `./captcha`, `./mfa`, `./passport`, `./bff` |
| `@josepanz/guardian-express`        | `express`; `passport` (opcional)                                                    | `.`, `./captcha`, `./mfa`, `./passport`, `./bff` |
| `@josepanz/guardian-client`         | ninguno (usa `fetch`)                                                               | `.`                                              |
| `@josepanz/guardian-react`          | `react` y `react-dom` (>=18)                                                        | `.`                                              |
| `@josepanz/guardian-captcha-widget` | `react` (>=18, opcional: solo el adapter `./react`)                                 | `.`, `./react`, `./headless`, `./iife`           |

Convenciones de todas las librerías: no leen `process.env` (la configuración la pasás vos), validan `https` salvo que pidas `allowInsecureHttp: true` (solo desarrollo local), fallan cerrado ante cualquier duda y devuelven errores con código estable, sin eco de credenciales.

## 9.3 `@josepanz/guardian-core`

**Cuándo usarla.** Cuando necesitás los algoritmos propios o el pipeline de acceso sin adapter de framework: firmar y verificar tokens, derivar claves (GKD-1), emitir y validar API keys (GAK-1), firmar requests (GRS-1), cifrar en reposo (GEE-1), tokens de captcha (GCT-1), contenedores de claves (GKB-1), OTP, contraseñas, cadena de auditoría, BFF, CSRF y post-cuántico. Los adapters de NestJS y Express ya la traen como dependencia; instalala directa solo si escribís tu propio adapter, tus propios servicios de verificación o el modo "solo librerías" ([10-modos-de-integracion.md](10-modos-de-integracion.md)).

**Cuándo no.** Para proteger rutas HTTP usá `guardian-nestjs` o `guardian-express`; para llamar APIs, `guardian-client`. No inventes primitivas: todo está construido sobre HKDF/HMAC-SHA256, AES-256-GCM, ECDSA P-256, Ed25519 y Argon2id (más ML-DSA/ML-KEM en el modo PQ). Las especificaciones normativas y los vectores están en `spec/` ([GKD-1](../../spec/GKD-1.md), [GAK-1](../../spec/GAK-1.md), [GRS-1](../../spec/GRS-1.md), [GEE-1](../../spec/GEE-1.md), [GCT-1](../../spec/GCT-1.md), [GKB-1](../../spec/GKB-1.md)).

**Errores.** Todo lo criptográfico lanza `GuardianError` con `code` estable en `MAYUSCULAS_CON_GUION_BAJO` (por ejemplo `INVALID_SIGNATURE`, `EXPIRED`, `UNKNOWN_KID`, `VERSION_RETIRED`, `BAD_FORMAT`). El mensaje es el propio código: nunca incluye material secreto. Hacia afuera respondé siempre un 401 genérico; el código es solo para logs internos. El pipeline de acceso lanza además `AccessError` (`AuthenticationError` 401, `AuthorizationError` 403, `StepUpRequiredError` 401 con `WWW-Authenticate` RFC 9470, `UnavailableError` 503).

El paquete exporta las variantes seguras: las que reciben aleatoriedad inyectada (`*WithIv`, `*WithNonce`) existen solo para vectores y no salen.

### 9.3.1 Master keys y derivación (GKD-1)

Una master key (ROOT, mínimo 32 bytes) versionada se convierte en un `KeyRing`. Cada propósito deriva su clave con HKDF: `PURPOSES` = `kek`, `apikey`, `apikey-lookup`, `refresh`, `captcha`, `csrf`, `otp`, `webhook`, `session`, `audit-chain`. Los segmentos de delegación tienen forma `tipo:valor` (`tenant:example`). Estados de versión: `active` (emite y valida), `verify-only` (solo valida), `retired` (rechaza).

| Función / clase                                   | Qué hace                                                                                                        |
| ------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `new KeyRing(materials)`                          | Conjunto de versiones (`{ version, root, state }`). `KeyRing.fromRootHex(hex, states)` es un atajo para pruebas |
| `ring.derive(purpose, version, segments, op)`     | Deriva `SK(purpose, v, segments)` aplicando la política de estado (`op`: `issue` o `validate`)                  |
| `ring.activeVersion()` / `ring.stateOf(v)`        | Versión activa y estado de una versión                                                                          |
| `gkdK`, `gkdSk`, `gkdChild`, `gkdDelegate`        | Derivación de bajo nivel desde una ROOT; `gkdDelegate` entrega un subárbol a un validador                       |
| `EnvMasterKeyProvider`                            | ROOT desde `GUARDIAN_ROOT_V<n>` (solo desarrollo: emite warning). Opciones: `env`, `prefix?`, `onWarn`          |
| `FileMasterKeyProvider`                           | ROOT desde archivos (`files: { 1: "/ruta" }`, `states?`), por ejemplo secretos montados de K8s                  |
| `KmsMasterKeyProvider`, `Pkcs11MasterKeyProvider` | ROOT desde un KMS (`kms`, `wrapped`) o PKCS#11                                                                  |
| `keyRingFromProvider(provider)`                   | Carga un `MasterKeyProvider` y devuelve el `KeyRing`                                                            |

```ts
import { randomBytes } from "node:crypto";
import { KeyRing } from "@josepanz/guardian-core";

const ring = new KeyRing([{ version: 1, root: randomBytes(32), state: "active" }]);
const key = ring.derive("session", 1, ["tenant:example"], "issue");
console.log(key.length); // 32
```

```ts
import { FileMasterKeyProvider, keyRingFromProvider } from "@josepanz/guardian-core";

export async function loadRing() {
  // Un archivo por versión, con la ROOT en hex (montado como secreto).
  const provider = new FileMasterKeyProvider({ files: { 1: "/run/secrets/guardian-root-v1" } });
  return keyRingFromProvider(provider);
}
```

La rotación de master key y la ceremonia de claves se describen en [12-operacion.md](12-operacion.md).

### 9.3.2 API keys (GAK-1)

Formato `gdn_<env>_<kid>_<secret>_<check>`. El secreto **se deriva** de la master key y del `kid`: guardian no guarda la key, solo el registro del `kid` (estado, generación, vencimiento). Rotar es re-emitir con `generation + 1` (y `graceUntil` opcional). `generateApiKey` y `deriveApiKey` devuelven un `GeneratedApiKey` con `key` (mostrala **una sola vez**), `kid` y `hint`.

| Función                                                 | Qué hace                                                                                         |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| `generateApiKey(ring, opts)`                            | Key nueva. `opts`: `version`, `tenant`, `client`, `generation`, `env`, `prefix?` (default `gdn`) |
| `deriveApiKey(ring, opts, kid)`                         | Re-emite la key de un `kid` existente (rotación)                                                 |
| `parseApiKey(key, prefix?)`                             | Descompone la key (`BAD_FORMAT` si no es válida)                                                 |
| `validateApiKey({ ring, registry, key, now, prefix? })` | Validación en capas contra un `ApiKeyRegistry` (`find(kid)`)                                     |
| `LruTtlCache`                                           | Caché LRU con TTL (máximo `MAX_POSITIVE_CACHE_SECONDS` = 60 s)                                   |

```ts
import { KeyRing, generateApiKey, validateApiKey } from "@josepanz/guardian-core";
import { randomBytes } from "node:crypto";

const ring = new KeyRing([{ version: 1, root: randomBytes(32), state: "active" }]);
const derivation = { version: 1, tenant: "example", client: "billing", generation: 1 };

const issued = generateApiKey(ring, { ...derivation, env: "live" });
console.log(issued.hint); // últimos 4 caracteres, para mostrar en una consola

const result = await validateApiKey({
  ring,
  key: issued.key,
  now: Math.floor(Date.now() / 1000),
  registry: {
    find: (kid) =>
      kid === issued.kid
        ? { kid, env: "live", ...derivation, status: "active", expiresAt: null, graceUntil: null }
        : undefined,
  },
});
console.log(result.valid, result.generation);
```

### 9.3.3 Requests firmadas (GRS-1)

Firma método, ruta canónica, query (ordenada por clave; los valores repetidos de una clave conservan su orden y quedan firmados: cambio de canonicalización de 1.12, ver [spec/GRS-1.md](../../spec/GRS-1.md) §2.2 y §7), cabeceras elegidas (siempre `host`), `ts`, `nonce` y hash SHA-256 del cuerpo crudo. Algoritmos: `hmac`, `es256`, `ed25519`, `mldsa65`. Anti-replay: el nonce se consume en un `NonceStore` con TTL de 2 × skew; sin store (o caído) la request se rechaza (`STORE_UNAVAILABLE`, 503). El skew por defecto es `DEFAULT_SKEW_SECONDS` = 300.

| Función                                                                       | Qué hace                                                                                                                                                                          |
| ----------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `signRequest({ kid, key, request, signedHeaders, ts })`                       | Devuelve `{ authorization, canonical, nonce, signature }`                                                                                                                         |
| `verifyRequest({ request, authorization, keys, now, store, skewSeconds? })`   | Verifica la firma y consume el nonce (async)                                                                                                                                      |
| `verifyRequestSignature(...)`                                                 | Solo la firma y el skew, sin consumir el nonce (lo hace quien llama)                                                                                                              |
| `verifyCanonicalSignature(...)`                                               | Verifica a partir de un canonical ya armado (lo usa el verificador remoto)                                                                                                        |
| `MemoryNonceStore(clock)` / `RedisNonceStore`                                 | Stores de nonces: memoria por proceso (solo desarrollo) o Redis (producción)                                                                                                      |
| `verifyWebhook({ target, headers, body, keys, nonceStore, events? })`         | Receptor de [eventos de negocio](14-eventos-webhooks.md): firma, cabeceras `Guardian-Event-*` firmadas y dedupe por `id` (`MemoryWebhookEventStore` por defecto; inyectá el tuyo) |
| `apiKeySigningKey(secretB62)`, `webhookSigningKey(ring, v, tenant, endpoint)` | Claves HMAC derivadas para firmar con una API key o un webhook                                                                                                                    |

```ts
import { randomBytes } from "node:crypto";
import { MemoryNonceStore, signRequest, verifyRequest } from "@josepanz/guardian-core";

const key = randomBytes(32);
const body = new TextEncoder().encode('{"amount":10}');
const headers = [
  ["host", "api.example.com"],
  ["content-type", "application/json"],
] as const;
const now = Math.floor(Date.now() / 1000);

const signed = signRequest({
  kid: "client-1",
  key: { alg: "hmac", key },
  ts: now,
  signedHeaders: ["host", "content-type"],
  request: { method: "POST", target: "/v1/payments?b=2&a=1", headers, body },
});

const verified = await verifyRequest({
  request: { method: "POST", target: "/v1/payments?b=2&a=1", headers, body },
  authorization: signed.authorization,
  keys: (kid) => (kid === "client-1" ? { alg: "hmac", key } : undefined),
  now,
  store: new MemoryNonceStore(() => now),
});
console.log(verified.kid);
```

**Recibir webhooks de guardian.** `verifyWebhook` aplica GRS-1 al evento y devuelve `{ kid, event, attempt, duplicate, release }`: respondé 2xx a un `duplicate` sin procesarlo y llamá `release()` si tu procesamiento falla (para que el reintento entre de nuevo). Lanza `GuardianError` con códigos estables (`INVALID_SIGNATURE`, `REPLAYED_NONCE`, `WEBHOOK_HEADERS_NOT_SIGNED`, `WEBHOOK_BAD_BODY`, `WEBHOOK_EVENT_MISMATCH`, `STORE_UNAVAILABLE`). Ejemplo completo, con y sin librería, en el [capítulo 14](14-eventos-webhooks.md).

### 9.3.4 Cifrado en reposo (GEE-1)

`encrypt(ring, { context, recordId, plaintext, version? })` devuelve un blob `gee1.<v>.<iv>.<ct>` (AES-256-GCM). `context` y `recordId` entran como datos autenticados y **no viajan en el blob**: los aportás al descifrar, así un blob copiado a otra fila no descifra. `decrypt(ring, { blob, context, recordId })` devuelve un `Buffer`; `reencrypt` lo pasa a la versión activa (rotación de master key).

```ts
import { randomBytes } from "node:crypto";
import { KeyRing, decrypt, encrypt } from "@josepanz/guardian-core";

const ring = new KeyRing([{ version: 1, root: randomBytes(32), state: "active" }]);
const blob = encrypt(ring, {
  context: "user.mfa-secret",
  recordId: "usr_123",
  plaintext: new TextEncoder().encode("JBSWY3DPEHPK3PXP"),
});
const back = decrypt(ring, { blob, context: "user.mfa-secret", recordId: "usr_123" });
console.log(back.toString("utf8"));
```

### 9.3.5 Token de captcha (GCT-1)

Token de un solo uso `gct1.<payload>.<mac>`, con TTL máximo `GCT_MAX_TTL_SECONDS` = 600. Lo emite el motor de captcha del auth-server; con core podés emitirlo y canjearlo en tu propio motor. `redeemCaptchaToken` verifica y marca el `cid` en un `RedemptionStore` (segundo canje: rechazado). `ipHash`/`ipHashForIat` ligan el token a una IP sin guardarla.

```ts
import { randomBytes } from "node:crypto";
import {
  KeyRing,
  MemoryRedemptionStore,
  issueCaptchaToken,
  redeemCaptchaToken,
} from "@josepanz/guardian-core";

const ring = new KeyRing([{ version: 1, root: randomBytes(32), state: "active" }]);
const now = Math.floor(Date.now() / 1000);
const token = issueCaptchaToken(ring, {
  v: 1,
  sid: "site-1",
  cid: "challenge-1",
  kind: "pow",
  lvl: 0,
  act: "login",
  host: "app.example.com",
  ipH: "",
  iat: now,
  exp: now + 120,
});

const store = new MemoryRedemptionStore(() => now);
const payload = await redeemCaptchaToken(ring, store, { token, expectedSite: "site-1", now });
console.log(payload.act);
```

### 9.3.6 Contenedores de claves (GKB-1)

Un bloque GKB-1 cifra una clave con un encabezado de uso (`alg`, `usage`, `mode`, `exportability`, `version`, `kid`, `notAfter`) que viaja autenticado. `wrapKey` lo crea; `unwrapKey` devuelve un `WrappedKey` cuyo material solo sale por `withKey(operación, ctx, fn)` o `exportKey(ctx)` tras comprobar vencimiento, exportabilidad y uso (`checkUse`). `kcv` calcula el valor de verificación de 6 hex; `verifyKcv` lo comprueba. El auth-server guarda así las claves de firma y los secretos de los proveedores de notificación.

```ts
import { randomBytes } from "node:crypto";
import { KeyRing, kcv, unwrapKey, wrapKey } from "@josepanz/guardian-core";

const ring = new KeyRing([{ version: 1, root: randomBytes(32), state: "active" }]);
const material = randomBytes(32);

const block = wrapKey(
  ring,
  {
    alg: "aes-256",
    usage: "encrypt",
    mode: "both",
    exportability: "none",
    version: 1,
    kid: "data-key-1",
    notAfter: "",
  },
  material,
);

const wrapped = unwrapKey(ring, block);
const ctx = { now: Math.floor(Date.now() / 1000), actor: "svc:billing" };
const same = wrapped.withKey("encrypt", ctx, (k) => kcv(k) === kcv(material));
console.log(same);
```

### 9.3.7 JWT, JWKS y verificación de access tokens

Los access tokens de guardian son JWT `typ: at+jwt` con claims obligatorios (`iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `tid`, `client_id`). Algoritmos aceptados por defecto: `ES256` y `EdDSA`; nunca simétricos ni `none`.

| Función                                                           | Qué hace                                                                                               |
| ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `createRemoteJwksVerifier(opts)`                                  | Verificador con JWKS remota y caché; devuelve `(token) => Promise<VerifiedAccessToken>`                |
| `verifyAccessTokenStrict(opts)`                                   | Verificación estricta con un JWKS ya cargado (`token`, `jwks`, `issuer`, `audience`, `now`, `leeway?`) |
| `signAccessToken(opts)`                                           | Firma un access token ES256 (TTL entre 300 y 900 s)                                                    |
| `signJwt`, `verifyJwtWithJwks`                                    | JWT genéricos (id_token, client assertions, DPoP)                                                      |
| `pkceS256Challenge`, `pkceS256Verify`                             | PKCE S256                                                                                              |
| `generateClientSecret`, `clientSecretHash`, `clientSecretMatches` | Secretos `gcs1_...` y su hash con clave                                                                |
| `verifyDpopProof`                                                 | Prueba de posesión DPoP (RFC 9449)                                                                     |
| `createDpopSigner`                                                | Firma pruebas DPoP del lado del cliente (ES256, P-256); interfaz `DpopSigner` para claves en hardware  |

Opciones de `createRemoteJwksVerifier` (`RemoteJwksOptions`):

| Opción              | Tipo       | Default               | Efecto                                                            |
| ------------------- | ---------- | --------------------- | ----------------------------------------------------------------- |
| `jwksUri`           | `string`   | obligatoria           | URL del JWKS (`https`; `http` solo con `allowInsecureHttp`)       |
| `issuer`            | `string`   | obligatoria           | `iss` exigido                                                     |
| `audience`          | `string`   | obligatoria           | `aud` exigido                                                     |
| `algorithms`        | `string[]` | `["ES256", "EdDSA"]`  | Algoritmos aceptados (otro valor: `UNSUPPORTED_ALG`)              |
| `leewaySeconds`     | `number`   | sin tolerancia propia | Tolerancia de reloj                                               |
| `cacheMaxAgeMs`     | `number`   | 600000                | Vida de la caché del JWKS                                         |
| `cooldownMs`        | `number`   | 30000                 | Espera mínima entre refetch                                       |
| `timeoutMs`         | `number`   | 5000                  | Timeout del fetch                                                 |
| `allowInsecureHttp` | `boolean`  | `false`               | Permite `http:` (solo desarrollo local; sino `INSECURE_JWKS_URI`) |

Errores típicos: `EXPIRED`, `UNKNOWN_KID`, `INVALID_SIGNATURE`, `JWKS_UNAVAILABLE` (se traduce a 503), `INVALID_TOKEN`.

**Tokens `hybrid` y `pq` (perfil del verificador).** El auth-server puede firmar con ES256 + ML-DSA-65 (`hybrid`) o ML-DSA-65 (`pq`) según el perfil del cliente ([5.18](05-flujos.md#518-perfiles-de-firma-de-tokens-classic-hybrid-y-pq)). `jose` no conoce ML-DSA, así que para esos perfiles el core trae `createRemoteProfileVerifier` (mismas opciones de caché y HTTP que `RemoteJwksOptions`, más `profile`) y `verifyTokenProfile` (la versión pura, con una JWKS ya cargada). Leen la JWKS con claves `EC` y `AKP` y exigen **todas** las firmas del perfil: `hybrid` pide ES256 y ML-DSA-65; `pq`, ML-DSA-65. Un token al que le falta una se rechaza (`PQ_SIGNATURE_MISSING` o `CLASSIC_SIGNATURE_MISSING`), el `typ` debe ser `at+jwt` (`BAD_TYP`) y después se validan los claims como en `verifyAccessTokenStrict`. Solo se acepta la forma compacta. El perfil lo fija tu política, no el token.

```ts
import { createRemoteProfileVerifier } from "@josepanz/guardian-core";

const verify = createRemoteProfileVerifier({
  jwksUri: "https://auth.example.com/.well-known/jwks.json",
  issuer: "https://auth.example.com",
  audience: "https://api.example.com",
  profile: "hybrid",
});

export async function algorithmsOf(token: string): Promise<readonly string[]> {
  const verified = await verify(token);
  return verified.algorithms; // ["ES256", "ML-DSA-65"]
}
```

En los adapters alcanza con `profile` en `jwtCredential` (default `classic`): `jwtCredential({ jwksUri, issuer, audience, profile: "hybrid" })`. Un API que solo conoce lo clásico sigue validando los tokens `hybrid` por su ES256 (con `jwtCredential` sin `profile`); los `pq` los rechaza. El límite de longitud del Bearer es de 16384 caracteres (un `hybrid` pesa ≈ 6 KB).

```ts
import { createRemoteJwksVerifier } from "@josepanz/guardian-core";

const verify = createRemoteJwksVerifier({
  jwksUri: "https://auth.example.com/.well-known/jwks.json",
  issuer: "https://auth.example.com",
  audience: "https://api.example.com",
});

export async function subjectOf(token: string): Promise<string> {
  const verified = await verify(token);
  return verified.sub;
}
```

### 9.3.8 BFF, CSRF y cookies

`BffSession` es la sesión del patrón BFF: los tokens quedan en cookies `HttpOnly` (`__Host-gdn_at` para el access token, `__Secure-gdn_rt` para el refresh), el navegador nunca los ve, las escrituras exigen `Origin` permitido y token CSRF ligado a la sesión. Atiende `GET /` (sesión, validada contra `/userinfo`), `GET /csrf`, `POST /refresh` y `POST /logout` (rutas relativas a donde la montes; por convención `/v1/session`). `establish(tokens)` devuelve los `Set-Cookie` de una sesión nueva (en el callback del login) y `clear()` los que la borran.

| Opción `BffOptions`                       | Tipo                                    | Default       | Efecto                                                                         |
| ----------------------------------------- | --------------------------------------- | ------------- | ------------------------------------------------------------------------------ |
| `authServerUrl`                           | `string`                                | obligatoria   | Base del auth-server (`/oauth2/token`, `/oauth2/revoke`, `/userinfo`)          |
| `clientAuth`                              | `Record<string,string>` o función async | obligatoria   | Cabeceras de autenticación del cliente BFF (p. ej. `Authorization: Basic ...`) |
| `allowedOrigins`                          | `string[]`                              | obligatoria   | Orígenes del front permitidos en escrituras (comparación exacta)               |
| `csrf.ring`                               | `KeyDeriver`                            | obligatoria   | Anillo del que sale la clave CSRF                                              |
| `csrf.version`                            | `number`                                | obligatoria   | Versión `active` con la que se emiten tokens                                   |
| `csrf.versions`                           | `number[]`                              | `[version]`   | Versiones aceptadas al verificar                                               |
| `refreshCookiePath`                       | `string`                                | `/v1/session` | Path de la cookie de refresh (la ruta del refresh del BFF)                     |
| `refreshTtlSeconds`                       | `number`                                | 30 días       | Vida de la cookie de refresh si el token endpoint no informa otra              |
| `permissionsClaim`                        | `string`                                | `permissions` | Claim con los permisos `recurso:acción`                                        |
| `sameSite`                                | `"Strict"` o `"Lax"`                    | `Strict`      | `SameSite` de las cookies (`None` se rechaza)                                  |
| `fetch`, `timeoutMs`, `allowInsecureHttp` | —                                       | —             | Opciones HTTP comunes                                                          |

Piezas sueltas: `issueCsrfToken(ring, version, sid)` / `verifyCsrfToken(ring, versions, token, sid)` (verifica contra todas las versiones aceptadas), `checkOrigin({ origin, allowedOrigins, secFetchSite })`, `serializeCookie({ kind, value, maxAge, ... })`, `assertOriginAllowlist(origins)` y `corsHeaders(origin, allowed)`. Códigos: `ORIGIN_DENIED`, `ORIGIN_MISSING`, `BAD_ORIGIN_CONFIG`, `INVALID_COOKIE_VALUE`.

```ts
import { randomBytes } from "node:crypto";
import { KeyRing, issueCsrfToken, verifyCsrfToken } from "@josepanz/guardian-core";

const ring = new KeyRing([{ version: 1, root: randomBytes(32), state: "active" }]);
const sid = "session-abc";
const token = issueCsrfToken(ring, 1, sid);
verifyCsrfToken(ring, [1], token, sid); // lanza GuardianError si no coincide
```

El montaje de `BffSession` en Express y NestJS está en 9.5 y 9.4.

### 9.3.9 OTP y códigos de recuperación

| Función                                                                          | Qué hace                                                                                                                                              |
| -------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `totp(secret, timeSeconds, { digits, algorithm, period? })`                      | Código TOTP (`digits` 6 u 8; `algorithm` `SHA1`, `SHA256` o `SHA512`; secreto de al menos 16 bytes)                                                   |
| `validateTotp(secret, { code, now, digits, algorithm, window?, lastUsedStep? })` | Valida con ventana (default 1) y rechaza reuso del mismo paso                                                                                         |
| `hotp(secret, counter, opts)`                                                    | HOTP (RFC 4226)                                                                                                                                       |
| `generateOtpCode(digits?)`, `otpHash(...)`, `checkOtp({...})`                    | OTP por SMS o email: código CSPRNG, hash con clave del anillo y verificación con intentos y vencimiento (`OTP_TTL_SECONDS` 300, `OTP_MAX_ATTEMPTS` 5) |
| `checkResendAllowed(lastSentAt, now)`                                            | Enfriamiento de reenvío (`OTP_RESEND_COOLDOWN_SECONDS` 60; `COOLDOWN_ACTIVE`)                                                                         |
| `generateRecoveryCodes()`, `hashRecoveryCode`, `verifyRecoveryCode`              | 10 códigos `XXXXX-XXXXX`, guardados como Argon2id                                                                                                     |

```ts
import { randomBytes } from "node:crypto";
import { totp, validateTotp } from "@josepanz/guardian-core";

const secret = randomBytes(20);
const now = Math.floor(Date.now() / 1000);
const { code } = totp(secret, now, { digits: 6, algorithm: "SHA1" });
const { step } = validateTotp(secret, { code, now, digits: 6, algorithm: "SHA1" });
console.log(step); // guardá `step` como lastUsedStep del factor
```

### 9.3.10 Contraseñas (Argon2id)

`hashPassword(password)` devuelve un PHC `$argon2id$v=19$m=...,t=...,p=...` con los parámetros de `PASSWORD_PARAMS`. `verifyPassword(phc, password)` no lanza: devuelve `false`. `needsRehash(phc)` indica si los parámetros quedaron viejos. `PasswordVerifier.verify(phc | undefined, password)` calcula igual un hash contra un señuelo si el usuario no existe, para no revelar por tiempo si la cuenta existe. `breachLookupKey(password)` devuelve `{ prefix, suffix }` para consultar un servicio de contraseñas filtradas por k-anonimato.

```ts
import { PasswordVerifier, hashPassword, needsRehash } from "@josepanz/guardian-core";

const phc = await hashPassword("correct horse battery staple");
const verifier = new PasswordVerifier();
const ok = await verifier.verify(phc, "correct horse battery staple");
console.log(ok, needsRehash(phc));
```

### 9.3.11 Cadena de auditoría

Cada evento de auditoría se sella con un MAC encadenado al anterior (clave derivada del propósito `audit-chain`). `auditChainHash(ring, version, scope, event)` calcula el hash de un evento nuevo (`prevHex` es el hash del anterior, o `AUDIT_CHAIN_GENESIS`); `verifyAuditChain({ ring, scope, events, startSeq, anchorHex })` recorre la cadena y devuelve `{ length, headHex }` o lanza `GuardianError` en el primer evento adulterado. Los eventos con `v2` (`code`, `traceId`, `detail`) entran al hash; los anteriores verifican igual. Ver [AUDIT-CHAIN](../../spec/AUDIT-CHAIN.md).

```ts
import { randomBytes } from "node:crypto";
import {
  AUDIT_CHAIN_GENESIS,
  KeyRing,
  auditChainHash,
  verifyAuditChain,
  type SealedAuditEvent,
} from "@josepanz/guardian-core";

const ring = new KeyRing([{ version: 1, root: randomBytes(32), state: "active" }]);
const event = {
  seq: 1,
  at: Math.floor(Date.now() / 1000),
  prevHex: AUDIT_CHAIN_GENESIS,
  actor: "user:123",
  action: "login",
  resource: "session",
  outcome: "success",
  reason: "",
} as const;

const sealed: SealedAuditEvent = {
  ...event,
  version: 1,
  hashHex: auditChainHash(ring, 1, "tenant:example", event),
};
const head = verifyAuditChain({
  ring,
  scope: "tenant:example",
  events: [sealed],
  startSeq: 1,
  anchorHex: AUDIT_CHAIN_GENESIS,
});
console.log(head.length);
```

### 9.3.12 Verificación remota de credenciales y remote-verifier

Dos contratos que comparten GRS-1:

- **`credential-verify`** (un resource server le pregunta al auth-server si una credencial es válida, `POST /v1/credentials/verify`): `checkVerifyRequest(body)` valida el pedido (`type`: `api_key`, `basic` o `grs1`), `verifyCacheKey` y `verifyCacheTtl` definen la caché (máximo `MAX_VERIFY_CACHE_TTL_SECONDS` = 60; las firmas GRS-1 nunca se cachean). Lo normal es no usar esto a mano sino `RemoteCredentialClient` (9.4).
- **`remote-verifier`** (guardian le pregunta al sistema de usuarios de un integrador si unas credenciales son correctas): ambos lados comparten un secreto de al menos 32 bytes. Guardian firma el pedido con `kid` `gdn` y el integrador responde `{ subject, claims }` firmado con `kid` `rv`, ligado al nonce del pedido (`x-gdn-request-nonce`). Funciones: `signRemoteVerifierRequest`, `verifyRemoteVerifierRequest` y `signRemoteVerifierResponse`/`verifyRemoteVerifierResponse` (lado integrador y lado guardian). Un integrador **debe** consumir el nonce del pedido en su propio `NonceStore`. Ver [REMOTE-VERIFIER](../../spec/REMOTE-VERIFIER.md) y [CREDENTIAL-VERIFY](../../spec/CREDENTIAL-VERIFY.md).

```ts
import {
  MemoryNonceStore,
  REMOTE_VERIFIER_NONCE_HEADER,
  signRemoteVerifierResponse,
  verifyRemoteVerifierRequest,
} from "@josepanz/guardian-core";
import { randomBytes } from "node:crypto";

// Lado del integrador: verifica el pedido de guardian y firma la respuesta.
const shared = randomBytes(32); // el mismo secreto que se registró en la fuente remote_verifier
const nonces = new MemoryNonceStore(() => Math.floor(Date.now() / 1000));

export async function handleVerify(input: {
  host: string;
  target: string;
  contentType: string;
  authorization: string;
  body: Uint8Array;
}) {
  const now = Math.floor(Date.now() / 1000);
  const call = { method: "POST", target: input.target, host: input.host };
  const verified = verifyRemoteVerifierRequest({
    shared,
    call,
    contentType: input.contentType,
    body: input.body,
    authorization: input.authorization,
    now,
  });
  if (!(await nonces.consume(`gdn:${verified.nonce}`, 600))) throw new Error("REPLAYED_NONCE");

  const body = new TextEncoder().encode(
    JSON.stringify({ subject: "user-42", claims: { roles: ["support"] } }),
  );
  const signed = signRemoteVerifierResponse({
    shared,
    call,
    contentType: "application/json",
    body,
    requestNonce: verified.nonce,
    ts: now,
  });
  return {
    body,
    headers: {
      "content-type": "application/json",
      authorization: signed.authorization,
      [REMOTE_VERIFIER_NONCE_HEADER]: signed.requestNonceHeader,
    },
  };
}
```

### 9.3.13 Post-cuántico (híbrido y PQ)

Tres perfiles en `PROFILE_REGISTRY` ([PQ-PROFILES](../../spec/PQ-PROFILES.md)):

| Perfil    | Firmas exigidas       | KEM de sobres (GHE-1) | Firma de larga vida |
| --------- | --------------------- | --------------------- | ------------------- |
| `classic` | `ES256`               | ninguno               | ninguna             |
| `hybrid`  | `ES256` + `ML-DSA-65` | `xwing`               | `SLH-DSA-SHA2-128s` |
| `pq`      | `ML-DSA-65`           | `mlkem1024`           | `SLH-DSA-SHA2-128s` |

- Política: `validatePolicy(policy)` (falla cerrado con un perfil desconocido) y `resolveProfile(policy, { tenant, client })` con precedencia `clients[tenant][client]` > `tenants[tenant]` > `default` > `classic`.
- Firma: `signJwsJson(payload, typ, es, pq)` (JWS JSON con las dos firmas), `signJwsCompact`, `signJwsCompactPqs`; verificación `verifyJws({ token, profile, keys })`, donde el perfil del **verificador** define qué firmas se exigen: un token solo ES256 no pasa un verificador `hybrid`.
- ML-DSA-65: `mldsa65GenerateSeed()`, `mldsa65KeyPairFromSeed(seed)`, `mldsa65Sign`, `mldsa65Verify`. SLH-DSA: `slhdsa128sKeygen/Sign/Verify`.
- Sobres de cifrado a clave pública (GHE-1): `gheGenerateKeyPair(kemId)`, `gheSeal({ kemId, recipientPublicKey, plaintext, context })`, `gheOpen({ envelope, recipientPrivateKey, context })`, con `xwingEncapsulate/Decapsulate` y `mlkemKeygen/Encaps/Decaps` debajo. `detectNativePq()` informa si el Node en uso trae ML-DSA/ML-KEM nativo; si no, se usa una implementación en JS.
- GRS-1 también firma con `mldsa65`.

```ts
import { generateKeyPairSync } from "node:crypto";
import {
  mldsa65GenerateSeed,
  mldsa65KeyPairFromSeed,
  signJwsJson,
  verifyJws,
} from "@josepanz/guardian-core";

const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
const jwk = ec.publicKey.export({ format: "jwk" });
const seed = mldsa65GenerateSeed();
const pqPublic = mldsa65KeyPairFromSeed(seed).publicKey;

const payload = new TextEncoder().encode(JSON.stringify({ sub: "user-1" }));
const token = signJwsJson(
  payload,
  "at+jwt",
  { kid: "es-1", privateKey: ec.privateKey },
  { kid: "pq-1", seed },
);

const verified = verifyJws({
  token,
  profile: "hybrid",
  keys: (kid) =>
    kid === "es-1"
      ? {
          alg: "ES256",
          x: Buffer.from(jwk.x ?? "", "base64url"),
          y: Buffer.from(jwk.y ?? "", "base64url"),
        }
      : kid === "pq-1"
        ? { alg: "ML-DSA-65", publicKey: pqPublic }
        : undefined,
});
console.log(verified.algorithms); // ["ES256", "ML-DSA-65"]
```

Los **access tokens del auth-server** bajo estos perfiles se verifican con `verifyTokenProfile` y `createRemoteProfileVerifier` (ver [9.3.7](#937-jwt-jwks-y-verificación-de-access-tokens)): arman las claves desde la JWKS (`EC` y `AKP`), exigen las firmas del perfil y validan los claims. `jwksVerifyKeys(jwks)` da el resolvedor de claves para `verifyJws`.

El caso paso a paso del perfil híbrido está en [11-casos.md](11-casos.md).

### 9.3.14 CLI `guardian-keyceremony`

El paquete instala el binario `guardian-keyceremony` (ceremonia de master key: [SSS-1](../../spec/SSS-1.md) y GKB-1). Los secretos se imprimen una vez y no se escriben a disco salvo con `--out`/`--out-dir` (archivos `0600`, sin sobrescribir); cada acción se audita por stderr.

```text
guardian-keyceremony generate     [--bytes N] [--out ARCHIVO]
guardian-keyceremony split        --mode shamir|xor --n N [--k K] (--generate [--bytes N] | --secret-stdin) [--out-dir DIR]
guardian-keyceremony combine      --mode shamir|xor [--share X ...] [--expected-kcv HEX] [--out ARCHIVO]   # shares por stdin, uno por línea
guardian-keyceremony verify-kcv   --kcv HEX [--key-hex HEX]                                                # o la clave en hex por stdin
```

```bash
pnpm exec guardian-keyceremony generate --out ./root-v1.hex
pnpm exec guardian-keyceremony split --mode shamir --n 5 --k 3 --generate --out-dir ./shares
```

El procedimiento operativo completo (quién custodia cada parte, cuándo rotar) está en [12-operacion.md](12-operacion.md).

### 9.3.14b Atributos extensibles del token (`principalAttributes`)

Los campos extensibles que el tenant declara con `claim` y scope salen en el access token bajo el objeto `ext` ([15.2.5](15-extender-guardian.md)). `principalAttributes(principal)` los lee de forma **cautelosa y tipada**: devuelve un objeto **sin prototipo** con solo valores planos (texto, número, booleano) o listas de textos, ignora nombres no válidos y descarta objetos anidados, listas mixtas, números no finitos, textos de más de 1000 caracteres y listas de más de 50 ítems. `attributeAs.string|number|boolean|list(attrs, nombre)` devuelve el valor solo si es del tipo pedido. `ATTRIBUTES_CLAIM` vale `"ext"`. `guardian-express` y `guardian-nestjs` lo reexportan.

```ts
import { attributeAs, principalAttributes, type Principal } from "@josepanz/guardian-core";

export function areaDe(principal: Principal): string {
  return attributeAs.string(principalAttributes(principal), "dept") ?? "sin-area";
}
```

El valor lo firmó guardian, pero igual conviene **validarlo al usarlo** (un `enum` puede ampliarse con el tiempo) y no tomar decisiones de autorización con atributos: para eso están los permisos.

### 9.3.14c Tokens de atestación de app (`principalAttestation`)

`principalAttestation(principal)` devuelve `{ platform: "android" | "ios", verdict: "pass" | "fail" }` para un token del [grant de atestación](05-flujos.md#521-grant-de-atestación-de-app), o `undefined` si no lo es. Exigí `verdict === "pass"`: `fail` es un token de un cliente en `shadow`, que no prueba nada. `guardian-express` y `guardian-nestjs` lo reexportan.

### 9.3.15 Pipeline de acceso (`./access`)

Es el motor que usan los adapters: `CredentialExtractor` (lee la credencial del request) → `CredentialVerifier` (verifica) → `PrincipalResolver` (arma el `Principal`). El subpath `@josepanz/guardian-core/access` reexporta solo piezas puras (apto para navegador, por ejemplo `permissionMatches`). El `Principal` tiene `kind` (`user` o `client`), `credentialType`, `subject`, `tenant?`, `clientId?`, `scopes`, `permissions`, `acr?`, `amr?`, `authTime?`, `kid?` y `claims`.

Credenciales disponibles (se registran en `credentials`, una por tipo; el tipo es el valor para `accept`):

| Fábrica                                                        | Tipo (`accept`) | Cómo viaja                | Opciones principales                                                                                                                                       |
| -------------------------------------------------------------- | --------------- | ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `jwtCredential(opts)`                                          | `bearer`        | `Authorization: Bearer`   | `RemoteJwksOptions` (9.3.7), `permissionsClaim?` (default `permissions`), `confirmation?` (DPoP/mTLS), `profile?` (`classic` por defecto, `hybrid` o `pq`) |
| `introspectionCredential(opts)`                                | `bearer`        | `Authorization: Bearer`   | `introspectionUrl`, `clientAuth`, `issuer?`, `audience?`, `cacheTtlSeconds?` (default 30, máx 60), `confirmation?`                                         |
| `apiKeyCredential(opts)`                                       | `api_key`       | `x-api-key`               | `ring`, `statusUrl`, `validatorAuth`, `prefix?` (`gdn`), `header?`, `cacheTtlSeconds?`                                                                     |
| `basicCredential(opts)`                                        | `basic`         | `Authorization: Basic`    | `ring`, `directory` (`ClientSecretDirectory`), `cacheTtlSeconds?`                                                                                          |
| `grsCredential(opts)`                                          | `grs1`          | `Authorization: GRS1-...` | `keys` (resolver por `kid`), `store` (`NonceStore`), `describe?` (scopes y tenant por `kid`), `skewSeconds?`                                               |
| `remoteApiKeyCredential(client, { prefix?, header? })`         | `api_key`       | `x-api-key`               | Delega en el auth-server (`RemoteCredentialClient`)                                                                                                        |
| `remoteBasicCredential(client)`, `remoteGrsCredential(client)` | `basic`, `grs1` | igual                     | Delegan en el auth-server                                                                                                                                  |

Usá **un** verificador por tipo (`jwtCredential` o `introspectionCredential`, no ambos: los dos son `bearer`). Las opciones HTTP comunes (`fetch`, `timeoutMs`, `allowInsecureHttp`) valen para todas las que llaman a la red.

`RemoteCredentialClient` (opciones `verifyUrl`, `validatorAuth`, `cacheTtlSeconds?` con máximo 60, más las HTTP) llama a `POST /v1/credentials/verify` con un API Client propio con el scope `credentials:verify`; así el servicio no necesita ninguna master key. `RevocationFeed` (`feedUrl`, `streamUrl?`, `validatorAuth`, `targets`, `since?`, `intervalMs?` 5000, `backoff?`, `idleTimeoutMs?` 60000, `onError?`) invalida las cachés al llegar una revocación (polling con push SSE opcional); `start()` lo inicia y `stop()` lo detiene. `defineCredential({ extractor, verifier, resolver })` agrega un tipo propio.

`grsRawBodyMiddleware({ limitBytes })` captura el cuerpo crudo (necesario para el hash de GRS-1 con cuerpos no JSON) y `rawBodySaver` es el `verify` de `express.json`.

Política declarativa: `leaf`, `anyOf`, `allOf` y `evaluatePolicy`; deny por defecto (una política vacía no deja pasar). Los requisitos de una hoja (`Requirement`): `permissions` (todos), `scopes` con `scopeMatch` (`all` o `any`), `acr`, `maxAge` (segundos), `authenticated`, y `accept` (tipos de credencial permitidos). Niveles de `acr`: `urn:guardian:acr:1` (un factor), `urn:guardian:acr:2` (MFA), `urn:guardian:acr:3` (resistente a phishing).

## 9.4 `@josepanz/guardian-nestjs`

**Cuándo usarla.** Tu API es NestJS (>=10) y debe aceptar tokens del auth-server, API keys, Basic o requests firmadas, con autorización por permisos/scopes y step-up.

**Cuándo no.** Si tu API es Express puro, usá `guardian-express`. Si solo llamás a otras APIs, `guardian-client`.

**Cómo funciona.** `GuardianModule.forRoot(...)` registra un guard **global** que falla cerrado: toda ruta debe declarar `@Public()` o una exigencia (`@Authenticated()`, `@RequirePermissions`, `@RequireScopes`, `@RequireAnyScope`, `@RequireAcr`, `@Policy`/`anyOf`/`allOf`). Una ruta sin declaración responde 403.

### Opciones del módulo

| Opción        | Tipo                             | Default                  | Efecto                                                                                                                          |
| ------------- | -------------------------------- | ------------------------ | ------------------------------------------------------------------------------------------------------------------------------- |
| `credentials` | `RegisteredCredential[]`         | obligatoria              | Tipos de credencial aceptados (9.3.15). Lista vacía: el módulo no arranca (`GUARDIAN_NO_CREDENTIALS_CONFIGURED`)                |
| `now`         | `() => number`                   | reloj del sistema        | Reloj en segundos Unix (pruebas)                                                                                                |
| `global`      | `boolean`                        | `true`                   | Con `false` no registra el guard global: lo aplicás con `@UseGuards(GuardianGuard)`                                             |
| `mode`        | `'off' \| 'shadow' \| 'enforce'` | `'enforce'`              | Modo de aplicación ([9.6.2](#962-modos-off-shadow-y-enforce-y-clientes-permitidos)). Con un valor inválido el módulo no arranca |
| `log`         | `(e: GuardianLogEvent) => void`  | JSON por línea en stderr | Destino de los eventos de `shadow` (sin secretos ni tokens)                                                                     |

`forRootAsync({ imports?, inject?, useFactory, global? })` toma las opciones de una factory (por ejemplo del `ConfigService`).

### Decorators

| Decorator                                      | Efecto                                                                                                                                              |
| ---------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@Public()`                                    | Sin autenticación                                                                                                                                   |
| `@Authenticated()`                             | Basta con una identidad válida                                                                                                                      |
| `@RequirePermissions('a:b', ...)`              | La identidad debe tener todos los permisos (comodín `recurso:*`)                                                                                    |
| `@RequireScopes('a:b', ...)`                   | Todos los scopes (clientes M2M); `@RequireAnyScope(...)` con alguno                                                                                 |
| `@RequireResourcePermissions(aud, 'a:b', ...)` | Token emitido para el recurso `aud` **y** con todos esos permisos del catálogo de ese recurso (gramática ampliada, comodín final `orders:*`)        |
| `@RequireAcr(acr, maxAge?)`                    | Step-up RFC 9470: `acr` mínimo y autenticación reciente; si no alcanza, 401 con `WWW-Authenticate: Bearer error="insufficient_user_authentication"` |
| `@AcceptCredentials('api_key', ...)`           | Limita los tipos de credencial aceptados en la ruta                                                                                                 |
| `@anyOf(alt1, alt2)` / `@allOf(...)`           | Varias alternativas (`accept`, `permissions`, `scopes`, `acr`, ...): usuario **o** cliente                                                          |
| `@Policy(node)`                                | Política armada con `leaf/anyOf/allOf` del core                                                                                                     |
| `@AccessMode('shadow')`                        | Modo de la ruta o clase (`off`, `shadow`, `enforce`); método > clase > módulo                                                                       |
| `@AllowedClients('svc-a', ...)`                | Clientes M2M permitidos; el del método **reemplaza** al de la clase; sin argumentos = nadie                                                         |
| `@OptionalPrincipal()`                         | Como `@CurrentPrincipal()` pero `undefined` si no hay identidad (modo `off`, o `shadow` con verificación fallida)                                   |
| `@CurrentPrincipal()`                          | Inyecta el `Principal`                                                                                                                              |

Códigos HTTP: 401 sin credencial o inválida, 403 sin permiso, 503 si una dependencia crítica (JWKS, store de nonces, validador remoto) no responde. `toHttpException(err)` traduce un `AccessError` a la excepción de Nest.

### Subpaths

| Subpath     | Qué agrega                                                                                                                                                                                                                |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/captcha`  | `GuardianCaptchaModule.forRoot({ siteverifyUrl, secret, mode?, log?, ...http })` y `@RequireCaptcha()` (token en `X-Captcha-Token`; 401 si no valida, 503 si el servidor no responde)                                     |
| `/mfa`      | `@StepUp({ acr?, maxAge? })` y `StepUpGuard`: step-up sobre la identidad que dejó otro guard o Passport                                                                                                                   |
| `/passport` | `GuardianPassportStrategy(pipeline, { name?, policy? })`: una clase para todos los tipos de credencial. `passport` es peer opcional                                                                                       |
| `/bff`      | `GuardianBffModule.forRoot(BffOptions)`: monta `GET /v1/session`, `GET /v1/session/csrf`, `POST /v1/session/refresh` y `POST /v1/session/logout` (todas `@Public()`; la identidad la valida el BFF contra el auth-server) |

### Ejemplo punta a punta: API NestJS protegida

Sale de `examples/node-nestjs`. Pasos: 1) `.npmrc` y `pnpm add @josepanz/guardian-nestjs @nestjs/common @nestjs/core @nestjs/platform-express reflect-metadata rxjs`; 2) módulo; 3) controlador; 4) arrancar; 5) probar.

`app.module.ts`:

```ts
import { Module } from "@nestjs/common";
import {
  GuardianModule,
  RemoteCredentialClient,
  jwtCredential,
  remoteApiKeyCredential,
} from "@josepanz/guardian-nestjs";

const issuer = process.env.GUARDIAN_ISSUER ?? "http://localhost:3000";
const insecure = issuer.startsWith("http://"); // solo desarrollo local; en producción, https

// API key GAK-1: se verifica en el auth-server (`POST /v1/credentials/verify`). Este servicio se
// autentica con un API Client propio que tiene el scope `credentials:verify`.
const apiKeys = new RemoteCredentialClient({
  verifyUrl: `${issuer}/v1/credentials/verify`,
  validatorAuth: {
    authorization: `Basic ${Buffer.from(
      `${process.env.GUARDIAN_VALIDATOR_ID ?? ""}:${process.env.GUARDIAN_VALIDATOR_SECRET ?? ""}`,
    ).toString("base64")}`,
  },
  allowInsecureHttp: insecure,
});

@Module({
  imports: [
    GuardianModule.forRoot({
      credentials: [
        jwtCredential({
          jwksUri: `${issuer}/.well-known/jwks.json`,
          issuer,
          audience: process.env.GUARDIAN_AUDIENCE ?? `${issuer}/v1/client`,
          allowInsecureHttp: insecure,
        }),
        remoteApiKeyCredential(apiKeys, { prefix: process.env.GUARDIAN_API_KEY_PREFIX ?? "gdn" }),
      ],
    }),
  ],
})
export class AppModule {}
```

`orders.controller.ts`:

```ts
import { Controller, Get } from "@nestjs/common";
import {
  AcceptCredentials,
  CurrentPrincipal,
  Public,
  RequireAcr,
  RequirePermissions,
  RequireScopes,
  anyOf,
  type Principal,
} from "@josepanz/guardian-nestjs";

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

  /** Un usuario con permiso O un cliente máquina (client_credentials) con el scope. */
  @Get("reports")
  @anyOf({ permissions: ["reports:read"] }, { scopes: ["reports:read"] })
  reports(@CurrentPrincipal() who: Principal): { kind: string } {
    return { kind: who.kind };
  }

  /** API key GAK-1 de un integrador (`x-api-key`), con el scope. */
  @Get("exports")
  @AcceptCredentials("api_key")
  @RequireScopes("exports:read")
  exportOrders(@CurrentPrincipal() who: Principal): { client: string; kid: string | undefined } {
    return { client: who.subject, kid: who.kid };
  }

  /** Step-up: exige MFA y autenticación de hace menos de 15 min. */
  @Get("orders/refund")
  @RequireAcr("urn:guardian:acr:2", 900)
  refund(): { ok: true } {
    return { ok: true };
  }
}
```

`main.ts`:

```ts nocheck
import "reflect-metadata";
import { NestFactory } from "@nestjs/core";
import { grsRawBodyMiddleware } from "@josepanz/guardian-nestjs";
import { AppModule } from "./app.module.js";

const app = await NestFactory.create(AppModule);
// Solo si la API acepta requests firmadas con GRS-1 con cuerpo no JSON (multipart, binario).
app.use(grsRawBodyMiddleware({ limitBytes: 1_048_576 }));
await app.listen(Number(process.env.PORT ?? 4000));
```

Probar (el cliente `orders-api` se da de alta en el auth-server con `audience` `https://auth.example.com/v1/client`; ver [05-flujos.md](05-flujos.md)):

```bash
# Sin token: 401. Con un token válido de un usuario con orders:read: 200.
curl -i http://localhost:4000/orders
curl -i http://localhost:4000/orders -H "Authorization: Bearer $ACCESS_TOKEN"
# Cliente máquina con scope reports:read (client_credentials):
curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials \
  -d scope=reports:read http://localhost:3000/oauth2/token
curl -i http://localhost:4000/reports -H "Authorization: Bearer $M2M_TOKEN"
# API key de un integrador:
curl -i http://localhost:4000/exports -H "x-api-key: $API_KEY"
# Sin MFA reciente: 401 con WWW-Authenticate ... insufficient_user_authentication
curl -i http://localhost:4000/orders/refund -H "Authorization: Bearer $ACCESS_TOKEN"
```

Passport y BFF (fragmentos, requieren que el resto de la app exista):

```ts nocheck
import { GuardianBffModule } from "@josepanz/guardian-nestjs/bff";
import { GuardianCaptchaModule, RequireCaptcha } from "@josepanz/guardian-nestjs/captcha";
import { GuardianPassportStrategy } from "@josepanz/guardian-nestjs/passport";

// imports: [GuardianBffModule.forRoot({ authServerUrl, clientAuth, allowedOrigins, csrf: { ring, version: 1 } })]
// imports: [GuardianCaptchaModule.forRoot({ siteverifyUrl: `${issuer}/captcha/v1/siteverify`, secret })]  y  @RequireCaptcha() en la ruta
// passport.use("guardian", new GuardianPassportStrategy(pipeline))   // pipeline: inyectable con GUARDIAN_PIPELINE
```

## 9.5 `@josepanz/guardian-express`

**Cuándo usarla.** Tu API es Express (>=4) o Connect. Mismos controles que `guardian-nestjs`, como middlewares.

**Diferencia clave.** Express no tiene deny global: **cada ruta protegida monta su middleware**; una ruta sin middleware queda pública. Una política vacía deniega.

`createGuardian({ credentials, now?, mode?, log? })` devuelve un `Guardian` (`mode`: `off` | `shadow` | `enforce`, default `enforce`; ver [9.6.2](#962-modos-off-shadow-y-enforce-y-clientes-permitidos)):

| Miembro                                         | Efecto                                                                                     |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------ |
| `pipeline`                                      | El `GuardianPipeline` (para Passport u otros usos)                                         |
| `protect(policy)`                               | Middleware para una política armada con `leaf/anyOf/allOf` del core                        |
| `authenticated(accept?)`                        | Basta con estar autenticado (con cualquier credencial registrada o con las indicadas)      |
| `requirePermissions(...p)`                      | Todos los permisos                                                                         |
| `requireResourcePermissions(aud, ...p)`         | Token emitido para el recurso `aud` y con todos esos permisos del catálogo del recurso     |
| `requireScopes(...s)` / `requireAnyScope(...s)` | Todos los scopes / alguno                                                                  |
| `requireAcr(acr, maxAge?)`                      | Step-up RFC 9470                                                                           |
| `anyOf(...alts)` / `allOf(...alts)`             | Alternativas (usuario o cliente)                                                           |
| `with({ mode?, allowedClients? })`              | Variante con modo y/o clientes M2M permitidos propios (`g.with({...}).requireScopes(...)`) |

Helpers: `currentPrincipal(req)` (lanza si no hay identidad), `getPrincipal(req)` (puede ser `undefined`), `setPrincipal`, `deny(res, error)`. Subpaths `/captcha` (`captcha({ siteverifyUrl, secret, mode?, log? })`), `/mfa` (`stepUp({ acr, maxAge })`), `/passport` (`GuardianPassportStrategy`) y `/bff` (`bff(options)`): `app.use("/v1/session", bff({...}))` atiende `GET /`, `GET /csrf`, `POST /refresh` y `POST /logout` con `Cache-Control: no-store` y sin tokens en el cuerpo. Montá `captcha` **después** de CSRF/Origin para no quemar un token de un solo uso con un request inválido.

### Ejemplo punta a punta: API Express

Sale de `examples/node-express`. Instalación: `pnpm add @josepanz/guardian-express express`.

```ts
import express from "express";
import {
  createGuardian,
  currentPrincipal,
  grsRawBodyMiddleware,
  jwtCredential,
  rawBodySaver,
} from "@josepanz/guardian-express";
import { captcha } from "@josepanz/guardian-express/captcha";

const issuer = process.env.GUARDIAN_ISSUER ?? "http://localhost:3000";

const guardian = createGuardian({
  credentials: [
    jwtCredential({
      jwksUri: `${issuer}/.well-known/jwks.json`,
      issuer,
      audience: process.env.GUARDIAN_AUDIENCE ?? `${issuer}/v1/client`,
      allowInsecureHttp: issuer.startsWith("http://"), // solo desarrollo local
    }),
  ],
});

const app = express();
// Cuerpo crudo para GRS-1: antes de los parsers (multipart/binario) y `verify` en JSON/urlencoded.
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

// Formulario público protegido por captcha (siteverify del auth-server).
app.post(
  "/contact",
  captcha({
    siteverifyUrl: `${issuer}/captcha/v1/siteverify`,
    secret: process.env.CAPTCHA_SECRET ?? "",
    allowInsecureHttp: issuer.startsWith("http://"),
  }),
  (_req, res) => {
    res.status(202).end();
  },
);

app.listen(Number(process.env.PORT ?? 4001));
```

Probar:

```bash
curl -i http://localhost:4001/orders                                  # 401
curl -i http://localhost:4001/orders -H "Authorization: Bearer $ACCESS_TOKEN"
curl -i -X POST http://localhost:4001/contact -H "X-Captcha-Token: $CAPTCHA_TOKEN"
```

BFF para una SPA (sesión por cookies HttpOnly):

```ts
import { randomBytes } from "node:crypto";
import express from "express";
import { KeyRing } from "@josepanz/guardian-core";
import { bff } from "@josepanz/guardian-express/bff";

const ring = new KeyRing([
  {
    version: 1,
    root: Buffer.from(process.env.BFF_CSRF_ROOT_HEX ?? randomBytes(32).toString("hex"), "hex"),
    state: "active",
  },
]);

const app = express();
app.use(
  "/v1/session",
  bff({
    authServerUrl: "https://auth.example.com",
    clientAuth: {
      authorization: `Basic ${Buffer.from(`${process.env.BFF_CLIENT_ID ?? ""}:${process.env.BFF_CLIENT_SECRET ?? ""}`).toString("base64")}`,
    },
    allowedOrigins: ["https://app.example.com"],
    csrf: { ring, version: 1 },
  }),
);
app.listen(4002);
```

El flujo completo del BFF (login, callback, refresh) está en [05-flujos.md](05-flujos.md) y el caso de SPA con BFF paso a paso en [11-casos.md](11-casos.md).

### Permisos de recurso (`requireResourcePermissions`)

Si tu API está registrada como **recurso** en guardian ([04b, sección 22](04b-api-administracion.md#22-recursos-apis-y-permisos-de-aplicación-por-tenant-oleada-18b)), el access token pedido para ella lleva `aud` = tu identificador y `permissions` con los permisos de ESE recurso. Dos piezas, las dos fallan cerradas:

1. **`aud`**: `jwtCredential({ audience })` ya rechaza (401) un token cuyo `aud` no incluye tu identificador. `requireResourcePermissions(audience, ...)` lo vuelve a exigir en la ruta (403 `AUDIENCE_MISMATCH` en los logs, `forbidden` en la respuesta), por si la misma API acepta tokens de varios recursos.
2. **`permissions`**: todos los permisos pedidos deben estar en el claim. Usa la gramática de recurso: 1 a 4 segmentos `[a-z0-9_-]`, comodín `*` solo al final y por prefijo (`orders:*` cubre `orders:read` y `orders:items:read`, nunca `ordersx:read`). **No** es el matcher de `requirePermissions` (que mantiene la gramática de dos segmentos de la administración): usá `requireResourcePermissions` para permisos de tu catálogo.

Express:

```ts
import express from "express";
import { createGuardian, currentPrincipal, jwtCredential } from "@josepanz/guardian-express";

const issuer = "https://auth.example.com";
const audience = "https://api.example.com"; // el identificador del recurso en guardian

const guardian = createGuardian({
  credentials: [jwtCredential({ jwksUri: `${issuer}/.well-known/jwks.json`, issuer, audience })],
});

const app = express();

app.get("/orders", guardian.requireResourcePermissions(audience, "orders:read"), (req, res) => {
  res.json({ subject: currentPrincipal(req).subject });
});

app.delete(
  "/orders/:id",
  guardian.requireResourcePermissions(audience, "orders:write", "orders:items:read"),
  (_req, res) => {
    res.status(204).end();
  },
);
```

NestJS:

```ts
import { Controller, Get } from "@nestjs/common";
import { RequireResourcePermissions } from "@josepanz/guardian-nestjs";

const AUDIENCE = "https://api.example.com";

@Controller("orders")
export class OrdersController {
  @Get()
  @RequireResourcePermissions(AUDIENCE, "orders:read")
  list(): string[] {
    return [];
  }
}
```

Con `anyOf`/`allOf`/`protect` la hoja acepta los mismos campos: `leaf({ audience, resourcePermissions: ["orders:read"] })`. Una hoja con solo `audience` sigue siendo vacía (deny por defecto): hace falta al menos un permiso, scope o `authenticated`. Sin las librerías (cualquier backend): [11.10](11-casos.md#1110-app-de-servicios-con-api-backoffice-y-móvil).

## 9.6 `@josepanz/guardian-client`

**Cuándo usarlo.** Un servicio backend llama a una API protegida (con guardian o cualquiera que acepte esos esquemas) y necesita autenticación saliente: Basic, API key, Bearer, OAuth `client_credentials` con caché, o requests firmadas GRS-1.

**Cuándo no.** En el navegador (usá `guardian-react`; un secreto de cliente nunca va a un front). No hace caching de respuestas.

`createClient(options)` devuelve un `GuardianClient` con `request(path, init?)`, que devuelve un `Response` de `fetch`.

| Opción `GuardianClientOptions`     | Tipo           | Default        | Efecto                                                                              |
| ---------------------------------- | -------------- | -------------- | ----------------------------------------------------------------------------------- |
| `baseUrl`                          | `string`       | obligatoria    | Origen de la API. `https` obligatorio salvo `allowInsecureHttp`                     |
| `auth`                             | `AuthStrategy` | obligatoria    | Estrategia de autenticación (abajo)                                                 |
| `fetch`                            | `FetchFn`      | `fetch` global | Inyectable (pruebas)                                                                |
| `timeoutMs`                        | `number`       | 10000          | Timeout por intento                                                                 |
| `retry.retries`                    | `number`       | 2              | Reintentos adicionales (solo métodos idempotentes: GET, HEAD, OPTIONS, PUT, DELETE) |
| `retry.baseDelayMs` / `maxDelayMs` | `number`       | 100 / 5000     | Backoff exponencial con jitter; respeta `Retry-After`                               |
| `allowInsecureHttp`                | `boolean`      | `false`        | Permite `http:` (solo desarrollo local)                                             |

`request` acepta `method` (default `GET`), `headers` y `body` (cualquier cuerpo de `fetch`: string, bytes, `URLSearchParams`, `FormData`, `Blob`). Reintenta ante error de red y 429/502/503/504; un 401 con credencial cacheada se reintenta **una** vez tras invalidarla. No sigue redirecciones (`redirect: "error"`) y rechaza una ruta que cambie el host (`CROSS_ORIGIN_PATH`, anti-SSRF). Errores: `INSECURE_BASE_URL`, `REQUEST_FAILED`.

| Estrategia                                 | Qué hace                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| ------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `none()`                                   | No agrega credenciales                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `basic(clientId, secret)`                  | `Authorization: Basic` (el `clientId` no puede contener `:`)                                                                                                                                                                                                                                                                                                                                                                                                    |
| `apiKey(key, header = "x-api-key")`        | API key GAK-1                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `bearer(token \| () => string)`            | Bearer fijo o proveedor (p. ej. leído de un gestor de secretos)                                                                                                                                                                                                                                                                                                                                                                                                 |
| `clientCredentials(opts)`                  | OAuth `client_credentials`: `tokenUrl`, `clientId`, `clientSecret`, `scope?`, `audience?`, `authMethod?` (`basic` o `post`, default `basic`), `refreshSkewSeconds?` (30), `fetch?`, `timeoutMs?` (5000), `allowInsecureHttp?`. Caché y renovación antes de vencer, single-flight                                                                                                                                                                                |
| `appAttestation(opts)`                     | Grant de [atestación de app](05-flujos.md#521-grant-de-atestación-de-app): `baseUrl`, `clientId`, `prove(challenge)` (en iOS puede devolver `clientDataHash`, que viaja como `client_data_hash`), `scope?`, `audience?`, `dpop?` (un `DpopSigner`: token ligado y `Authorization: DPoP` con prueba por request), `refreshSkewSeconds?` (30), `fetch?`, `timeoutMs?`, `allowInsecureHttp?`. Caché y single-flight. Sin caché: `requestAppAttestationToken(opts)` |
| `grs1({ kid, key, signedHeaders?, now? })` | Firma GRS-1 del cuerpo crudo de cualquier content-type; `key` es un `GrsSignKey`                                                                                                                                                                                                                                                                                                                                                                                |
| `composite(a, b, ...)`                     | Combina estrategias (p. ej. `apiKey` + `grs1`); dos que escriban `authorization` fallan (`CONFLICTING_AUTH_STRATEGIES`)                                                                                                                                                                                                                                                                                                                                         |

Errores de `clientCredentials`: `TOKEN_ENDPOINT_UNREACHABLE`, `TOKEN_REQUEST_FAILED`, `TOKEN_RESPONSE_INVALID`, `INSECURE_TOKEN_URL`.

**DPoP en `appAttestation`** (desde 1.16.0). Con `dpop: createDpopSigner()` (de `@josepanz/guardian-core`, reexportado acá) el canje lleva la cabecera `DPoP` (`htm: POST`, `htu` = URL del token endpoint), el token sale ligado (`cnf.jkt`) y cada request saliente va con `Authorization: DPoP <token>` y una prueba nueva con `ath`. Si el servidor responde `use_dpop_nonce` con `DPoP-Nonce`, el canje se reintenta **una** vez con ese nonce. Con `dpop`, una respuesta que no sea `token_type: DPoP` es `TOKEN_RESPONSE_INVALID` (no se acepta un token sin ligar). `createDpopSigner({ privateKey? })` usa una clave EC P-256 (efímera si no se pasa; otra curva es `DPOP_KEY_NOT_P256`); una app con la clave en hardware implementa la interfaz `DpopSigner` (`jkt` y `proof({ htm, htu, nonce?, ath? })`). Los nonces DPoP que pida un **resource server** no se manejan todavía: la estrategia firma sin nonce.

```ts
import {
  appAttestation,
  createClient,
  createDpopSigner,
  type AppAttestationProof,
} from "@josepanz/guardian-client";

// La da la app: Play Integrity (Android) o App Attest (iOS) sobre el desafío.
declare function nativeAttestation(challenge: string): Promise<AppAttestationProof>;

const catalog = createClient({
  baseUrl: "https://api.example.com",
  auth: appAttestation({
    baseUrl: "https://auth.example.com",
    clientId: "app-oficial",
    prove: (challenge) => nativeAttestation(challenge), // Play Integrity / App Attest de la app
    dpop: createDpopSigner(),
  }),
});
```

### Ejemplo punta a punta: servicio M2M

```ts
import { clientCredentials, createClient, grs1 } from "@josepanz/guardian-client";

// 1) OAuth client_credentials: el token se cachea y se renueva solo.
const orders = createClient({
  baseUrl: "https://api.example.com",
  auth: clientCredentials({
    tokenUrl: "https://auth.example.com/oauth2/token",
    clientId: process.env.GUARDIAN_CLIENT_ID ?? "",
    clientSecret: process.env.GUARDIAN_CLIENT_SECRET ?? "", // desde el gestor de secretos
    scope: "orders:read",
  }),
});

// 2) Requests firmadas GRS-1 con una clave HMAC compartida.
const signed = createClient({
  baseUrl: "https://api.example.com",
  auth: grs1({
    kid: process.env.GUARDIAN_KID ?? "",
    key: { alg: "hmac", key: Buffer.from(process.env.GUARDIAN_HMAC_KEY ?? "", "base64url") },
  }),
});

export async function main(): Promise<void> {
  const list = await orders.request("/v1/orders");
  console.log(list.status);
  const created = await signed.request("/v1/orders", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ sku: "A-1", qty: 2 }),
  });
  console.log(created.status);
}
```

Probar (la misma llamada con curl, para comparar):

```bash
TOKEN=$(curl -s -u "$GUARDIAN_CLIENT_ID:$GUARDIAN_CLIENT_SECRET" \
  -d grant_type=client_credentials -d scope=orders:read \
  https://auth.example.com/oauth2/token | jq -r .access_token)
curl -i https://api.example.com/v1/orders -H "Authorization: Bearer $TOKEN"
```

## 9.6.1 Reglas de email

Valida emails contra un ruleset de guardian ([`POST /v1/email-rules/evaluate`](04a-api-publica.md#post-v1email-rulesevaluate); scope `email-rules:evaluate` en el API Client). La lógica está en `@josepanz/guardian-core` (`EmailRulesClient`), `@josepanz/guardian-client` trae la variante con las credenciales M2M ya armadas, y `@josepanz/guardian-nestjs` y `@josepanz/guardian-express` la integran como guard/decorador y middleware opcionales.

| Opción `EmailRulesClientOptions`    | Default     | Efecto                                                                                                                                               |
| ----------------------------------- | ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `request`                           | obligatoria | Transporte autenticado `(path, init) => Promise<Response>` (por ejemplo `guardianClient.request`).                                                   |
| `mode`                              | `enforce`   | `off` (no consulta, permite), `shadow` (evalúa y registra, **nunca bloquea**, ni por una falla del servicio) o `enforce`.                            |
| `failMode`                          | `closed`    | Sin respuesta y sin caché: `closed` bloquea, `open` permite.                                                                                         |
| `allowTtlSeconds`, `denyTtlSeconds` | 300, 60     | TTL máximo de un allow y de un deny en la caché LRU (el `cacheTtl` del servidor puede acortarlo). Una `version` nueva del ruleset descarta lo viejo. |
| `staleIfErrorSeconds`               | 3600        | Una entrada vencida se sirve hasta ese tiempo después si el servicio falla (`0` lo desactiva).                                                       |
| `maxEntries`, `timeoutMs`           | 10000, 2000 | Tope de la caché y timeout por consulta (vencido = falla).                                                                                           |
| `log`                               | —           | Recibe eventos `shadow`, `error` y `stale` (ruleset, decisión, motivo, origen). **Nunca recibe el email.**                                           |

`evaluate(ruleset, email)` devuelve `{ decision, reason, matchedBy?, canonicalEmail?, ruleId?, version, source, allowed }` (`source`: `remote`, `cache`, `stale`, `fail-mode` u `off`). `reason` puede ser `alias-not-allowed` (el ruleset rechaza los `+etiqueta`); `matchedBy` (`alias-policy`, `rule`, `default`, `malformed` o `ruleset-suspended`) y `canonicalEmail` son **opcionales** (ausentes con un servidor anterior) y los tipos `EmailRulesMatchedBy` y `EmailRulesReason` se reexportan desde `client`, `nestjs` y `express`. `canonicalEmail` es un dato personal: el log de `shadow` lleva `matchedBy` pero nunca el email ni su forma canónica. La decisión se sigue tomando con `allowed` y no lanza por una falla del servicio: aplica `failMode`. **Hacé caso a `allowed`**, no a `decision` (en `shadow` es siempre `true`). `assertAllowed(ruleset, email)` lanza `EmailNotAllowedError` (`code: "EMAIL_NOT_ALLOWED"`, `status: 422`), un error **genérico** que no dice qué regla ni por qué. Las consultas simultáneas por el mismo (ruleset, email) comparten una sola llamada (single-flight).

```ts
import { basic, createEmailRulesClient } from "@josepanz/guardian-client";

export const emailRules = createEmailRulesClient({
  connection: {
    baseUrl: process.env.GUARDIAN_ISSUER ?? "https://auth.example.com",
    auth: basic(process.env.GUARDIAN_CLIENT_ID ?? "", process.env.GUARDIAN_CLIENT_SECRET ?? ""),
  },
  mode: "shadow", // primero observá; pasá a "enforce" cuando las decisiones te cierren
  failMode: "closed",
  log: (e) => console.info(JSON.stringify(e)), // sin emails
});

const r = await emailRules.evaluate("alta-usuarios", "ana@example.com");
if (!r.allowed) throw new Error("rechazá el alta con un mensaje genérico");
```

### NestJS

```ts
import { Body, Controller, Module, Post } from "@nestjs/common";
import { CheckEmail, EmailRulesModule } from "@josepanz/guardian-nestjs";
import { basic, createEmailRulesClient } from "@josepanz/guardian-client";

const emailRules = createEmailRulesClient({
  connection: {
    baseUrl: "https://auth.example.com",
    auth: basic("mi-cliente", process.env.GUARDIAN_CLIENT_SECRET ?? ""),
  },
  mode: "enforce",
});

@Controller("usuarios")
class UsuariosController {
  @Post()
  @CheckEmail({ ruleset: "alta-usuarios" }) // lee body.email; `field: "query.email"` para otra ubicación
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

El guard **no** es global: se aplica por ruta o clase. Un email no permitido responde `422 {"error":"email_not_allowed"}`; usar el guard sin `@CheckEmail` es un error de configuración (no un pase libre).

### Express

```ts
import express from "express";
import { emailRules as emailRulesMiddleware } from "@josepanz/guardian-express";
import { basic, createEmailRulesClient } from "@josepanz/guardian-client";

const emailRules = createEmailRulesClient({
  connection: {
    baseUrl: "https://auth.example.com",
    auth: basic("mi-cliente", process.env.GUARDIAN_CLIENT_SECRET ?? ""),
  },
  mode: "enforce",
});

const app = express();
app.use(express.json());
app.post(
  "/usuarios",
  emailRulesMiddleware({ client: emailRules, ruleset: "alta-usuarios" }), // lee req.body.email
  (req, res) => {
    res.status(201).json({ ok: true });
  },
);
```

Un email ausente o que no es string se trata como inválido (el servicio lo rechaza como `malformed`). Para otra ubicación pasá `email: (req) => req.query.email`.

## 9.6.2 Modos `off`, `shadow` y `enforce` y clientes permitidos

Sirven para migrar una API **sin cortar el tráfico** y para limitar qué clientes M2M pueden llamar a cada ruta. Sin configurar nada, todo se comporta exactamente como antes (`enforce`, sin restricción de clientes).

| Modo                | Verifica | Rechaza   | Expone el principal                                                  | Registra                  |
| ------------------- | -------- | --------- | -------------------------------------------------------------------- | ------------------------- |
| `enforce` (default) | sí       | sí        | sí                                                                   | no                        |
| `shadow`            | sí       | **nunca** | sí si la verificación pasó; si falló, la request sigue sin principal | sí, un evento por request |
| `off`               | no       | no        | no                                                                   | no                        |

El mismo modo se aplica a la verificación de credenciales y tokens, a la lista de clientes permitidos y al captcha (`@RequireCaptcha()` / `captcha()`); las reglas de email ([9.6.1](#961-reglas-de-email)) ya tenían `off | shadow | enforce` con la misma semántica (`EmailRulesClient({ mode })`). Parseá el valor de tu entorno con `parseGuardianMode(process.env.GUARDIAN_MODE)`: vacío es `enforce` y un valor inválido **lanza al arrancar** (las librerías no leen `process.env` por sí solas).

El evento de `shadow` (`GuardianLogEvent`) es `{ event: "shadow", check, result, reason?, status?, route, credentialType?, clientId?, kid? }`: `check` es `access`, `allowed-clients` o `captcha`; `result`, `allow` o `deny`; `reason`, un código estable (`NO_CREDENTIAL`, `INVALID_CREDENTIAL`, `PERMISSION_DENIED`, `SCOPE_MISSING`, `CLIENT_NOT_ALLOWED`, `CAPTCHA_FAILED`, ...); `status`, el HTTP que habría devuelto `enforce`; `route`, `METHOD /ruta` (la plantilla `/orders/:id` si el framework la expone, nunca la query). **Nunca** lleva tokens, secretos ni el cuerpo. Sin `log`, sale una línea JSON por stderr. No hay métricas propias: para un contador, incrementalo en tu `log`.

**Clientes permitidos.** Solo pasa una identidad de máquina (`kind: "client"`, o sea `sub == client_id`: API key, Basic, GRS-1, `client_credentials`) cuyo `clientId` esté en la lista. Fallo cerrado: lista vacía = nadie; un usuario no pasa aunque su token traiga `client_id`; una entrada vacía o que no sea texto **lanza** al declararla. `enforce` responde un `403` genérico; `shadow` registra y deja pasar (con el principal expuesto, porque la verificación sí pasó).

### NestJS

```ts
import { Controller, Get, Module } from "@nestjs/common";
import {
  AccessMode,
  AllowedClients,
  Authenticated,
  GuardianModule,
  OptionalPrincipal,
  RequireScopes,
  jwtCredential,
  parseGuardianMode,
  type Principal,
} from "@josepanz/guardian-nestjs";
import { GuardianCaptchaModule, RequireCaptcha } from "@josepanz/guardian-nestjs/captcha";

@Controller("reportes")
@AllowedClients("svc-reportes", "svc-facturacion") // por defecto para toda la clase
class ReportesController {
  @Get()
  @RequireScopes("reports:read")
  listar(): string {
    return "svc-reportes y svc-facturacion";
  }

  @Get("internos")
  @AllowedClients("svc-reportes") // el del método REEMPLAZA al de la clase (no se suman)
  @RequireScopes("reports:read")
  internos(): string {
    return "solo svc-reportes";
  }

  @Get("cerrado")
  @AllowedClients() // sin argumentos = nadie
  @Authenticated()
  cerrado(): string {
    return "nunca";
  }

  @Get("legacy")
  @AccessMode("shadow") // solo esta ruta: observar sin bloquear (gana al modo del módulo)
  @Authenticated()
  legacy(@OptionalPrincipal() p?: Principal): string {
    return p?.clientId ?? "anónimo"; // en shadow, sin identidad válida el handler ve undefined
  }
}

@Module({
  imports: [
    GuardianModule.forRoot({
      credentials: [
        jwtCredential({
          jwksUri: "https://auth.example.com/.well-known/jwks.json",
          issuer: "https://auth.example.com",
          audience: "https://auth.example.com/v1/client",
        }),
      ],
      mode: parseGuardianMode(process.env.GUARDIAN_MODE), // "shadow" mientras migrás
      log: (e) => console.info(JSON.stringify({ msg: "guardian-shadow", ...e })),
    }),
    GuardianCaptchaModule.forRoot({
      siteverifyUrl: "https://auth.example.com/captcha/v1/siteverify",
      secret: process.env.CAPTCHA_SECRET ?? "",
      mode: "shadow", // `@AccessMode()` de la ruta también gana acá
    }),
  ],
  controllers: [ReportesController],
})
export class AppModule {}
```

En `shadow`/`off` un handler que usa `@CurrentPrincipal()` falla con `PRINCIPAL_MISSING` si no hubo identidad: usá `@OptionalPrincipal()` en las rutas que vas a migrar. `@AccessMode()` y `@AllowedClients()` también funcionan en el guard que aplicás con `@UseGuards(GuardianGuard)` cuando `global: false`.

### Express

```ts
import express from "express";
import {
  createGuardian,
  getPrincipal,
  parseGuardianMode,
  jwtCredential,
} from "@josepanz/guardian-express";
import { captcha } from "@josepanz/guardian-express/captcha";

const g = createGuardian({
  credentials: [
    jwtCredential({
      jwksUri: "https://auth.example.com/.well-known/jwks.json",
      issuer: "https://auth.example.com",
      audience: "https://auth.example.com/v1/client",
    }),
  ],
  mode: parseGuardianMode(process.env.GUARDIAN_MODE), // default enforce
  log: (e) => console.info(JSON.stringify({ msg: "guardian-shadow", ...e })),
});

const app = express();

// Lista de clientes por ruta: `with()` devuelve un Guardian con esos ajustes; el original no cambia.
app.get(
  "/reportes",
  g.with({ allowedClients: ["svc-reportes", "svc-facturacion"] }).requireScopes("reports:read"),
  (_req, res) => {
    res.json({ ok: true });
  },
);
app.get("/reportes/cerrado", g.with({ allowedClients: [] }).authenticated(), (_req, res) => {
  res.json({ nunca: true }); // vacío = nadie
});

// Modo por ruta: esta observa sin bloquear aunque el resto esté en enforce.
app.get("/legacy", g.with({ mode: "shadow" }).authenticated(), (req, res) => {
  res.json({ cliente: getPrincipal(req)?.clientId ?? "anónimo" });
});

// Captcha con el mismo modo.
app.post(
  "/contacto",
  captcha({
    siteverifyUrl: "https://auth.example.com/captcha/v1/siteverify",
    secret: process.env.CAPTCHA_SECRET ?? "",
    mode: "shadow",
  }),
  (_req, res) => {
    res.status(202).end();
  },
);
```

Un `mode` o una lista inválidos lanzan al armar el middleware (no a mitad de una request). En `off`/`shadow` usá `getPrincipal(req)` (puede ser `undefined`) en vez de `currentPrincipal(req)`, que lanza si no hay identidad.

Migración progresiva paso a paso, con criterios de salida: [10.7](10-modos-de-integracion.md#107-migración-progresiva-off--shadow--enforce).

## 9.7 `@josepanz/guardian-captcha-widget`

**Cuándo usarlo.** Para proteger un formulario con el captcha propio del auth-server (PoW, aritmética, acertijo, slider o gateway a un proveedor externo). El widget corre en un iframe aislado, se comunica por `postMessage` con origen verificado y entrega un token de un solo uso (GCT-1) que tu backend confirma contra `siteverify`. También ofrece una superficie compatible con Turnstile (`createApi`).

**Cuándo no.** Si ya usás un proveedor externo directo (Turnstile, hCaptcha, reCAPTCHA), no necesitás este paquete.

Hay tres formas de consumirlo:

1. **Web component** `<guardian-captcha>` (`defineGuardianCaptcha()`): agrega un `<input type="hidden" name="guardian-captcha-response">` y emite los eventos `gdn-captcha-token`, `gdn-captcha-error` y `gdn-captcha-expired`.
2. **Adapter React** (`@josepanz/guardian-captcha-widget/react`): componente `GuardianCaptcha` (con `ref` expone `execute`, `reset`, `getResponse` e `isExpired`).
3. **Headless** (`@josepanz/guardian-captcha-widget/headless`): solo la lógica, para UIs propias.

También se sirve como script desde el auth-server (`GET /captcha/v1/api.js`, el bundle `./iife`).

Opciones (`WidgetOptions`; en el web component son atributos):

| Opción / atributo                  | Tipo                            | Default                             | Efecto                                                    |
| ---------------------------------- | ------------------------------- | ----------------------------------- | --------------------------------------------------------- |
| `sitekey` / `sitekey`              | `string`                        | obligatoria                         | Sitekey del sitio (se crea en la admin-console o por API) |
| `baseUrl` / `base-url`             | `string`                        | origen de la página (web component) | Origen del servidor de captcha                            |
| `action` / `action`                | `string`                        | —                                   | Etiqueta de la acción (queda en el token)                 |
| `locale` / `locale`                | `string` (BCP 47)               | del servidor                        | Idioma; se envía solo el base (`es-PY` → `es`)            |
| `theme` / `theme`                  | `light`, `dark`, `auto`         | —                                   | Modo del iframe                                           |
| `providerSize` / `provider-size`   | `normal`, `compact`, `flexible` | la del proveedor                    | Tamaño del proveedor externo con `providerRender: "host"` |
| `primary` / `primary`              | `#RRGGBB`                       | —                                   | Color principal (valores inválidos se ignoran)            |
| `radius` / `radius`                | entero 0 a 24                   | —                                   | Radio de borde en px (valores inválidos se ignoran)       |
| `refreshBeforeSeconds`             | `number`                        | —                                   | Pide un token nuevo antes del vencimiento                 |
| `callback`, `onError`, `onExpired` | funciones                       | —                                   | Eventos (en React: `onToken`, `onError`, `onExpired`)     |
| `onInteractive`                    | `(needed) => void`              | —                                   | El captcha necesita a la persona (o dejó de necesitarla)  |

Los tokens de tema son los mismos que los del branding; ver [THEMING.md](../THEMING.md). El tema se valida en el widget, en el servidor y en el iframe, y se aplica solo por CSSOM.

### Estados "verificando" y "completo", pie e idioma

Sin casilla (por ejemplo `clickMode: "never"` con PoW en el escalón 0) el iframe muestra una **tarjeta sobria**: base neutra (blanca con borde gris suave en claro; gris muy oscuro con borde tenue en oscuro), bordes según `radius`.

- **Verificando**: spinner fino del color `primary` y "Verificando que no seas un robot" (en: "Verifying you are human"; pt: "Verificando que você não é um robô").
- **Completo**: escudo con check en verde suave (SVG en línea, sin recursos externos), con una transición corta (≈280 ms) en la que el check se dibuja, y "Verificación completa" (en: "Verification complete"; pt: "Verificação concluída").
- El texto de estado vive en una región `aria-live="polite"` que se conserva entre ambos estados; los íconos son `aria-hidden`.
- Con `prefers-reduced-motion: reduce` el spinner queda estático y el cambio a completo es directo.
- Los estilos van solo por CSSOM y Web Animations (la CSP del iframe es `default-src 'none'` y `style-src 'self'`, sin estilos en línea).

**Tiempo mínimo visible.** El estado verificando dura al menos `widget.minVerifyingMs` del sitio (0 a 3000 ms, default 800; ver [4b §8](04b-api-administracion.md)), también con reduced-motion (evita el parpadeo). El token se entrega a tu página **al terminar la transición**: `callback` / `onToken` llega cuando el iframe ya muestra "completo", así tu UI y la del widget coinciden. En modo `invisible` no hay espera. Con la casilla, el mínimo se cuenta desde el click y el estado final sigue siendo la casilla marcada.

**Pie opcional.** Si el sitio define `widget.footer` (apagado por defecto), debajo aparece en pequeño y gris, por ejemplo "Protegido por Example · Privacidad", con el enlace en una pestaña nueva (`target="_blank"`, `rel="noopener noreferrer"`). Es texto plano validado en el servidor y otra vez en el iframe (nunca HTML del integrador); el enlace solo admite `https`. Para que el enlace abra, el iframe necesita `allow-popups` en su `sandbox`: lo agrega el widget desde esta versión (uno anterior muestra el pie, pero el navegador bloquea el enlace).

**Idioma.** El widget (iframe, web component, React y headless) manda solo el idioma base de `locale` (`es-PY` → `es`, `pt_BR` → `pt`); una etiqueta inválida no se envía y rige `defaultLocale` del sitio. El servidor acepta también `xx-YY` / `xx_YY` de widgets anteriores y los normaliza. Todos los textos del iframe usan el idioma efectivo: el del pedido si el widget lo sabe mostrar (es, en, pt), si no el `defaultLocale` del sitio, y recién después inglés.

### Límite de volumen (429) y rechazo del failover

Si el servidor responde **429** (límite por sitio o `escalation.blockAt`, ver [4b §8.3](04b-api-administracion.md)), el widget lee `Retry-After` (acotado a 1 s a 1 h; sin valor, 60 s), avisa "Demasiados intentos. Reintentando en N s." (es, en, pt), informa `error` con `code: "rate-limited"` al padre y **reintenta solo** al vencer la espera (hasta 3 veces seguidas; después queda el botón "Reintentar"). Si el servidor rechaza el failover del proveedor (`gateway-client-failover-denied`), el `solve` trae `next` con otro desafío `gateway` y el widget **sigue mostrando el proveedor** en lugar de un desafío local.

### Casilla "No soy un robot", modos y opciones

Si el sitio exige la casilla (`interaction.clickMode`, ver [4b §8](04b-api-administracion.md)), el widget la dibuja en el iframe: `role="checkbox"` con `aria-checked` y `aria-busy`, se activa con click, **Espacio** o **Enter**, muestra foco visible (`:focus-visible`), un spinner mientras resuelve y un check al terminar. El desafío **no arranca hasta el click**. Si falla, vuelve la casilla con el aviso y otro click reintenta. Los textos están en es, en y pt. Mide y envía al canje (`signals`) si el click fue de confianza (`isTrusted`), su retraso, los movimientos del puntero, `navigator.webdriver` y el tiempo de resolución; el servidor las valida por rango y solo las suma al riesgo (ver [4a](04a-api-publica.md#10-captcha)).

Opciones de modo (atributo en el web component; en `render` de la API JS se aceptan en kebab-case como en Turnstile o en camelCase; cada una se valida contra un conjunto cerrado y lo inválido se ignora):

| Opción                                      | Valores                                   | Default                                                                                                      | Efecto                                                                                                                                                                                                                       |
| ------------------------------------------- | ----------------------------------------- | ------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mode`                                      | `managed`, `non_interactive`, `invisible` | del sitio (`widget.mode`)                                                                                    | `managed`: casilla según `clickMode`; `non_interactive`: sin casilla, muestra el estado; `invisible`: sin interfaz, ejecución programática. Si el servidor exige la casilla, **siempre se muestra** (también en `invisible`) |
| `appearance`                                | `always`, `execute`, `interaction-only`   | `always`                                                                                                     | Cuándo se ve el iframe: siempre; solo tras `execute()`; o solo cuando hace falta la persona (casilla, respuesta, reintento)                                                                                                  |
| `execution`                                 | `render`, `execute`                       | `render`                                                                                                     | `render` arranca al montar; `execute` espera `execute()`                                                                                                                                                                     |
| `retry` / `retryInterval`                   | `auto`, `never` / ms 1000 a 60000         | `never` / 8000                                                                                               | `auto` reintenta tras un error (hasta 5 seguidos)                                                                                                                                                                            |
| `refreshExpired`                            | `auto`, `manual`, `never`                 | `auto`                                                                                                       | `auto` renueva antes de vencer; `manual` avisa (`onExpired`) y ofrece "Verificar de nuevo"; `never` solo avisa                                                                                                               |
| `size`                                      | `normal`, `compact`, `flexible`           | `normal`                                                                                                     | 320x70, 160x140 o ancho 100 %                                                                                                                                                                                                |
| `responseFieldName` / `response-field-name` | nombre `^[A-Za-z][A-Za-z0-9_-]{0,63}$`    | web component: `guardian-captcha-response`; `render`: ídem (`cf-turnstile-response` con `?compat=turnstile`) | `<input type="hidden">` con el token dentro de tu formulario                                                                                                                                                                 |
| `action`                                    | texto                                     | —                                                                                                            | Acción ligada al token                                                                                                                                                                                                       |
| `cData` (`cdata`, `data-cdata`)             | `^[A-Za-z0-9_.:+/=-]{1,255}$`             | —                                                                                                            | Dato tuyo que viaja firmado en el token y `siteverify` devuelve en `cdata`. No es secreto. Lo inválido se ignora. **Requiere auth-server 1.13.0 o posterior** (uno anterior rechaza el iframe)                               |

API JS (`window.guardianCaptcha`, y `window.turnstile` con `?compat=turnstile`): `render(container, params)`, `reset(id?)`, `remove(id?)`, `getResponse(id?)`, `isExpired(id?)` y `execute(id?)` (o `execute(container, params)`, que renderiza y arranca). `data-*` en el contenedor `.guardian-captcha` (`data-mode`, `data-appearance`, `data-retry-interval`...) equivale a los parámetros. El modo compatible con Turnstile sigue igual: los parámetros `sitekey`, `callback`, `error-callback`, `expired-callback`, `action`, `theme` y `language` no cambiaron.

**Funciones por nombre en el render implícito.** En el contenedor `.guardian-captcha` (o `.cf-turnstile` con `?compat=turnstile`) `data-callback`, `data-error-callback` y `data-expired-callback` llevan el **nombre** de una función global (`^[A-Za-z_$][\w$]*$`; nunca se evalúa texto). La función se busca al llamarla, así que puede definirse después de `api.js`. `data-cdata` equivale a `cData`.

```html
<div
  class="guardian-captcha"
  data-sitekey="SITEKEY"
  data-callback="onCaptcha"
  data-cdata="pedido-42"
></div>
<script src="https://auth.example.com/captcha/v1/api.js" async defer></script>
<script>
  function onCaptcha(token) {
    document.getElementById("send").disabled = false;
  }
</script>
```

### Proveedor externo en la página del sitio (`providerRender: "host"`, 1.13.0)

Por defecto (`widget.providerRender: "frame"`) Turnstile, hCaptcha o reCAPTCHA se dibujan dentro del iframe de guardian. Con `"host"` (configuración del sitio) se dibujan en **tu** página, junto al iframe, que queda oculto mientras tanto. El widget lo hace solo: no cambia tu integración. Con `"host"` el servidor exige que el `hostname` del proveedor sea uno de los del sitio.

```mermaid
sequenceDiagram
  participant H as Página del sitio (widget)
  participant F as Iframe de guardian
  participant P as Proveedor
  F->>H: guardian-captcha:provider-render
  H-->>F: guardian-captcha:provider-ack
  H->>P: carga el script (una vez) y render
  P-->>H: token
  H-->>F: guardian-captcha:provider-token
  F->>F: solve y redeem contra el servidor
  F-->>H: token GCT-1
```

| Mensaje (`type`)                   | Sentido     | Campos                                                                                                       |
| ---------------------------------- | ----------- | ------------------------------------------------------------------------------------------------------------ |
| `guardian-captcha:provider-render` | iframe→host | `id`, `provider`, `siteKey`, `scriptUrl`, `action?`, `cdata?`, `appearance?`, `theme?`, `size?`, `language?` |
| `guardian-captcha:provider-ack`    | host→iframe | `id`                                                                                                         |
| `guardian-captcha:provider-token`  | host→iframe | `id`, `token`                                                                                                |
| `guardian-captcha:provider-error`  | host→iframe | `id`, `code` (`provider-load-failed`, `provider-error`, `provider-expired`)                                  |

Las cadenas tienen de 1 a 2048 caracteres. El host solo acepta mensajes con el origen del servidor de captcha y la ventana de su iframe, y responde a ese origen (nunca `*`). El iframe solo acepta los de su ventana padre y el origen validado contra los hostnames del sitio; además confirma con el navegador (`ancestorOrigins` o `document.referrer`) que ese sea quien lo embebe. Si no puede confirmarlo, o la página no responde en 5 s (widget anterior a 1.13.0), informa `error` con `code: "provider-host-unavailable"` y manda el motivo al servidor, que decide si hay failover como con cualquier fallo del proveedor.

- El host solo carga los tres scripts oficiales, **una vez**. Si `window.turnstile` es el modo compatible de este widget, lo aparta mientras carga el real y lo restaura; si tu página ya cargó el proveedor, lo reutiliza.
- El `appearance` que mande el sitio (`gateway.appearance`) manda sobre el del host. Con `always` y un widget que se ocultaría, el éxito del proveedor queda visible 1,2 s.
- `reset` y `remove` quitan también el widget del proveedor.

#### Tema, tamaño e idioma del proveedor

`theme`, `providerSize` y `locale` del widget llegan al proveedor dibujado en tu página. Todo es opcional: sin valor, el proveedor usa el suyo (Turnstile sigue el tema del sistema operativo, no el de tu página). En la API JS y el render implícito son `theme`, `provider-size` o `providerSize` (`data-provider-size`) y `language` o `locale` en `render`.

| Opción del widget                   | Turnstile          | hCaptcha                                     | reCAPTCHA                                    |
| ----------------------------------- | ------------------ | -------------------------------------------- | -------------------------------------------- |
| `theme`: `light`, `dark`, `auto`    | `theme` tal cual   | `theme`; `auto` según `prefers-color-scheme` | `theme`; `auto` según `prefers-color-scheme` |
| `providerSize`: `normal`, `compact` | `size`             | `size`                                       | `size`                                       |
| `providerSize`: `flexible`          | `size: "flexible"` | `size: "normal"`                             | `size: "normal"`                             |
| `locale` (`es`, `en`, `pt`)         | `language`         | `hl`                                         | `hl` en la URL del script                    |

Con `flexible`, `div.gdn-provider` ocupa el 100 % del ancho del contenedor en los tres. De `locale` solo cuenta el idioma (`es-PY` es `es`); otro idioma no se manda. El script de cada proveedor se carga una vez por página, así que el idioma de reCAPTCHA queda fijado por la primera carga (y si tu página ya lo había cargado, manda el tuyo).

**Cambiar el tema en caliente.** `setTheme(theme)` existe en `CaptchaWidget`, en `<guardian-captcha>`, en el `ref` de React (y cambiar la prop `theme` lo usa, sin remontar) y en la API JS como `guardianCaptcha.setTheme(theme, id?)`. Repinta el iframe y vuelve a dibujar el proveedor, que no cambia de tema de otra forma:

- si el proveedor todavía no dio su token, se redibuja y la verificación sigue;
- si ya lo dio y sigue a la vista, el token se descarta (`onExpired`) y se verifica de nuevo;
- si el proveedor ya se retiró, el token se conserva.

El repintado del iframe requiere un auth-server que sirva este widget; con uno anterior solo cambia el proveedor. En modo `"frame"`, `setTheme` cambia los colores del widget de guardian, no los del proveedor dibujado dentro del iframe.

**Precedencia.** `gateway.appearance` del sitio solo define **cuándo** se ve el proveedor; no tiene tema ni tamaño, así que no compite con `theme` ni `providerSize`. Esos dos se definen en el widget (el sitio no necesita ningún cambio). El mensaje `provider-render` admite `theme`, `size` y `language` como valores por defecto, validados contra listas cerradas (lo desconocido se ignora); lo pasado al widget manda.

- El iframe se crea con `referrerpolicy="origin"` (antes `no-referrer`): solo viaja el origen, que ya iba en la URL.

**CSP de tu página en modo `host`**, además de `frame-src https://auth.example.com` y `script-src https://auth.example.com`:

| Proveedor | `script-src`                                       | `frame-src`                                     | Además                                                                          |
| --------- | -------------------------------------------------- | ----------------------------------------------- | ------------------------------------------------------------------------------- |
| Turnstile | `https://challenges.cloudflare.com`                | `https://challenges.cloudflare.com`             | —                                                                               |
| hCaptcha  | `https://js.hcaptcha.com` `https://*.hcaptcha.com` | `https://hcaptcha.com` `https://*.hcaptcha.com` | `style-src` y `connect-src` con `https://hcaptcha.com` `https://*.hcaptcha.com` |
| reCAPTCHA | `https://www.google.com` `https://www.gstatic.com` | `https://www.google.com`                        | —                                                                               |

`login-ui` no admite scripts de terceros en su CSP: los sitios que la usen deben quedar en `"frame"`.

Ejemplos.

React (`execution="execute"`, apariencia de interacción y la API imperativa por `ref`):

```tsx
import { useRef, useState } from "react";
import {
  GuardianCaptcha,
  type GuardianCaptchaHandle,
} from "@josepanz/guardian-captcha-widget/react";

export function LoginForm(): React.ReactNode {
  const captcha = useRef<GuardianCaptchaHandle>(null);
  const [token, setToken] = useState<string | undefined>(undefined);

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (token === undefined) captcha.current?.execute(); // arranca la verificación al enviar
      }}
    >
      <GuardianCaptcha
        ref={captcha}
        sitekey="SITEKEY"
        baseUrl="https://auth.example.com"
        action="login"
        mode="managed"
        execution="execute"
        appearance="interaction-only"
        retry="auto"
        retryInterval={5000}
        refreshExpired="manual"
        size="flexible"
        responseFieldName="captcha_token"
        onToken={setToken}
        onExpired={() => {
          setToken(undefined);
        }}
      />
      <button type="submit">Entrar</button>
    </form>
  );
}
```

Next.js (el widget es interactivo, así que va en un componente de cliente; la verificación con la secreta va en el servidor):

```tsx
// app/login/captcha-field.tsx
"use client";
import { GuardianCaptcha } from "@josepanz/guardian-captcha-widget/react";

export function CaptchaField({ onToken }: { onToken: (t: string) => void }): React.ReactNode {
  return (
    <GuardianCaptcha
      sitekey={process.env.NEXT_PUBLIC_GUARDIAN_SITEKEY ?? ""}
      baseUrl={process.env.NEXT_PUBLIC_GUARDIAN_URL ?? ""}
      mode="invisible"
      onToken={onToken}
    />
  );
}
```

Web component (modo no interactivo, con el campo oculto dentro del formulario):

```html
<form action="/contact" method="post">
  <guardian-captcha
    sitekey="SITEKEY"
    base-url="https://auth.example.com"
    mode="non_interactive"
    size="compact"
    response-field-name="captcha_token"
  ></guardian-captcha>
</form>
<script type="module">
  import { defineGuardianCaptcha } from "@josepanz/guardian-captcha-widget";
  defineGuardianCaptcha();
  document.addEventListener("gdn-captcha-expired", () =>
    document.querySelector("guardian-captcha")?.reset(),
  );
</script>
```

Script servido (IIFE) con ejecución programática:

```html
<script src="https://auth.example.com/captcha/v1/api.js?render=explicit" async></script>
<div id="captcha"></div>
<script>
  window.addEventListener("load", function () {
    var id = window.guardianCaptcha.render("#captcha", {
      sitekey: "SITEKEY",
      mode: "invisible",
      execution: "execute",
      "refresh-expired": "never",
      callback: function (token) {
        document.getElementById("send").dataset.token = token;
      },
    });
    document.getElementById("send").addEventListener("click", function () {
      window.guardianCaptcha.execute(id); // dispara la verificación
    });
  });
</script>
```

Headless: si el servidor exige la casilla (`challenge.interaction === "click"`), tu UI la muestra y `interact` devuelve las señales medidas; sin `interact` el canje no simula una interacción y falla en un sitio que la exige:

```ts
import { runHeadlessCaptcha } from "@josepanz/guardian-captcha-widget/headless";

declare function showMyCheckbox(): Promise<{ clickDelayMs: number; pointerMoves: number }>;

const result = await runHeadlessCaptcha({
  sitekey: "SITEKEY",
  baseUrl: "https://auth.example.com",
  host: "app.example.com",
  answer: async () => "",
  interact: async () => ({ interacted: true, ...(await showMyCheckbox()) }),
});
```

### Opciones de `siteverify` (1.13.0)

`captcha(...)` (Express), `GuardianCaptchaModule.forRoot(...)` (NestJS) y `verifyCaptchaSiteverify(...)` (core) aceptan además:

| Opción             | Efecto                                                                                                                                                                                                               |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `expectedAction`   | rechaza si el token no trae esa acción                                                                                                                                                                               |
| `hostnames`        | rechaza si el `hostname` no está en la lista (exacto o `*.dominio`, sin el apex; lista vacía = ninguno)                                                                                                              |
| `failMode`         | `closed` (default) o `open`: solo rige si `siteverify` **no responde** (red, 5xx, timeout). Un token inválido o ausente se rechaza siempre. Con `open` se avisa por `onFailOpen` (default: una línea JSON en stderr) |
| `clientCredential` | cabeceras de un API Client con `captcha:forward-client-origin`; con ellas se informa IP y User-Agent del usuario en `x-guardian-client-*`                                                                            |
| `forwardUserAgent` | manda `remoteua`. Requiere auth-server 1.13.0 o posterior (uno anterior rechaza el campo)                                                                                                                            |

Cada verificación envía una `idempotency_key` nueva (UUID). En `verifyCaptchaSiteverify` se puede fijar con `input.idempotencyKey`; no la tomes de datos del usuario final. En NestJS la ruta puede fijar `@RequireCaptcha("login")` o `@RequireCaptcha({ action: "login", failMode: "open" })`.

```ts
import { GuardianCaptchaModule } from "@josepanz/guardian-nestjs/captcha";

const credential = Buffer.from(
  `${process.env.API_CLIENT_ID ?? ""}:${process.env.API_CLIENT_SECRET ?? ""}`,
).toString("base64");

GuardianCaptchaModule.forRoot({
  siteverifyUrl: "https://auth.example.com/captcha/v1/siteverify",
  secret: process.env.CAPTCHA_SECRET ?? "",
  hostnames: ["app.example.com", "*.example.com"],
  clientCredential: { authorization: `Basic ${credential}` },
});
```

### Ejemplo punta a punta: captcha en un formulario

Instalación: `pnpm add @josepanz/guardian-captcha-widget react`. En el servidor, el backend del formulario confirma el token con `guardian-express/captcha` o `guardian-nestjs/captcha` (9.5 y 9.4). El caso completo está en [11-casos.md](11-casos.md).

Frontend React:

```tsx
import { useState } from "react";
import { GuardianCaptcha } from "@josepanz/guardian-captcha-widget/react";

export function ContactForm(): React.ReactNode {
  const [token, setToken] = useState<string | undefined>(undefined);

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (token === undefined) return;
        void fetch("/contact", { method: "POST", headers: { "X-Captcha-Token": token } });
      }}
    >
      <GuardianCaptcha
        sitekey="SITEKEY"
        baseUrl="https://auth.example.com"
        action="contact"
        theme="auto"
        primary="#2563eb"
        radius={8}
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

Web component sin framework:

```ts
import { defineGuardianCaptcha } from "@josepanz/guardian-captcha-widget";

defineGuardianCaptcha();
// <guardian-captcha sitekey="SITEKEY" base-url="https://auth.example.com" action="contact"></guardian-captcha>
document.addEventListener("gdn-captcha-token", (event) => {
  console.log("token listo", event);
});
```

**Modo gateway y fallo del proveedor.** Con un sitio cuya escalera llega al desafío `gateway`, el iframe carga el script del proveedor (Turnstile, hCaptcha o reCAPTCHA) y lo dibuja con la convención de guardian: `action` fija `guardian-captcha` y `cData` = id del desafío (solo Turnstile los usa; el servidor los exige si el proveedor los devuelve). Si el proveedor no carga, da error, vence el token o no responde en 15 s, el widget contesta el `solve` con `{ unavailable: true, providerFailed }` (`turnstile-load-failed`, `hcaptcha-load-failed`, `recaptcha-load-failed`, `provider-error`, `provider-expired` o `host-unavailable`; ver [4a §10](04a-api-publica.md)). Es solo un aviso: nunca aprueba. Si el sitio permite el failover, el servidor responde con un desafío local endurecido (PoW con bits extra y casilla forzada, que el widget resuelve solo y con la casilla); si no, el intento se rechaza y se puede reintentar. No hay nada que configurar en el widget: los motivos y el desafío endurecido salen del propio flujo. Con el modo headless, quien dibuja el proveedor debe seguir la misma convención y devolver `{ token }` o, ante un fallo, `{ unavailable: true, providerFailed: "<motivo>" }`.

Headless (UI propia): el PoW se resuelve solo; `answer` se llama para aritmética, acertijo (respuesta: texto), slider (respuesta: `{ offset }`) o gateway. Debe correr en el origen del servidor de captcha o con CORS habilitado por la política del sitio; el servidor verifica todo y el token es de un solo uso. Devuelve `{ token, expiresAt }` o `undefined` si no se resolvió en `attempts` intentos (default 3).

```ts
import { runHeadlessCaptcha, type Challenge } from "@josepanz/guardian-captcha-widget/headless";

declare function askTheUser(challenge: Challenge): Promise<string | { offset: number }>;

export async function solve(): Promise<string | undefined> {
  const result = await runHeadlessCaptcha({
    sitekey: "SITEKEY",
    baseUrl: "https://auth.example.com",
    host: "app.example.com", // debe figurar en los hostnames del sitio
    action: "login",
    answer: (challenge) => askTheUser(challenge),
  });
  return result?.token; // se envía en la cabecera X-Captcha-Token
}
```

Probar el backend (con un token real del widget):

```bash
curl -i -X POST http://localhost:4001/contact -H "X-Captcha-Token: $CAPTCHA_TOKEN"   # 202
curl -i -X POST http://localhost:4001/contact                                        # 401
```

## 9.8 `@josepanz/guardian-react`

**Cuándo usarlo.** SPA React que usa el patrón BFF: la sesión viaja en cookies HttpOnly (el JS nunca ve un token), con CSRF automático, refresh transparente y permisos para guiar la UI.

**Cuándo no.** Los permisos en el navegador **solo guían qué se muestra**: la autorización real la decide siempre el servidor. Si tu SPA guarda tokens en `localStorage` o llama directo al auth-server con un token, esta librería no aplica (y no es lo recomendado).

| Pieza                                     | Efecto                                                                                                                                          |
| ----------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `<GuardianProvider>`                      | Lee la sesión de `sessionPath` y expone el estado                                                                                               |
| `useSession()`                            | `{ status: "loading" }`, `{ status: "anonymous" }` o `{ status: "authenticated", session }` (`subject`, `permissions` y el resto de los claims) |
| `useGuardian()`                           | `{ state, fetch, reload }`; `fetch` agrega cookies, CSRF en métodos no seguros y refresh ante 401                                               |
| `useHasPermission(permiso)`               | `true` si algún permiso concedido lo cubre (comodín `recurso:*`)                                                                                |
| `<RequirePermission permission fallback>` | Renderiza los hijos solo con el permiso                                                                                                         |
| `GuardianHttp`, `RefreshCoordinator`      | Las piezas de bajo nivel (refresh single-flight; entre pestañas con `navigator.locks`, con respaldo sin locks)                                  |
| `hasPermission(granted, required)`        | La comparación pura                                                                                                                             |

Props de `GuardianProvider` (extienden `GuardianHttpOptions`):

| Prop                        | Tipo         | Default               | Efecto                                                                                                                               |
| --------------------------- | ------------ | --------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `sessionPath`               | `string`     | `/v1/session`         | Ruta que devuelve la identidad (`subject` o `sub`, y `permissions`). Con el auth-server, `/userinfo`                                 |
| `baseUrl`                   | `string`     | mismo origen          | Origen del BFF                                                                                                                       |
| `csrfPath`                  | `string`     | `/v1/session/csrf`    | De dónde pide el token CSRF (vive solo en memoria)                                                                                   |
| `refreshPath`               | `string`     | `/v1/session/refresh` | Ruta de renovación (POST sin cuerpo). Con `refreshClientId` es `/oauth2/token`                                                       |
| `refreshClientId`           | `string`     | —                     | `client_id` del cliente BFF público con `cookieSession`: renueva contra el token endpoint con el refresh de la cookie y CSRF firmado |
| `fetch`, `locks`, `storage` | —            | globales              | Inyectables (pruebas)                                                                                                                |
| `onSessionLost`             | `() => void` | —                     | Se invoca si el refresh falla: la sesión terminó                                                                                     |

### Atributos de la persona (`sessionAttributes`)

El `sessionPath` del BFF (por defecto `GET /v1/me`) devuelve `attributes: { fields, values }` con los campos `editableBy: self` del tenant ([4a §8](04a-api-publica.md)). `sessionAttributes(session)` los lee con type guards (nada se asume): `fields` (clave, etiqueta por idioma, tipo, obligatorio, opciones) y `values` (objeto sin prototipo, solo valores planos o listas de textos). `attributeLabel(campo, "es")` elige la etiqueta (cae a español y a la clave). Los valores se muestran como **texto**; guardar es `PATCH /v1/me/attributes` con `guardianFetch`.

### Ejemplo punta a punta: SPA React con sesión BFF

Sale de `examples/react-spa`. Instalación: `pnpm add @josepanz/guardian-react react react-dom`. El dev server proxea `/userinfo`, `/oauth2` y `/v1` al auth-server para que SPA y servidor compartan origen (las cookies `__Host-` y el CSRF requieren same-site).

`main.tsx`:

```tsx nocheck
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { GuardianProvider } from "@josepanz/guardian-react";
import { App } from "./App.tsx";

const root = document.getElementById("root");
if (root === null) throw new Error("falta #root");

createRoot(root).render(
  <StrictMode>
    {/* Sesión por cookies HttpOnly: no hay tokens en JS. `/userinfo` del auth-server lee la cookie. */}
    <GuardianProvider sessionPath="/userinfo">
      <App />
    </GuardianProvider>
  </StrictMode>,
);
```

`App.tsx`:

```tsx
import {
  RequirePermission,
  useGuardian,
  useHasPermission,
  useSession,
} from "@josepanz/guardian-react";

export function App(): React.ReactNode {
  const state = useSession();
  const { fetch: guardianFetch } = useGuardian();
  const canRead = useHasPermission("orders:read");

  if (state.status === "loading") return <p>Cargando sesión…</p>;
  if (state.status === "anonymous") {
    return <p>Sin sesión. Iniciá sesión en el auth-server para continuar.</p>;
  }

  return (
    <main>
      <h1>Hola, {state.session.subject}</h1>
      <p>Puede leer pedidos: {String(canRead)}</p>
      <RequirePermission permission="orders:read" fallback={<p>Sin permiso para ver pedidos.</p>}>
        <button
          type="button"
          onClick={() => {
            // CSRF automático en métodos no seguros; refresh transparente ante 401.
            void guardianFetch("/api/orders", { method: "POST" });
          }}
        >
          Crear pedido
        </button>
      </RequirePermission>
    </main>
  );
}
```

Probar: `pnpm --filter example-react-spa dev` (http://localhost:5176); con curl, la sesión que ve la SPA es esta:

```bash
curl -i http://localhost:3000/userinfo -H "Cookie: __Host-gdn_at=$ACCESS_TOKEN"
curl -i http://localhost:3000/v1/session/csrf -H "Cookie: __Host-gdn_at=$ACCESS_TOKEN"   # token CSRF ligado a la sesión
```

### Hooks headless de las pantallas

Para quien quiere su propia UI completa de login sin usar `login-ui` (ver [THEMING.md](../THEMING.md) para personalizar la UI hospedada): `useLogin`, `useMfa`, `usePasskey` y `useAccount`. Reciben `baseUrl?` (origen del auth-server, default mismo origen) y `fetch?`; no emiten markup ni clases. El siguiente paso (`next`: `mfa`, `consent`, `resume` o `redirect`) lo decide siempre el servidor.

| Hook                                                           | Devuelve (además de `status`/`error`)                                                                                                                               |
| -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `useLogin({ interactionId })`                                  | `view` (tenant, cliente, federación, passkey), `next`, `submit(email, password, captchaToken?)`, `federate(sourceId)`                                               |
| `useMfa({ interactionId })`                                    | `state` (métodos enmascarados, `mustEnroll`, `recovery`), `next`, `sendOtp(factorId)`, `verify("totp"\|"otp"\|"recovery", code, factorId?)`                         |
| `usePasskey({ interactionId, startAuthentication, purpose? })` | `supported`, `next`, `authenticate()`. `startAuthentication` se inyecta (p. ej. el de `@simplewebauthn/browser`); `purpose` `login` (default) o `mfa`               |
| `useAccount({ fetch })`                                        | `account`, `reload`, `removeFactor`, `regenerateRecoveryCodes`, `changePassword`, `revokeSession`, `revokeOtherSessions`; el `fetch` debe ser el de `useGuardian()` |

Los errores se reducen a `HeadlessError` (`status`, `traceId?`, `reasons` de un conjunto cerrado): el cuerpo del servidor nunca se propaga.

```tsx
import { useLogin } from "@josepanz/guardian-react";

export function LoginForm(props: { interactionId: string }): React.ReactNode {
  const login = useLogin({ interactionId: props.interactionId });

  if (login.next?.next === "redirect") {
    window.location.assign(login.next.redirectUrl);
  }

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        const data = new FormData(e.currentTarget);
        void login.submit(String(data.get("email")), String(data.get("password")));
      }}
    >
      <input name="email" type="email" autoComplete="username" />
      <input name="password" type="password" autoComplete="current-password" />
      <button type="submit" disabled={login.status === "busy"}>
        Ingresar
      </button>
      {login.status === "error" ? <p>No se pudo iniciar sesión.</p> : null}
    </form>
  );
}
```

### Branding en el navegador

El paquete también exporta la capa que aplican `login-ui` y la admin-console: `applyBranding(root, tokens, { fontOrigins?, screen?, document?, links?, prefersDark? })` (aplica los tokens solo con `style.setProperty` sobre variables `--gd-*`, devuelve el esquema efectivo `light` o `dark`), `parseBrandingTokens` (valida un documento de branding), `resolveScreenTokens`, `effectiveScheme`, `fontOriginAllowed`, `safeHttpsUrl`, `loadThemeConfig` y `THEME_API_VERSION`. La fuente solo se carga si su origen está en `fontOrigins`. Catálogo de variables, clases y pantallas: [THEMING.md](../THEMING.md).

## 9.9 Errores comunes

| Síntoma                                                        | Causa probable                                                                      |
| -------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `npm ERR! 401` o `404` al instalar `@josepanz/...`             | Falta `GITHUB_TOKEN` con `read:packages` o el `.npmrc` del scope                    |
| `INSECURE_JWKS_URI` / `INSECURE_BASE_URL` / `INSECURE_URL`     | URL `http:` sin `allowInsecureHttp: true` (solo válido en desarrollo local)         |
| `GUARDIAN_NO_CREDENTIALS_CONFIGURED` al arrancar               | `credentials` vacío                                                                 |
| Todas las rutas Nest responden 403                             | Falta declarar `@Public()` o una exigencia (el guard falla cerrado)                 |
| Rutas Express públicas por error                               | Express no tiene deny global: montá el middleware en cada ruta                      |
| 503 en lugar de 401                                            | JWKS, store de nonces o validador remoto inaccesibles: se rechaza, no se deja pasar |
| `UNKNOWN_KID` justo después de una rotación de claves de firma | Caché del JWKS (`cacheMaxAgeMs`, default 10 min; `cooldownMs` 30 s entre refetch)   |
| `REPLAYED_NONCE` en GRS-1 con varias réplicas                  | `MemoryNonceStore` es por proceso: usá `RedisNonceStore` en producción              |
| El BFF responde 403 en `POST`                                  | `Origin` fuera de `allowedOrigins` o falta el token CSRF                            |
