# 10. Modos de integración

guardian se puede adoptar de cuatro maneras. Este capítulo te ayuda a elegir y, para cada modo, muestra la secuencia, los pasos exactos y un ejemplo de punta a punta en Node. Las partes de Java viven en [el capítulo de librerías Java](./08-librerias-java.md) y se enlazan donde corresponde.

Antes de empezar conviene tener a mano:

- [Configuración](./03-configuracion.md): variables de entorno del auth-server.
- [API de administración](./04b-api-administracion.md): todos los endpoints `/v1/admin/...` que se usan acá.
- [Flujos](./05-flujos.md): secuencias de cada protocolo.
- [Librerías Node](./09-librerias-node.md): opciones de cada paquete.
- [10.8 Validar tokens sin las librerías de guardian](#108-validar-tokens-sin-las-librerías-de-guardian): Node, Java, Go, Python, .NET y Dart con librerías estándar.
- [10.9 Apps Flutter (iOS y Android)](#109-apps-flutter-ios-y-android): login nativo con `flutter_appauth`, sin SDK propio.

## 10.1 Árbol de decisión

```mermaid
flowchart TD
  A["¿Querés que guardian emita los tokens?"] -->|No| M4["Modo 4: solo librerías"]
  A -->|Sí| B["¿Dónde viven los usuarios?"]
  B -->|"En guardian (base propia)"| M1["Modo 1: todo en guardian"]
  B -->|"En mi sistema, con usuario y contraseña"| C["¿Mi sistema puede exponer un endpoint de verificación?"]
  B -->|"En un directorio LDAP"| M2L["Modo 2: ldap"]
  B -->|"En un IdP OIDC que ya tengo"| D["¿Querés que el login pase por guardian?"]
  C -->|Sí| M2R["Modo 2: remote_verifier"]
  C -->|No| M2L
  D -->|"Sí: guardian orquesta el login"| M2O["Modo 2: oidc_federation"]
  D -->|"No: mis servicios ya tienen tokens del IdP y solo necesito canjearlos"| M3["Modo 3: trusted_issuer + token exchange"]
```

| Modo                | Quién autentica al usuario                                           | Quién emite el token que consumen tus APIs            | Auth-server |
| ------------------- | -------------------------------------------------------------------- | ----------------------------------------------------- | ----------- |
| 1. Todo en guardian | guardian (Argon2id, MFA, lockout)                                    | guardian                                              | Sí          |
| 2. Usuarios propios | Tu sistema (`remote_verifier`), tu LDAP o tu IdP (`oidc_federation`) | guardian                                              | Sí          |
| 3. IdP propio       | Tu IdP                                                               | Tu IdP; guardian canjea por un token propio con `act` | Sí          |
| 4. Solo librerías   | Tu código                                                            | Tu código                                             | No          |

Dos aclaraciones que evitan sorpresas, verificadas contra el código:

- **Los atributos externos se traducen con reglas `map`.** Las fuentes externas aportan al usuario aprovisionado `email`, nombre y si el email está verificado (se eligen con `claimMapping`, `emailClaim` y `nameClaim`). Las reglas de la fuente (`/rules`) deciden **si** se aprovisiona (allow o deny por email o dominio) y las reglas `map` (`/map-rules`) traducen atributos (grupos, departamento...) a un **rol del tenant** o a un **claim** del token, en el aprovisionamiento y en cada login. Ver [10.3.5](#1035-roles-para-usuarios-aprovisionados) y la [sección 6.2 de la API de administración](./04b-api-administracion.md).
- **Clientes OAuth y emisores de confianza se registran por API y por consola** (`/clients` y `/trusted-issuers`, permisos `clients:*` y `trusted-issuers:*`): ya no hace falta SQL ni seed. Los pasos están más abajo y en la [sección 17 y 18 de la API de administración](./04b-api-administracion.md).

En todos los ejemplos, `$ADMIN_TOKEN` es un access token de un usuario con los permisos indicados (audiencia `ADMIN_API_AUDIENCE`, por defecto `<ISSUER_URL>/v1/admin`), `$AS` es el origen del auth-server (`https://auth.example.com`) y `$T` es el id público del tenant.

## 10.2 Modo 1: todo en guardian

### Cuándo elegirlo

Querés un servidor de identidad completo y no tenés un sistema de usuarios previo, o querés dejar de mantenerlo. guardian guarda los usuarios (contraseñas con Argon2id), maneja MFA, bloqueos, recuperación y emite los tokens.

### Secuencia

```mermaid
sequenceDiagram
  autonumber
  participant U as Usuario
  participant SPA as SPA o app
  participant LUI as login-ui
  participant AS as auth-server
  participant API as Tu API (guardian-express o nestjs)
  U->>SPA: Entra
  SPA->>AS: GET /v1/bff/login?client_id=portal-web
  AS-->>U: 302 a /oauth2/authorize (PKCE S256)
  U->>LUI: Email, contraseña, MFA
  LUI->>AS: Interacción (login, mfa, consentimiento)
  AS-->>SPA: 302 a /v1/bff/callback y cookies HttpOnly
  SPA->>API: GET /api/orders (Bearer por el proxy)
  API->>AS: GET /.well-known/jwks.json (cacheado)
  API-->>SPA: 200 si el token y el permiso son válidos
```

El detalle de cada paso está en [Flujos](./05-flujos.md).

### Pasos

1. **Levantar el auth-server** con su base y la master key (ver [Instalación](./01-instalacion.md), [`docs/install-node.md`](../install-node.md) y [`docker-compose.yml`](../../docker-compose.yml)). El seed crea el tenant `demo`, un administrador y los clientes de ejemplo.
2. **Crear el tenant** (si no usás `demo`):

   ```bash
   curl -sS -X POST "$AS/v1/admin/tenants" \
     -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
     -d '{"slug":"acme","name":"Acme"}'
   ```

   Permiso: `tenants:create`.

3. **Crear permisos y un rol** (permisos `recurso:acción`, comodín `recurso:*`):

   ```bash
   curl -sS -X POST "$AS/v1/admin/permissions" \
     -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
     -d '{"key":"orders:read","description":"Ver pedidos"}'

   curl -sS -X POST "$AS/v1/admin/tenants/$T/roles" \
     -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
     -d '{"name":"vendedor","description":"Vendedor","permissions":["orders:read"]}'
   ```

4. **Crear usuarios y asignarles el rol**:

   ```bash
   curl -sS -X POST "$AS/v1/admin/tenants/$T/users" \
     -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
     -d '{"email":"ana@example.com","displayName":"Ana","password":"una-contraseña-larga-y-unica"}'

   curl -sS -X PUT "$AS/v1/admin/tenants/$T/users/$USER_ID/roles/$ROLE_ID" \
     -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" -d '{}'
   ```

   Permisos: `users:create` y `roles:assign`.

5. **Registrar el cliente OAuth** de tu aplicación por API (`POST /v1/admin/tenants/$T/clients`, permiso `clients:create`, step-up). Para una SPA con sesión BFF, un cliente público con `cookieSession: true` y la redirect URI `https://<host de la SPA>/v1/bff/callback` (ver el [caso 1 de los casos completos](./11-casos.md#111-spa-react-con-bff)); el `clientId` lo genera el servidor. Para un servicio máquina a máquina podés usar un cliente confidencial con `client_credentials` (el secreto se muestra una sola vez) o un API Client (`POST /v1/admin/tenants/:t/api-clients`), que crea su cliente OAuth solo ([caso M2M](./11-casos.md#114-m2m-node-a-node-client_credentials-y-grs-1)).
6. **Proteger tu API** con `@josepanz/guardian-express` o `@josepanz/guardian-nestjs`, validando contra la JWKS del auth-server.

### Ejemplo Node: la API

Es el [ejemplo del repo](../../examples/node-express/src/main.ts) reducido a lo esencial. Las variables se leen en la aplicación (las librerías de guardian no leen `process.env`).

```ts
import express from "express";
import { createGuardian, currentPrincipal, jwtCredential } from "@josepanz/guardian-express";

const issuer = process.env.GUARDIAN_ISSUER ?? "https://auth.example.com";

const guardian = createGuardian({
  credentials: [
    jwtCredential({
      jwksUri: `${issuer}/.well-known/jwks.json`,
      issuer,
      // Debe estar en las audiencias del cliente OAuth con el que se logueó el usuario.
      audience: process.env.GUARDIAN_AUDIENCE ?? "https://api.example.com",
    }),
  ],
});

const app = express();
app.use(express.json());

app.get("/orders", guardian.requirePermissions("orders:read"), (req, res) => {
  res.json({ subject: currentPrincipal(req).subject });
});

app.listen(Number(process.env.PORT ?? 4001));
```

Si el auth-server firma con `SIGNING_ALG=RS256`, agregá `algorithms: ["RS256"]` a `jwtCredential` (por defecto acepta `ES256` y `EdDSA`).

Ejemplo del lado Java: [`#spring-boot-3`](./08-librerias-java.md#spring-boot-3), [`#spring-boot-27`](./08-librerias-java.md#spring-boot-27) y [`#servlet`](./08-librerias-java.md#servlet).

## 10.3 Modo 2: usuarios en tu propio sistema

### Cuándo elegirlo

Ya tenés usuarios (en tu base, en un directorio LDAP o en un IdP OIDC) y no querés migrarlos, pero sí querés que guardian emita los tokens, aplique MFA, bloqueos y auditoría. Elegís **una fuente de identidad** por tenant; guardian las prueba por `priority` ascendente.

| Fuente (`kind`)   | Cuándo                                                             | Qué hace guardian                                                                          |
| ----------------- | ------------------------------------------------------------------ | ------------------------------------------------------------------------------------------ |
| `remote_verifier` | Tenés tu propia base de usuarios y podés exponer un endpoint HTTPS | Le manda `{tenant, email, password}` firmado con GRS-1; espera `{subject, claims}` firmado |
| `ldap`            | Tenés un directorio LDAP o Active Directory                        | Bind de servicio, búsqueda y bind con la contraseña del usuario                            |
| `oidc_federation` | Tenés un IdP OIDC y el usuario debe loguearse allá                 | Redirige al IdP con PKCE, valida el `id_token` y aprovisiona al usuario                    |

Todas comparten: aprovisionamiento JIT con reglas (10.3.4), vínculo por identificador estable (nunca por email: un IdP que afirma un email ajeno no puede tomar una cuenta existente, el conflicto se rechaza y queda auditado), y **salida solo a hosts permitidos** (`OUTBOUND_ALLOWED_HOSTS`, ver [Configuración](./03-configuracion.md)). En producción las URLs deben ser `https` (LDAP: `ldaps` o `ldap` con `startTls`).

Los endpoints de administración son los mismos para las tres (permisos `identity-sources:read|create|update|delete`; el alta y la modificación exigen step-up MFA reciente, máximo 15 minutos):

| Método y ruta                                                          | Permiso                             | Uso                       |
| ---------------------------------------------------------------------- | ----------------------------------- | ------------------------- |
| `GET /v1/admin/tenants/:t/identity-sources`                            | `identity-sources:read`             | Listar                    |
| `POST /v1/admin/tenants/:t/identity-sources`                           | `identity-sources:create`           | Crear (201)               |
| `GET /v1/admin/tenants/:t/identity-sources/:id`                        | `identity-sources:read`             | Ver                       |
| `PATCH /v1/admin/tenants/:t/identity-sources/:id`                      | `identity-sources:update`           | Editar, `rotateSecret`    |
| `DELETE /v1/admin/tenants/:t/identity-sources/:id`                     | `identity-sources:delete`           | Borrado lógico (204)      |
| `GET/POST /v1/admin/tenants/:t/identity-sources/:id/rules`             | `identity-sources:read` / `:update` | Reglas JIT                |
| `PATCH/DELETE /v1/admin/tenants/:t/identity-sources/:id/rules/:ruleId` | `identity-sources:update`           | Editar o borrar una regla |

Campos del body de creación: `kind`, `name` (1 a 64), `enabled`, `priority` (0 a 10000, por defecto 100), `config` (objeto, máx. 8 KB, sin claves que parezcan secretos), `secret` (hasta 512, se guarda cifrado y no se devuelve nunca) y `federatedMfaPolicy` (`trust_idp_amr` o `require_local_mfa`, solo `oidc_federation`).

### 10.3.1 `remote_verifier`

```mermaid
sequenceDiagram
  autonumber
  participant U as Usuario
  participant AS as auth-server
  participant RV as Tu endpoint de verificación
  U->>AS: Email y contraseña (login-ui)
  AS->>RV: POST url, Authorization GRS1-HMAC-SHA256 kid=gdn, cuerpo con tenant, email y password
  Note over RV: Verifica firma y skew, consume el nonce, valida tus credenciales
  RV-->>AS: 200, cuerpo con subject y claims, Authorization kid=rv, x-gdn-request-nonce
  Note over AS: Verifica firma, eco del nonce y skew
  AS->>AS: JIT con reglas, MFA propio si corresponde
  AS-->>U: Tokens propios de guardian
```

Contrato (especificación normativa en [`spec/REMOTE-VERIFIER.md`](../../spec/REMOTE-VERIFIER.md)):

- Pedido: `POST` con `Content-Type: application/json` y cuerpo `{"tenant":"<slug>","email":"<minúscula>","password":"<clave>"}`. Firma GRS-1 HMAC con `kid=gdn`, headers firmados `host;content-type`.
- Respuesta: `200` con `{"subject":"<id estable, hasta 256>","claims":{...}}`. Cualquier 4xx significa credenciales rechazadas. Un 5xx, un timeout o una respuesta sin firma válida también se rechazan (fallo cerrado, con circuit breaker).
- La respuesta va firmada con `kid=rv` y lleva `x-gdn-request-nonce` con el nonce del pedido (liga la respuesta a ese pedido).
- El secreto compartido (32 bytes en base64url) lo genera guardian al crear la fuente y **se muestra una sola vez**. De él se derivan dos claves distintas, una por dirección.

**Paso 1.** Registrar la fuente. Si no mandás `secret`, guardian genera uno y lo devuelve en el campo `secret` de la respuesta de alta.

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/identity-sources" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{
    "kind": "remote_verifier",
    "name": "usuarios-propios",
    "priority": 10,
    "config": {
      "url": "https://idp.example.com/guardian/verify",
      "claimMapping": { "email": "mail", "name": "full_name", "emailVerified": "mail_verified" },
      "trustEmail": false,
      "jit": { "enabled": true, "defaultEffect": "deny" }
    }
  }'
```

Respuesta (201, el `secret` aparece una sola vez):

```json
{
  "id": "src_8f2k1x",
  "kind": "remote_verifier",
  "name": "usuarios-propios",
  "enabled": true,
  "status": "active",
  "priority": 10,
  "config": { "url": "https://idp.example.com/guardian/verify", "...": "..." },
  "hasSecret": true,
  "federatedMfaPolicy": "require_local_mfa",
  "createdAt": "2026-12-13T10:00:00.000Z",
  "secret": "qZ3m...base64url..."
}
```

Claves de `config` que lee el código:

| Clave                        | Efecto                                                                                                           |
| ---------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `url`                        | Obligatoria. Endpoint del integrador. Su host debe estar en `OUTBOUND_ALLOWED_HOSTS` y ser `https` en producción |
| `claimMapping.email`         | Nombre del claim de tu respuesta que trae el email (por defecto `email`)                                         |
| `claimMapping.name`          | Claim con el nombre (por defecto `name`)                                                                         |
| `claimMapping.emailVerified` | Claim booleano de email verificado (por defecto `email_verified`)                                                |
| `trustEmail`                 | `true` marca siempre el email como verificado                                                                    |
| `jit.enabled`                | `false` desactiva el aprovisionamiento (solo entran usuarios ya vinculados)                                      |
| `jit.defaultEffect`          | `allow` o `deny` (por defecto) cuando ninguna regla coincide                                                     |

Para rotar el secreto: `PATCH .../identity-sources/:id` con `{"rotateSecret": true}` (devuelve el nuevo secreto una vez). Hay que coordinar el cambio con tu endpoint.

**Paso 2.** Implementar tu endpoint. Usa solo exports de `@josepanz/guardian-core`; el store de nonces es obligatorio para rechazar repeticiones (en producción usá `RedisNonceStore`, compartido entre réplicas).

```ts
import express from "express";
import {
  MemoryNonceStore,
  REMOTE_VERIFIER_NONCE_HEADER,
  b64uDecode,
  signRemoteVerifierResponse,
  verifyRemoteVerifierRequest,
} from "@josepanz/guardian-core";

// El secreto que mostró guardian al crear la fuente (base64url, 32 bytes).
const shared = b64uDecode(process.env.GUARDIAN_RV_SECRET ?? "");
const nowSeconds = (): number => Math.floor(Date.now() / 1000);
const nonces = new MemoryNonceStore(nowSeconds);

interface Account {
  readonly id: string;
  readonly mail: string;
  readonly fullName: string;
}

/** Tu lógica real: buscar al usuario y comparar la contraseña con tu hash. */
async function checkCredentials(_email: string, _password: string): Promise<Account | undefined> {
  return undefined;
}

const app = express();

app.post(
  "/guardian/verify",
  express.raw({ type: "application/json", limit: "4kb" }),
  async (req, res) => {
    const body: unknown = req.body;
    if (!Buffer.isBuffer(body)) {
      res.status(400).end();
      return;
    }
    const call = { method: "POST", target: req.originalUrl, host: req.headers.host ?? "" };
    let requestNonce = "";
    try {
      const verified = verifyRemoteVerifierRequest({
        shared,
        call,
        contentType: req.header("content-type") ?? "",
        body,
        authorization: req.header("authorization") ?? "",
        now: nowSeconds(),
      });
      // Anti-replay: TTL de 2 veces el skew (300 s).
      if (!(await nonces.consume(`${verified.kid}:${verified.nonce}`, 600))) {
        res.status(401).end();
        return;
      }
      requestNonce = verified.nonce;
    } catch {
      res.status(401).end();
      return;
    }

    const parsed: unknown = JSON.parse(body.toString("utf8"));
    const { email, password } =
      typeof parsed === "object" && parsed !== null
        ? (parsed as { email?: unknown; password?: unknown })
        : {};
    if (typeof email !== "string" || typeof password !== "string") {
      res.status(400).end();
      return;
    }
    const account = await checkCredentials(email, password);
    if (account === undefined) {
      res.status(401).end(); // cualquier 4xx = credenciales rechazadas
      return;
    }

    const payload = Buffer.from(
      JSON.stringify({
        subject: account.id,
        claims: { mail: account.mail, full_name: account.fullName, mail_verified: true },
      }),
      "utf8",
    );
    const signed = signRemoteVerifierResponse({
      shared,
      call,
      contentType: "application/json",
      body: payload,
      requestNonce,
      ts: nowSeconds(),
    });
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Authorization", signed.authorization);
    res.setHeader(REMOTE_VERIFIER_NONCE_HEADER, signed.requestNonceHeader);
    res.status(200).end(payload);
  },
);

app.listen(Number(process.env.PORT ?? 4100));
```

Detalles que rompen la firma si se pasan por alto:

- El `Content-Type` de la respuesta debe ser exactamente el que firmaste (`application/json`, sin `charset`).
- No re-serialices el cuerpo después de firmar y no pongas un proxy que lo reescriba.
- `target` es la ruta con query tal como llegó (`req.originalUrl`) y `host` es el header `Host` que recibiste.

**Paso 3.** Reglas JIT y prueba. Sin reglas y con `defaultEffect: "deny"` nadie entra. Para permitir un dominio:

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/identity-sources/$SRC/rules" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"effect":"allow","field":"domain","operator":"equals","pattern":"example.com","priority":10}'
```

Después hacé un login desde login-ui con un usuario de tu sistema. Si algo falla, el motivo queda en la auditoría como `jit` con razón `JIT_NO_EMAIL`, `JIT_DISABLED`, `JIT_RULE_DENIED` o `JIT_EMAIL_CONFLICT`; hacia el usuario solo se ve un error genérico.

Equivalente en Java del lado del integrador: ver [`#servlet`](./08-librerias-java.md#servlet) y [`#cliente-java`](./08-librerias-java.md#cliente-java) (la clase de referencia es `RemoteVerifier1`).

### 10.3.2 `ldap`

guardian hace bind con una cuenta de servicio, busca **una sola** entrada por el atributo de login (filtro con escape, sin inyección LDAP), y hace bind con la contraseña del usuario. Una contraseña vacía nunca se envía (un bind vacío es anónimo). Cero o más de una coincidencia: rechazo.

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/identity-sources" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{
    "kind": "ldap",
    "name": "directorio",
    "priority": 20,
    "secret": "contraseña-de-la-cuenta-de-servicio",
    "config": {
      "url": "ldaps://ldap.example.com:636",
      "baseDn": "ou=people,dc=example,dc=com",
      "bindDn": "cn=guardian,ou=svc,dc=example,dc=com",
      "loginAttribute": "mail",
      "subjectAttribute": "entryUUID",
      "emailAttribute": "mail",
      "nameAttribute": "cn",
      "startTls": false,
      "jit": { "enabled": true, "defaultEffect": "deny" }
    }
  }'
```

| Clave de `config`  | Default              | Efecto                                                                     |
| ------------------ | -------------------- | -------------------------------------------------------------------------- |
| `url`              | (obligatoria)        | `ldap://` o `ldaps://`. En producción, `ldap://` solo con `startTls: true` |
| `baseDn`           | (obligatoria)        | Base de la búsqueda                                                        |
| `bindDn`           | sin bind de servicio | Cuenta de servicio; si se define exige `secret` (su contraseña)            |
| `loginAttribute`   | `mail`               | Atributo que se compara con el email ingresado                             |
| `subjectAttribute` | `entryUUID`          | Identificador estable del usuario (vínculo)                                |
| `emailAttribute`   | `mail`               | Email del usuario aprovisionado                                            |
| `nameAttribute`    | `cn`                 | Nombre a mostrar                                                           |
| `startTls`         | `false`              | Sube a TLS antes del bind                                                  |

El host del LDAP también debe estar en `OUTBOUND_ALLOWED_HOSTS` (formato `host:puerto`). El email de una fuente LDAP se considera verificado.

### 10.3.3 `oidc_federation`

El usuario elige "entrar con tu IdP" en login-ui. guardian redirige al IdP con `state`, `nonce` y PKCE S256, recibe el código en `GET /v1/federation/callback` y valida el `id_token` (firma con la JWKS del IdP, `iss`, `aud`, `azp`, `exp`, `iat`, `nbf` y `nonce`).

Registrá en tu IdP este redirect: `https://auth.example.com/v1/federation/callback` (el `ISSUER_URL` más `/v1/federation/callback`).

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/identity-sources" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{
    "kind": "oidc_federation",
    "name": "idp-corporativo",
    "priority": 30,
    "secret": "client-secret-del-idp",
    "federatedMfaPolicy": "require_local_mfa",
    "config": {
      "issuer": "https://idp.example.org",
      "clientId": "guardian",
      "authorizationEndpoint": "https://idp.example.org/oauth2/authorize",
      "tokenEndpoint": "https://idp.example.org/oauth2/token",
      "jwksUri": "https://idp.example.org/.well-known/jwks.json",
      "scope": "openid email profile",
      "tokenAuthMethod": "client_secret_basic",
      "allowedAlgs": ["RS256", "ES256"],
      "emailClaim": "email",
      "nameClaim": "name",
      "jit": { "enabled": true, "defaultEffect": "deny" }
    }
  }'
```

| Clave de `config`                                                  | Default                | Efecto                                                                                                                                                                                                       |
| ------------------------------------------------------------------ | ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `issuer`, `clientId`                                               | (obligatorias)         | Se exigen en el `id_token` (`iss` y `aud`)                                                                                                                                                                   |
| `authorizationEndpoint`, `tokenEndpoint`                           | (obligatorias)         | `https` en producción. El de autorización no pasa por la allowlist de salida (lo abre el navegador); el de token sí                                                                                          |
| `jwksUri` o `jwks`                                                 | una de las dos         | JWKS del IdP, por URL o estática                                                                                                                                                                             |
| `scope`                                                            | `openid email profile` | Scopes pedidos                                                                                                                                                                                               |
| `tokenAuthMethod`                                                  | secreto en el cuerpo   | `client_secret_basic` manda `Authorization: Basic`                                                                                                                                                           |
| `allowedAlgs`                                                      | `["RS256","ES256"]`    | Subconjunto de `RS256`, `ES256`, `EdDSA`                                                                                                                                                                     |
| `emailClaim`, `nameClaim`                                          | `email`, `name`        | Claims de donde salen los datos del usuario                                                                                                                                                                  |
| `trustUnverifiedEmail`                                             | `false`                | Aceptar el email aunque `email_verified` no sea `true`                                                                                                                                                       |
| `provider`, `allowedHostedDomains`, `audiences`, `teamId`, `keyId` | —                      | Variantes **Google** (`hd` de Workspace) y **Apple** (`client_secret` JWT, `audiences`): se completan con `preset` ([04b, 6.0](./04b-api-administracion.md#60-plantillas-google-y-apple-sign-in-with-apple)) |
| `linkByVerifiedEmail`                                              | `false`                | Vincular una cuenta local por email que el IdP verificó (auditado; apagado por defecto)                                                                                                                      |

La política MFA del login federado (`federatedMfaPolicy`) es `require_local_mfa` por defecto: aunque el IdP ya haya hecho MFA, guardian pide su propio segundo factor. `trust_idp_amr` confía en el `amr` del IdP; cambiarla exige step-up y queda auditado.

El flujo completo y el caso paso a paso están en [Casos completos: federación](./11-casos.md#115-federación-con-un-idp-externo).

### 10.3.4 Reglas de aprovisionamiento JIT

Aplican a las tres fuentes y también a `trusted_issuer` (modo 3). Se evalúan por prioridad ascendente; la primera que coincide gana; a igual prioridad, `deny` antes que `allow`. Sin coincidencia rige `jit.defaultEffect` (por defecto `deny`).

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/identity-sources/$SRC/rules" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"effect":"deny","field":"email","operator":"glob","pattern":"*+test@example.com","priority":1}'
```

| Campo      | Valores                                         |
| ---------- | ----------------------------------------------- |
| `effect`   | `allow`, `deny`                                 |
| `field`    | `email`, `domain`                               |
| `operator` | `equals`, `suffix`, `glob` (`*` y `?`), `regex` |
| `pattern`  | 1 a 256 caracteres                              |
| `priority` | 0 a 10000                                       |

Las `regex` corren con RE2 (tiempo lineal, sin lookaround ni backreferences) y deben calzar el valor completo; una regex inválida se rechaza al guardarla. La comparación ignora mayúsculas. Al aprovisionar, se crea el usuario y su membresía al tenant en una sola transacción.

### 10.3.5 Roles para usuarios aprovisionados

Un usuario JIT nace **sin roles**, salvo los que mapeen las reglas `map` de su fuente. Hay dos formas, que se pueden combinar.

**Con reglas `map` (recomendado).** Una regla traduce un atributo del usuario externo a un rol del tenant o a un claim, y se reevalúa en cada login: si el IdP deja de afirmar el grupo, se quita el rol.

```bash
# grupo "lectores" del IdP (o memberOf de LDAP, o claim "groups") -> rol "lector" del tenant
curl -sS -X POST "$AS/v1/admin/tenants/$T/identity-sources/$SRC/map-rules" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"attribute":"groups","operator":"equals","pattern":"lectores","action":"assign_role","target":"'$ROLE_ID'"}'

# grupos que terminan en "-ops" -> claim "dept" = "operaciones" en los tokens
curl -sS -X POST "$AS/v1/admin/tenants/$T/identity-sources/$SRC/map-rules" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"attribute":"groups","operator":"suffix","pattern":"-ops","action":"add_claim","target":"dept","claimValue":"operaciones"}'
```

Reglas de seguridad: los claims salen de una allowlist (`GUARDIAN_MAPPED_CLAIMS_ALLOWED`, vacía por defecto), nunca pueden ser reservados (`sub`, `iss`, `aud`, `exp`, `iat`, `nbf`, `jti`, `scope`, `cnf`, `tenant`...), una regla no asigna roles `privileged` ni de sistema (esos van por maker-checker) y solo se tocan los roles que puso el mapeo: lo asignado a mano se respeta. Las regex corren con RE2. El detalle está en la [sección 6.2 de la API de administración](./04b-api-administracion.md).

**A mano.** Para lo que no depende de atributos, asigná el rol por API (`roles:assign`):

```bash
curl -sS -X PUT "$AS/v1/admin/tenants/$T/users/$USER_ID/roles/$ROLE_ID" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" -d '{}'
```

## 10.4 Modo 3: IdP propio con `trusted_issuer` y token exchange

### Cuándo elegirlo

Ya tenés un IdP que emite JWT a tus servicios y no querés cambiar el login. Querés que guardian acepte esos tokens, los canjee por un token **propio** (con tu audiencia, scopes acotados y claim `act` de delegación) y los audite. También sirve cuando un tercero te presenta un JWT y tu API solo entiende tokens de guardian.

```mermaid
sequenceDiagram
  autonumber
  participant IDP as Tu IdP
  participant S as Tu servicio (cliente confidencial)
  participant AS as auth-server
  participant API as API destino
  S->>IDP: Obtiene un JWT del usuario
  IDP-->>S: JWT firmado, iss, sub, aud, exp
  S->>AS: POST /oauth2/token, grant token-exchange, subject_token
  Note over AS: Busca el emisor registrado, verifica firma con su JWKS, algoritmos, aud, claims exigidos y expiración
  AS->>AS: Resuelve el usuario por el claim de sujeto, JIT si hay fuente
  AS-->>S: access_token propio con act, scope reducido
  S->>API: Authorization Bearer token de guardian
```

Reglas que impone el código (`token-exchange.grant.ts` y `trusted-issuer.service.ts`):

- El cliente que canjea debe ser **confidencial** y tener el grant `urn:ietf:params:oauth:grant-type:token-exchange`.
- El emisor debe estar registrado **en el tenant del cliente**, activo, y el `client_id` debe figurar en `allowed_client_ids`.
- La JWKS es la registrada (no se descarga nada: sin SSRF). Solo `ES256`, `EdDSA` y `RS256`; nunca `none` ni simétricos.
- Sin `allowed_audiences` el emisor no sirve (fallo cerrado), y el `aud` del JWT debe coincidir con alguna.
- `required_claims` es un objeto `{ claim: [valores aceptados] }`; todos deben cumplirse.
- El token emitido lleva `act: { sub }`, **solo reduce** los scopes (nunca los amplía), exige que la audiencia esté registrada en el cliente y no emite refresh token.
- Se acepta también como `subject_token` un access token propio de guardian (delegación entre servicios).

### Pasos

**Paso 1. Registrar el emisor** con la API (`POST /v1/admin/tenants/$T/trusted-issuers`, permiso `trusted-issuers:create`, step-up; también está en la consola, pantalla "Emisores de confianza"). Primero hace falta el cliente que canjea (paso 2), porque el emisor lo autoriza por `allowedClientIds`.

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/trusted-issuers" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{
    "issuer": "https://idp.example.org",
    "jwks": {"keys": [{"kty":"EC","crv":"P-256","kid":"idp-2026","alg":"ES256","use":"sig","x":"<x base64url>","y":"<y base64url>"}]},
    "allowedAlgs": ["ES256"],
    "allowedAudiences": ["guardian"],
    "allowedClientIds": ["'$CLIENT_ID'"],
    "subjectClaim": "sub",
    "requiredClaims": {"tenant": ["acme"]},
    "claimMapping": {"email": "email", "name": "name", "emailVerified": "email_verified"}
  }'
```

| Campo              | Significado                                                                                                                                                      |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `issuer`           | Valor exacto de `iss` del JWT (URL https sin query ni fragmento); no cambia                                                                                      |
| `jwks`             | JWKS pública del emisor (objeto con `keys`); es la única fuente de claves y se rota reemplazándola con `PATCH`                                                   |
| `allowedAlgs`      | Algoritmos aceptados (`ES256`, `EdDSA`, `RS256`); cada uno necesita una clave compatible                                                                         |
| `allowedAudiences` | `aud` aceptados en el JWT del tercero (al menos uno)                                                                                                             |
| `allowedClientIds` | `client_id` de guardian **de este tenant** autorizados a presentar tokens de este emisor                                                                         |
| `subjectClaim`     | Claim que identifica al usuario (por defecto `sub`); se compara con `externalId`                                                                                 |
| `requiredClaims`   | Claims que deben cumplirse                                                                                                                                       |
| `claimMapping`     | De qué claims salen `email`, `name` y `emailVerified` para el JIT                                                                                                |
| `identitySourceId` | Opcional: id público de una fuente `trusted_issuer` cuyas reglas deciden el JIT (y cuyas reglas `map` asignan roles y claims); sin ella, el usuario debe existir |

Si querés aprovisionamiento JIT, creá antes una fuente `kind: "trusted_issuer"` por la API (sin `config` obligatoria) con sus reglas y poné su id público en `identitySourceId`.

**Paso 2. Crear el cliente que canjea.** Un cliente OAuth **confidencial** con el grant de token exchange (`POST /v1/admin/tenants/$T/clients`); el secreto se muestra **una sola vez** y el `clientId` lo genera el servidor:

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/clients" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"Portal (canje)","type":"confidential",
       "grantTypes":["urn:ietf:params:oauth:grant-type:token-exchange"],
       "scopes":["orders:read"],"audiences":["https://api.example.com"]}'
# 201 {"clientId":"cl_...","secret":"gcs1_...", ...}   -> guardá clientId y secret
```

**Paso 3. Canjear.**

```bash
curl -sS -X POST "$AS/oauth2/token" \
  -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token="$IDP_JWT" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:jwt \
  -d audience=https://api.example.com \
  -d scope=orders:read
```

Respuesta:

```json
{
  "access_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 600,
  "scope": "orders:read",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"
}
```

El access token incluye `"act": { "sub": "<clientId del cliente que canjea>" }`. Con `actor_token` (un access token propio de otro servicio) el `act.sub` es el de ese actor. Errores frecuentes (`invalid_grant` con una razón en el log del servidor, nunca en la respuesta): `ISSUER_NOT_TRUSTED`, `ISSUER_CLIENT_NOT_ALLOWED`, `ISSUER_WITHOUT_AUDIENCES`, `ASSERTION_CLAIMS`, `ASSERTION_EXPIRED`, `SUBJECT_UNKNOWN`; `invalid_scope` si pedís más de lo permitido; `invalid_target` si la audiencia no está en el cliente.

### Ejemplo Node: el servicio que canjea y la API que consume

```ts
import { createClient, basic } from "@josepanz/guardian-client";

const issuer = process.env.GUARDIAN_ISSUER ?? "https://auth.example.com";

/** Canjea el JWT del IdP por un token de guardian (con `act`). */
export async function exchange(idpJwt: string): Promise<string> {
  const auth = createClient({
    baseUrl: issuer,
    auth: basic(process.env.EXCHANGE_CLIENT_ID ?? "", process.env.EXCHANGE_CLIENT_SECRET ?? ""),
  });
  const res = await auth.request("/oauth2/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token: idpJwt,
      subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
      audience: "https://api.example.com",
      scope: "orders:read",
    }),
  });
  if (!res.ok) throw new Error(`EXCHANGE_FAILED_${String(res.status)}`);
  const body: unknown = await res.json();
  const token =
    typeof body === "object" && body !== null
      ? (body as { access_token?: unknown }).access_token
      : undefined;
  if (typeof token !== "string") throw new Error("EXCHANGE_BAD_RESPONSE");
  return token;
}
```

La API destino es la misma de [10.2](#102-modo-1-todo-en-guardian): `jwtCredential` con la audiencia `https://api.example.com`. Para leer `act` en el handler, `currentPrincipal(req).claims.act`.

Equivalente en Java: [`#m2m-java`](./08-librerias-java.md#m2m-java) y [`#cliente-java`](./08-librerias-java.md#cliente-java).

## 10.5 Modo 4: solo librerías, sin auth-server

### Cuándo elegirlo

Tenés usuarios, roles y emisión de tokens 100% propios y solo querés reutilizar las primitivas auditadas: firma y verificación de tokens, derivación de claves (GKD-1), API keys derivadas (GAK-1), firma de requests (GRS-1), sesión BFF y CSRF, tokens de captcha (GCT-1) y el perfil post-cuántico. No necesitás Postgres, Redis ni los contenedores de guardian. Lo que renunciás: OAuth 2.1, MFA, login-ui, administración, auditoría encadenada y revocación centralizada; eso lo resolvés vos.

```mermaid
flowchart LR
  subgraph TuSistema["Tu sistema"]
    U["Tus usuarios y roles"]
    E["Emisión de tokens con core"]
    V["APIs con guardian-express o nestjs"]
    C["Captcha GCT-1"]
  end
  K["Master key por entorno o KMS"] --> E
  K --> V
  U --> E
  E -->|"Bearer"| V
  C --> V
```

La master key (ROOT de 32 bytes o más) la proveés vos: `EnvMasterKeyProvider`, `FileMasterKeyProvider`, `KmsMasterKeyProvider` o `Pkcs11MasterKeyProvider`; se arma un `KeyRing` y de él salen todas las claves derivadas por propósito, versión y contexto. Nunca la pongas en el código. Para generarla y repartirla, el paquete trae `guardian-keyceremony`.

### Ejemplo Node completo

Un solo archivo que emite y verifica un token de acceso, genera y valida una API key GAK-1, firma y verifica una request GRS-1, emite y verifica un token CSRF y un token de captcha GCT-1. Las claves del ejemplo son de prueba (en producción vienen de tu proveedor de master key).

```ts
import { generateKeyPairSync, randomBytes } from "node:crypto";
import {
  KeyRing,
  MemoryNonceStore,
  MemoryRedemptionStore,
  issueCaptchaToken,
  issueCsrfToken,
  generateApiKey,
  redeemCaptchaToken,
  signAccessToken,
  signRequest,
  validateApiKey,
  verifyAccessTokenStrict,
  verifyCsrfToken,
  verifyRequest,
  type ApiKeyRecord,
  type PublicJwk,
} from "@josepanz/guardian-core";

const nowSeconds = (): number => Math.floor(Date.now() / 1000);

// ---------------------------------------------------------------- master key y derivación (GKD-1)
// En producción: un MasterKeyProvider (archivo, KMS o PKCS#11), no randomBytes en el arranque.
const ring = new KeyRing([{ version: 1, root: randomBytes(32), state: "active" }]);

// ---------------------------------------------------------------- tokens de acceso firmados por vos
const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const exported = publicKey.export({ format: "jwk" });
if (exported.x === undefined || exported.y === undefined) throw new Error("JWK sin coordenadas");
const jwk: PublicJwk = {
  kid: "k1",
  kty: "EC",
  alg: "ES256",
  crv: "P-256",
  x: exported.x,
  y: exported.y,
};

const issuer = "https://tokens.example.com";
const audience = "https://api.example.com";

export async function emitirToken(userId: string, permisos: readonly string[]): Promise<string> {
  return signAccessToken({
    privateKey,
    kid: jwk.kid,
    issuer,
    audience,
    subject: userId,
    tenantId: "acme",
    clientId: "portal",
    ttlSeconds: 600, // 300 a 900
    now: nowSeconds(),
    extraClaims: { permissions: [...permisos], scope: "orders:read" },
  });
}

export function verificarToken(token: string): { sub: string; permisos: unknown } {
  const ok = verifyAccessTokenStrict({
    token,
    jwks: [jwk],
    issuer,
    audience,
    now: nowSeconds(),
    leeway: 30,
  });
  return { sub: ok.sub, permisos: ok.claims.permissions };
}

// ---------------------------------------------------------------- API keys derivadas (GAK-1)
const registro = new Map<string, ApiKeyRecord>();

export function altaApiKey(): string {
  const generada = generateApiKey(ring, {
    version: 1,
    tenant: "acme",
    client: "facturacion",
    generation: 1,
    env: "live",
  });
  registro.set(generada.kid, {
    kid: generada.kid,
    env: "live",
    version: 1,
    tenant: "acme",
    client: "facturacion",
    generation: 1,
    status: "active",
    expiresAt: null,
    graceUntil: null,
  });
  return generada.key; // se muestra UNA vez; no se guarda
}

export async function validarApiKey(key: string): Promise<string> {
  const r = await validateApiKey({
    ring,
    registry: { find: (kid) => registro.get(kid) },
    key,
    now: nowSeconds(),
  });
  return r.record.client;
}

// ---------------------------------------------------------------- request firmada (GRS-1)
const claveHmac = randomBytes(32);
const nonces = new MemoryNonceStore(nowSeconds);

export async function firmarYVerificar(): Promise<string> {
  const body = new TextEncoder().encode(JSON.stringify({ monto: 10 }));
  const request = {
    method: "POST",
    target: "/pagos?moneda=PYG",
    headers: [
      ["host", "api.example.com"],
      ["content-type", "application/json"],
    ] as [string, string][],
    body,
  };
  const firmada = signRequest({
    kid: "cliente-1",
    key: { alg: "hmac", key: claveHmac },
    request,
    signedHeaders: ["host", "content-type"],
    ts: nowSeconds(),
  });
  const v = await verifyRequest({
    request,
    authorization: firmada.authorization,
    keys: (kid) => (kid === "cliente-1" ? { alg: "hmac", key: claveHmac } : undefined),
    now: nowSeconds(),
    store: nonces,
  });
  return v.kid;
}

// ---------------------------------------------------------------- CSRF de la sesión (BFF propio)
export function csrf(sid: string): void {
  const token = issueCsrfToken(ring, 1, sid);
  verifyCsrfToken(ring, [1], token, sid); // lanza INVALID_CSRF si no corresponde a esa sesión
}

// ---------------------------------------------------------------- captcha propio (GCT-1)
const canjes = new MemoryRedemptionStore(nowSeconds);

export async function captchaDeUnSoloUso(): Promise<string> {
  const ahora = nowSeconds();
  const token = issueCaptchaToken(ring, {
    v: 1,
    sid: "form-contacto",
    cid: randomBytes(8).toString("hex"),
    kind: "pow",
    lvl: 0,
    act: "contact",
    host: "app.example.com",
    ipH: "",
    iat: ahora,
    exp: ahora + 120,
  });
  const payload = await redeemCaptchaToken(ring, canjes, {
    token,
    expectedSite: "form-contacto",
    expectedHost: "app.example.com",
    now: nowSeconds(),
  });
  return payload.act; // un segundo canje del mismo token lanza REPLAYED_CID
}
```

### Proteger la API con tu propio emisor

`jwtCredential` valida contra una JWKS remota. Si emitís tokens vos mismo y la clave pública está en tu proceso, registrá una credencial propia con `defineCredential`: es el mismo pipeline (extractor, verificador, resolutor de `Principal`), así que `requirePermissions`, `anyOf` y `requireAcr` funcionan igual.

```ts
import express from "express";
import { createGuardian, currentPrincipal, defineCredential } from "@josepanz/guardian-express";
import {
  bearerExtractor,
  claimsResolver,
  verifyAccessTokenStrict,
  type PublicJwk,
} from "@josepanz/guardian-core";

const jwk: PublicJwk = JSON.parse(process.env.TOKEN_PUBLIC_JWK ?? "{}") as PublicJwk;

const propia = defineCredential({
  extractor: bearerExtractor,
  verifier: {
    verify: (token, ctx) =>
      Promise.resolve(
        verifyAccessTokenStrict({
          token,
          jwks: [jwk],
          issuer: "https://tokens.example.com",
          audience: "https://api.example.com",
          now: ctx.now,
          leeway: 30,
        }).claims,
      ),
  },
  resolver: claimsResolver(),
});

const guardian = createGuardian({ credentials: [propia] });
const app = express();
app.get("/orders", guardian.requirePermissions("orders:read"), (req, res) => {
  res.json({ subject: currentPrincipal(req).subject });
});
app.listen(4200);
```

Con este modo los permisos viajan en el claim `permissions` que vos pongas al emitir (`extraClaims`); el pipeline los lee por defecto de ese nombre.

### Perfil post-cuántico

Los perfiles `classic`, `hybrid` y `pq` se aplican con `resolveProfile`, `validatePolicy` y los JWS de `jws-hybrid`; el detalle y un ejemplo ejecutable están en el [caso del perfil híbrido](./11-casos.md#117-perfil-post-cuántico-híbrido). Las especificaciones normativas viven en [`spec/`](../../spec/README.md): [GKD-1](../../spec/GKD-1.md), [GAK-1](../../spec/GAK-1.md), [GRS-1](../../spec/GRS-1.md), [GCT-1](../../spec/GCT-1.md) y [PQ-PROFILES](../../spec/PQ-PROFILES.md).

Equivalente en Java (el core de Java produce byte a byte lo mismo, validado con los vectores de `spec/`): [`#servlet`](./08-librerias-java.md#servlet), [`#spring-boot-3`](./08-librerias-java.md#spring-boot-3) y [`#cliente-java`](./08-librerias-java.md#cliente-java).

## 10.6 Cómo combinar modos

Los modos no son excluyentes. Combinaciones habituales:

- **Modo 1 más modo 2 en el mismo tenant:** usuarios internos en guardian y clientes corporativos que entran por su IdP (`oidc_federation`), con `priority` distinta por fuente.
- **Modo 2 más modo 3:** el login humano federado pasa por guardian y los servicios del IdP canjean sus JWT para llamar APIs.
- **Modo 4 como paso previo:** empezás con las librerías y migrás luego a guardian; las APIs ya usan el pipeline, así que solo cambia el emisor (de tu credencial propia a `jwtCredential` contra la JWKS del auth-server).

## 10.7 Migración progresiva `off` → `shadow` → `enforce`

Cuando incorporás guardian a un servicio que ya está en producción (o cuando agregás una restricción nueva, como la lista de clientes permitidos de una ruta), no hace falta apostar todo a un único despliegue. Las librerías Node ([9.6.2](09-librerias-node.md#962-modos-off-shadow-y-enforce-y-clientes-permitidos)) y Java ([08](08-librerias-java.md#modos-java)) tienen el mismo interruptor de tres posiciones, y se aplica igual a la verificación de credenciales y tokens, a `@RequireCaptcha` y a las reglas de email.

```mermaid
flowchart LR
  A["off<br/>no verifica<br/>no expone principal"] -->|"desplegar con el código nuevo,<br/>sin cambio de comportamiento"| B["shadow<br/>verifica y registra<br/>nunca rechaza"]
  B -->|"0 denegaciones inesperadas<br/>durante un ciclo completo de tráfico"| C["enforce<br/>rechaza (401/403/503)<br/>default"]
  B -->|"hay denegaciones legítimas:<br/>corregir credenciales, scopes<br/>o lista de clientes"| B
  C -->|"regresión inesperada"| B
```

1. **`off`** (opcional). Desplegás la versión con la librería sin que cambie nada en las rutas: útil si tu servicio hoy no verifica y querés llegar al despliegue con el código ya integrado. Con `off` la request pasa y no hay principal.
2. **`shadow`**. Se verifica de verdad y se registra un evento por request (`check`, `result`, `reason`, `status`, `route`, `clientId`), pero **nada se rechaza**. Buscá en esos logs las líneas `result: "deny"`: cada una es una request que en `enforce` habría fallado. Los motivos típicos son consumidores que todavía no mandan credencial (`NO_CREDENTIAL`), scopes o permisos que faltan (`SCOPE_MISSING`, `PERMISSION_DENIED`, `FORBIDDEN`), un cliente que no estaba en la lista (`CLIENT_NOT_ALLOWED`) o un captcha que el frontend aún no envía (`CAPTCHA_MISSING` o `CAPTCHA_REQUIRED`).
3. **`enforce`**. Cuando el shadow queda limpio (ninguna denegación que no esperes, durante al menos un ciclo completo de tráfico: cierres de mes, procesos batch, clientes que llaman poco), pasás a `enforce`, que es el default y el comportamiento de siempre. Podés hacerlo **por ruta** (`@AccessMode("enforce")` en Nest, `g.with({ mode })` en Express, `mode(patrón, modo)` en el filtro servlet) para ir ruta por ruta en lugar de todo el servicio, y volver a `shadow` si aparece una regresión.

Recomendaciones de operación:

- Alertá sobre el **volumen de `result: "deny"`**, no sobre los `allow`. Una denegación nueva en `shadow` es una incidencia que `enforce` convertiría en un corte.
- Los eventos no llevan secretos, pero sí rutas y `clientId`: tratalos como logs de acceso (retención y permisos de lectura acordes).
- `shadow` **no sustituye** a la autorización de la aplicación: mientras está activo, cualquiera puede llamar. Mantenelo el tiempo mínimo, y no lo uses como estado permanente en rutas que mueven dinero o datos sensibles.
- Una configuración inválida (modo desconocido, lista de clientes con entradas vacías) **impide arrancar** o lanza al armar el middleware: el fallo ocurre en el despliegue, no con tráfico real.
- En Spring, recordá que las expresiones nativas de Spring Security (`hasAuthority`, `isAuthenticated()`) siguen aplicándose en `shadow`; para observarlas sin bloquear migralas a `@guardianAuthz` ([08](08-librerias-java.md#modos-java)).

## 10.8 Validar tokens sin las librerías de guardian

Los access tokens de guardian son JWT firmados que se verifican con OIDC estándar: **no necesitás ninguna librería de guardian** en tu backend, sea Node, Java (con o sin Spring), Go, Python, .NET, Dart o PHP. Alcanza con un verificador JWT del lenguaje y con respetar la lista de comprobaciones de abajo. Cada lenguaje tiene un mini proyecto compilable en [`docs/examples/no-libs/`](../examples/no-libs/README.md) (con versiones exactas) que la CI compila en cada cambio; los fragmentos de esta sección están copiados literalmente de esos archivos y un test falla si se desincronizan.

```mermaid
sequenceDiagram
  autonumber
  participant C as Cliente
  participant API as Tu API
  participant AS as auth-server
  C->>API: Authorization Bearer access token
  API->>API: lee el header (alg, typ, kid) y rechaza lo no permitido
  API->>AS: GET jwks_uri (solo si el kid no está en la caché)
  AS-->>API: JWKS con las claves públicas
  API->>API: verifica firma, iss, aud, exp y nbf
  API->>API: comprueba permissions (403) y acr (401 de step-up)
  API-->>C: 200, 401 o 403
```

### 10.8.1 Qué validar (checklist)

Todas son obligatorias; fallar cualquiera es **401** (salvo la 8, que es **403**, y la 9, que es el **401 de step-up**):

1. **Descubrí la JWKS** una sola vez: `GET https://auth.example.com/.well-known/openid-configuration` y usá su `jwks_uri` (hoy `https://auth.example.com/.well-known/jwks.json`). Cacheala y **volvela a pedir ante un `kid` desconocido** (rotación), con un límite de frecuencia (una vez cada 30 s): si no, un atacante te fuerza una descarga por request.
2. **`alg` en lista cerrada** (`ES256`, y `RS256` si el despliegue usa `SIGNING_ALG=RS256`). Nunca `none`, nunca `HS*` (confusión de clave pública como secreto) y nunca el `alg` que diga el token si no lo esperás.
3. **`typ` = `at+jwt`** en el header (RFC 9068): evita aceptar un ID token como access token.
4. **Firma** con la clave de la JWKS cuyo `kid` coincide con el del header.
5. **`iss` exacto** (`https://auth.example.com`), sin normalizar.
6. **`aud` contiene el identificador de tu recurso** (`https://api.example.com`): es lo que impide que un token pedido para otra API te sirva a vos. Se pide con `resource` en `/oauth2/authorize` o `/oauth2/token` ([5.19](./05-flujos.md#519-permisos-por-recurso-en-el-token)).
7. **`exp` y `nbf`** con una tolerancia de reloj de **60 s o menos** (los ejemplos usan 30 s). `iat`, `exp` y `sub` presentes.
8. **`permissions`** (claim de la oleada 18b, solo si el token se pidió para un recurso registrado): un arreglo de strings. Un permiso con comodín final (`orders:*`) cubre los que empiezan con `orders:`. Si falta el de la ruta, **403** (el usuario está autenticado pero no autorizado).
9. **`acr` y `auth_time` para acciones críticas** ([5.9](./05-flujos.md)): `urn:guardian:acr:1` (un factor), `:2` (contraseña más segundo factor) y `:3` (WebAuthn con verificación de usuario). Si el `acr` no alcanza, o la autenticación es más vieja de lo que tolerás, respondé **401** con `WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="urn:guardian:acr:2", max_age="300"` (RFC 9470): el cliente repite el login pidiendo ese `acr` y reintenta. El `acr` nunca lo elige el cliente: lo deriva el servidor de los factores realmente cumplidos.
10. **`cnf`**: un token atado a una clave (`cnf.jkt` de DPoP, o mTLS) solo vale con la prueba de posesión. Si tu backend no la valida, **rechazá todo token con `cnf`** (los ejemplos lo hacen). Un token sin `cnf` es un Bearer normal.

Además: respondé **503** (no 401) si la JWKS no se puede descargar y no hay caché (falla cerrada, y el cliente no cree que su token es inválido); no registres el token; no aceptes el token por query string; y exigí HTTPS entre el cliente y tu API.

### 10.8.2 Algoritmos y perfiles de firma

Qué algoritmo lleva el token depende del **perfil** del cliente o del tenant ([5.18](./05-flujos.md#518-perfiles-de-firma-de-tokens-classic-hybrid-y-pq)):

| Perfil    | Token                                                                | ¿Lo verifica una librería estándar?                            | Qué hacer en un backend sin librerías de guardian                                           |
| --------- | -------------------------------------------------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| `classic` | `alg: ES256` (default, `SIGNING_ALG=ES256`) o `RS256`, `typ: at+jwt` | **Sí**: todo verificador JWT/JWKS                              | Es el perfil para estos backends. Allowlist `ES256` (y `RS256` si el despliegue lo usa).    |
| `hybrid`  | `alg: ES256` con una firma ML-DSA-65 extra en el header `pqs`        | **Sí, por su ES256**: el header `pqs` se ignora (no es `crit`) | Validás ES256 y **no** la parte post-cuántica. Header de ~6 KB: subí el límite de tu proxy. |
| `pq`      | `alg: ML-DSA-65`, clave `kty: AKP` en la JWKS                        | **No**: las librerías estándar no soportan ML-DSA-65 todavía   | **No lo uses con estos backends**: configurá el cliente en `classic` (ver abajo).           |

Cómo dejar un backend sin librerías en `classic`: el perfil se fija por cliente (`tokenProfile` en `POST|PATCH /v1/admin/tenants/:id/clients`, pisa el del tenant) o por tenant (`PATCH /v1/admin/tenants/:id`); ver [04b](./04b-api-administracion.md). Un despliegue que nunca configuró un perfil no clásico no tiene claves `AKP` ni tokens grandes. Si el despliegue sí tiene claves `AKP` en la JWKS, tu verificador **debe ignorar las claves que no soporta** en lugar de fallar: `jose` (Node), Nimbus (Java) y PyJWT (Python) omiten las claves `AKP` (probado con una JWKS que mezcla una `AKP` y una EC), y el ejemplo de Dart las filtra por `kty`; con `keyfunc` (Go) y Microsoft.IdentityModel (.NET) **no se probó**: verificalo en tu entorno si usás `hybrid`.

### 10.8.3 Node (TypeScript) con `jose`

Proyecto completo (middleware, `requirePermission`, `requireAcr` y 8 pruebas con una clave generada en el test): [`docs/examples/no-libs/node`](../examples/no-libs/node). `createRemoteJWKSet` cachea la JWKS y limita el refresco ante un `kid` desconocido (`cooldownDuration`).

```ts nocheck
// archivo: docs/examples/no-libs/node/src/verifier.ts
const { payload } = await jwtVerify(token, keys, {
  issuer,
  audience,
  algorithms: ["ES256", "RS256"], // lista cerrada: nunca "none" ni HS*
  typ: "at+jwt",
  clockTolerance: 30, // segundos, <= 60
  requiredClaims: ["exp", "iat", "sub"],
});
// Un token atado a una clave (DPoP/mTLS) exige validar la prueba de posesión: sin eso, se rechaza.
if (payload["cnf"] !== undefined) throw new AuthError(401);
```

### 10.8.4 Java 17+ con Nimbus (sin Spring)

Proyecto: [`docs/examples/no-libs/java`](../examples/no-libs/java) (`com.nimbusds:nimbus-jose-jwt` 10.3). `JWKSourceBuilder` da caché con límite de frecuencia de descarga; `DefaultJWTClaimsVerifier` valida `aud`, `iss`, `exp`/`nbf` y prohíbe `cnf`.

```java
// archivo: docs/examples/no-libs/java/src/main/java/example/guardian/AccessTokenVerifier.java
    processor.setJWSTypeVerifier(new DefaultJOSEObjectTypeVerifier<>(new JOSEObjectType("at+jwt")));
    processor.setJWSKeySelector(new JWSVerificationKeySelector<>(Set.of(JWSAlgorithm.ES256, JWSAlgorithm.RS256), keys));
    DefaultJWTClaimsVerifier<SecurityContext> claims = new DefaultJWTClaimsVerifier<>(
        new HashSet<>(List.of(audience)), // HashSet: la librería consulta contains(null)
        new JWTClaimsSet.Builder().issuer(issuer).build(), // iss exacto
        new HashSet<>(List.of("exp", "iat", "sub")),
        new HashSet<>(List.of("cnf")));
    claims.setMaxClockSkew(30);
    processor.setJWTClaimsSetVerifier(claims);
```

Con **Spring Security Resource Server** (`spring-boot-starter-oauth2-resource-server`) no hace falta código de verificación: configurás el emisor y agregás un validador de audiencia.

```yaml
spring:
  security:
    oauth2:
      resourceserver:
        jwt:
          issuer-uri: https://auth.example.com
          jws-algorithms: ES256
```

```java
@Bean
JwtDecoder jwtDecoder(OAuth2ResourceServerProperties props) {
  NimbusJwtDecoder decoder = JwtDecoders.fromIssuerLocation("https://auth.example.com");
  OAuth2TokenValidator<Jwt> audience = new JwtClaimValidator<List<String>>("aud",
      aud -> aud != null && aud.contains("https://api.example.com"));
  decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
      JwtValidators.createDefaultWithIssuer("https://auth.example.com"), audience));
  return decoder;
}
```

Este fragmento de Spring no está compilado por la CI. `permissions` no se mapea solo a autoridades: configurá un `JwtGrantedAuthoritiesConverter` con `setAuthoritiesClaimName("permissions")` y `setAuthorityPrefix("")`, y verificá `acr` con una expresión o un `OAuth2TokenValidator` propio. Si usás las librerías de guardian para Java, ver [8](./08-librerias-java.md).

### 10.8.5 Go con `golang-jwt` y `keyfunc`

Proyecto: [`docs/examples/no-libs/go`](../examples/no-libs/go) (`golang-jwt/jwt/v5` 5.4.0 y `MicahParks/keyfunc/v3` 3.9.2, con middleware `net/http` y pruebas). `keyfunc` descarga la JWKS, la refresca y, ante un `kid` desconocido, la vuelve a pedir con límite de frecuencia.

```go
// archivo: docs/examples/no-libs/go/verifier.go
func NewVerifierWithKeyfunc(kf jwt.Keyfunc) *Verifier {
	return &Verifier{
		keyfunc: kf,
		parser: jwt.NewParser(
			jwt.WithValidMethods([]string{"ES256", "RS256"}), // lista cerrada: nunca "none" ni HS*
			jwt.WithIssuer(issuer),
			jwt.WithAudience(audience),
			jwt.WithLeeway(30*time.Second),
			jwt.WithExpirationRequired(),
			jwt.WithIssuedAt(),
		),
	}
}

// Verify devuelve los claims o un *AuthError 401.
func (v *Verifier) Verify(token string) (*Claims, error) {
	claims := &Claims{}
	parsed, err := v.parser.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		if typ, _ := t.Header["typ"].(string); typ != "at+jwt" {
			return nil, errors.New("typ inesperado")
		}
		return v.keyfunc(t)
	})
	if err != nil || !parsed.Valid || claims.Subject == "" || claims.Cnf != nil {
		// Un token atado a una clave (cnf: DPoP/mTLS) se rechaza: no validamos la prueba de posesión.
		return nil, &AuthError{Status: http.StatusUnauthorized, WWWAuthenticate: `Bearer realm="api"`}
	}
	return claims, nil
}
```

### 10.8.6 Python con `PyJWT`

Proyecto: [`docs/examples/no-libs/python`](../examples/no-libs/python) (`PyJWT[crypto]` 2.15.1, función pura, caché propia con refresco limitado, servidor de ejemplo con `http.server` y 9 pruebas). `PyJWKClient` no limita la frecuencia de refresco ante un `kid` desconocido, por eso el ejemplo trae su propia caché.

```python
# archivo: docs/examples/no-libs/python/guardian_verifier.py
    def verify(self, token: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token)
            if header.get("typ") != "at+jwt" or not isinstance(header.get("kid"), str):
                raise AuthError(401)
            key = self.cache.get(header["kid"])
            claims: dict[str, Any] = jwt.decode(
                token,
                key,
                algorithms=["ES256", "RS256"],  # lista cerrada: nunca "none" ni HS*
                issuer=self.issuer,
                audience=self.audience,
                leeway=30,  # segundos, <= 60
                options={"require": ["exp", "iat", "sub"]},
            )
        except jwt.PyJWTError as e:
            raise AuthError(401) from e
        if "cnf" in claims:  # atado a una clave (DPoP/mTLS): sin validar la prueba de posesión, se rechaza
            raise AuthError(401)
        return claims
```

### 10.8.7 .NET 8 con `JwtBearer`

Proyecto: [`docs/examples/no-libs/dotnet`](../examples/no-libs/dotnet) (`Microsoft.AspNetCore.Authentication.JwtBearer` 8.0.34). El middleware baja el discovery y la JWKS con `Authority`; las políticas `orders:read` y `orders:refund` comprueban `permissions` (403) y `acr` (401 de step-up con un `IAuthorizationMiddlewareResultHandler`).

```csharp
// archivo: docs/examples/no-libs/dotnet/Program.cs
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = Issuer, // iss exacto
            ValidateAudience = true,
            ValidAudience = Audience, // aud = identificador del recurso
            ValidAlgorithms = new[] { "ES256", "RS256" }, // lista cerrada: nunca "none" ni HS*
            ValidTypes = new[] { "at+jwt" },
            RequireSignedTokens = true,
            RequireExpirationTime = true,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromSeconds(30), // <= 60 s
            NameClaimType = "sub",
        };
        o.Events = new JwtBearerEvents
        {
            // Token atado a una clave (cnf: DPoP/mTLS): sin validar la prueba de posesión, se rechaza.
            OnTokenValidated = ctx =>
            {
                if (ctx.Principal?.HasClaim(c => c.Type == "cnf") == true) ctx.Fail("cnf");
                return Task.CompletedTask;
            },
        };
    });
```

### 10.8.8 Dart (backend) y Flutter

Backend Dart con `shelf` y el paquete `jose` de pub: [`docs/examples/no-libs/dart`](../examples/no-libs/dart) (`dart analyze --fatal-infos` en la CI). `jose` no cachea la JWKS con límite de frecuencia, así que el ejemplo trae `JwksCache` y construye el `JsonWebKeyStore` con la clave del `kid`.

```dart
// archivo: docs/examples/no-libs/dart/lib/verifier.dart
    final kid = header['kid'];
    if (!const ['ES256', 'RS256'].contains(header['alg']) || header['typ'] != 'at+jwt' || kid is! String) {
      throw AuthException(401); // lista cerrada: nunca "none" ni HS*
    }
    final store = JsonWebKeyStore()..addKey(await _cache.get(kid));
    final Map<String, Object?> claims;
    try {
      final jwt = await JsonWebToken.decodeAndVerify(token, store);
      claims = jwt.claims.toJson();
    } on JoseException {
      throw AuthException(401);
    }
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    const leeway = 30; // segundos, <= 60
    final aud = claims['aud'];
    final audiences = aud is List<Object?> ? aud : [aud];
    final exp = claims['exp'];
    final nbf = claims['nbf'];
    if (claims['iss'] != issuer ||
        !audiences.contains(audience) ||
        exp is! num ||
        exp + leeway < now ||
        (nbf is num && nbf - leeway > now) ||
        claims['sub'] is! String ||
        claims.containsKey('cnf')) {
      throw AuthException(401);
    }
    return claims;
```

**App Flutter.** Sin SDK propio: `flutter_appauth` + `flutter_secure_storage` con Authorization Code y PKCE. El alta del cliente nativo, la configuración de Android e iOS, el refresh con rotación, el step-up y el logout están en [10.9](#109-apps-flutter-ios-y-android); el ejemplo completo en [`flutter_login.dart.txt`](../examples/no-libs/dart/lib/flutter_login.dart.txt).

**Google y Apple en la app.** Con `flutter_appauth` el usuario toca "Continuar con Google" o "Continuar con Apple" **en login-ui** (que se abre en el navegador del sistema) y vuelve a la app por el redirect registrado: ver el caso completo en [11.12](11-casos.md#1112-entrar-con-google-o-con-apple-web-y-móvil). El botón **nativo** (`sign_in_with_apple`, `google_sign_in`) que obtiene un `id_token` local **no se puede canjear hoy** por tokens de guardian: `jwt-bearer` y `token-exchange` exigen un cliente confidencial y una JWKS del emisor registrada a mano, y una app móvil es un cliente público. Es el alcance de la oleada 20 (login nativo); hasta entonces usá el flujo del navegador.

### 10.8.9 PHP (solo `openssl`, sin librerías)

Proyecto: [`docs/examples/no-libs/php`](../examples/no-libs/php) (PHP 8.2 o más, extensión `openssl`; sin Composer ni `firebase/php-jwt`). Arma la clave pública de la JWKS a mano (`SubjectPublicKeyInfo` en DER, para RSA de 2048 bits o más y EC P-256), pasa la firma `R || S` de ES256 a DER para `openssl_verify`, ata el `alg` del token al tipo de la clave (un RS256 contra una clave EC se rechaza) y trae su propia caché de JWKS con refresco limitado ante un `kid` desconocido. Una clave AKP (ML-DSA, perfiles `pq`/`hybrid`) se ignora: `openssl` no la soporta ([10.8.2](#1082-algoritmos-y-perfiles-de-firma)). Si preferís una librería, `firebase/php-jwt` con `JWK::parseKeySet` sigue las mismas reglas, pero `aud`, `typ` y `cnf` quedan de tu lado.

```php
// archivo: docs/examples/no-libs/php/src/Jwks.php
        [$keyAlg, $pem] = $this->cache->get($kid);
        if ($keyAlg !== $alg) {
            throw new AuthException(401); // el alg del token debe coincidir con el tipo de la clave
        }
        $signature = b64urlDecode($parts[2]);
        if ($alg === 'ES256') {
            if (strlen($signature) !== 64) {
                throw new AuthException(401);
            }
            $signature = ecdsaRawToDer($signature);
        }
        $ok = openssl_verify($parts[0] . '.' . $parts[1], $signature, $pem, OPENSSL_ALGO_SHA256);
        if ($ok !== 1) {
            throw new AuthException(401);
        }
        $claims = self::json(b64urlDecode($parts[1]));
        $now = ($this->now)();
        $aud = $claims['aud'] ?? null;
        $audiences = is_array($aud) ? $aud : [$aud];
        $exp = $claims['exp'] ?? null;
        $nbf = $claims['nbf'] ?? null;
        if (($claims['iss'] ?? null) !== $this->issuer
            || !in_array($this->audience, $audiences, true)
            || !is_int($exp) && !is_float($exp)
            || $exp + self::LEEWAY < $now
            || ((is_int($nbf) || is_float($nbf)) && $nbf - self::LEEWAY > $now)
            || !is_string($claims['sub'] ?? null)
            || array_key_exists('cnf', $claims)
        ) {
            throw new AuthException(401);
        }
        return $claims;
```

Además trae el **receptor de webhooks** ([14](./14-eventos-webhooks.md)) en [`Webhook.php`](../examples/no-libs/php/src/Webhook.php) (`hash_hmac` y `hash_equals`, comparación en tiempo constante) y un servidor de prueba (`php -S 127.0.0.1:4200 -t public`). La CI (job `php` de `docs-snippets`) corre `php -l` y [`tests/run.php`](../examples/no-libs/php/tests/run.php), que genera claves ES256 y RS256 con `openssl` y verifica una entrega de webhook firmada por el código Node de guardian.

### 10.8.10 Spring Boot 3 (resource server)

Proyecto: [`docs/examples/spring-resource-server`](../examples/spring-resource-server) (Spring Boot 3.4.1, Java 17, `spring-boot-starter-oauth2-resource-server`). El `issuer` (`https://auth.example.com`) da el discovery y la JWKS (descarga perezosa y con caché); el decoder fija `alg` en `ES256`/`RS256` y `typ` en `at+jwt`, y a los validadores por defecto (`iss`, `exp`, `nbf`) suma uno propio para `aud`. El claim `permissions` pasa a authorities `PERM_<permiso>` y `@PreAuthorize("@permissions.has(authentication, 'orders:read')")` entiende el comodín `orders:*`. Si usás las librerías de guardian, el starter `guardian-spring-boot3-starter` hace esto con `GuardianAuthz` ([8](08-librerias-java.md)); esta receta es para quien prefiere Spring Security puro.

```java
// archivo: docs/examples/spring-resource-server/src/main/java/example/resourceserver/SecurityConfig.java
    NimbusJwtDecoder decoder = NimbusJwtDecoder.withIssuerLocation(issuer)
        .jwsAlgorithms(algs -> {
          algs.clear();
          algs.add(SignatureAlgorithm.ES256);
          algs.add(SignatureAlgorithm.RS256);
        })
        .jwtProcessorCustomizer(
            processor -> processor.setJWSTypeVerifier(new DefaultJOSEObjectTypeVerifier<>(new JOSEObjectType("at+jwt"))))
        .build();
    OAuth2TokenValidator<Jwt> validator =
        new DelegatingOAuth2TokenValidator<>(JwtValidators.createDefaultWithIssuer(issuer), new AudienceValidator(audience));
    decoder.setJwtValidator(validator);
    return decoder;
```

La CI (job `spring-resource-server`) compila y corre sus pruebas con el `JwtDecoder` mockeado (401 sin token o con token inválido, 200 con el permiso, comodín, 403 sin el permiso o sin el claim, y el validador de `aud`).

### 10.8.11 Webhooks y otros lenguajes

- **Verificar webhooks (GRS-1)** sin librería: Node con `node:crypto` en [14.9](./14-eventos-webhooks.md#149-receptor-en-node-sin-librerías-solo-nodecrypto) y PHP en [10.8.9](#1089-php-solo-openssl-sin-librerías); con las librerías de guardian, `verifyWebhook` en Node ([9](09-librerias-node.md)) y `WebhookVerifier` en Java ([14.10](./14-eventos-webhooks.md#1410-receptor-en-java-con-el-verificador-existente)).
- **Otros lenguajes** (Ruby, Rust, Elixir...): las diez reglas de [10.8.1](#1081-qué-validar-checklist) no cambian; usá el verificador JWT del lenguaje y comprobá a mano lo que no traiga (`aud`, `typ`, `cnf`).

### 10.8.12 Introspección (RFC 7662) como alternativa

Los access tokens son JWT que se validan localmente: no cuestan una llamada por request. Si necesitás **revocación inmediata** (un token revocado o de una sesión cerrada deja de valer antes de su `exp`, que es de 15 minutos como máximo), o si tu lenguaje no tiene un buen verificador JWT, tu backend puede preguntarle al servidor: `POST /oauth2/introspect` con las credenciales de un **cliente confidencial** (`introspection_endpoint` del discovery; ver [04a](./04a-api-publica.md#post-oauth2introspect)). Responde `{"active": true, "sub", "aud", "scope", "exp", ...}` (y `permissions` si el token lo lleva) o `{"active": false}`; comprobá igual `aud` y `iss` en la respuesta. Cuesta una ida y vuelta por request (cacheá el resultado unos segundos) y acopla tu disponibilidad a la del auth-server; la respuesta no incluye `acr`, así que para el step-up seguís leyendo el JWT. Se pueden combinar: validación local siempre y introspección solo para rutas críticas.

### 10.8.13 Errores comunes

- Aceptar el `alg` que trae el token, o dejar `none`/`HS256` habilitados: la lista de `alg` va en el verificador, no se lee del token.
- No comprobar `aud`: cualquier token válido de guardian (pedido para otra API) pasa. Es el error más caro.
- Comparar `iss` normalizado (sin barra final, minúsculas): es una comparación exacta de string.
- No tratar `aud` como arreglo: puede ser un string o una lista.
- Pedir la JWKS en cada request, o no volverla a pedir nunca (la primera rotación de claves corta el servicio).
- Fallar abierto cuando la JWKS no está disponible (aceptar sin verificar) o devolver 401 en vez de 503.
- Confundir 401 y 403: sin token o token inválido, 401; permiso insuficiente, 403; `acr` o autenticación vieja, 401 con `insufficient_user_authentication`.
- Aceptar un ID token como access token (comprobá `typ: at+jwt`) o un token con `cnf` sin validar la prueba de posesión.
- Tolerancia de reloj de minutos u horas: con 30 s sobra.

## 10.9 Apps Flutter (iOS y Android)

**Decisión: guardian no publica un SDK de Dart ni de Flutter.** El login de una app móvil es OpenID Connect estándar (Authorization Code + PKCE en el navegador del sistema, RFC 8252) y ya existen paquetes mantenidos que lo hacen bien: `flutter_appauth` (envoltorio de AppAuth para Android e iOS), `flutter_secure_storage` (Keychain y Keystore) y `http` o `dio`. Un SDK propio sería código de seguridad más que mantener, atado a un solo framework, sin nada que `flutter_appauth` no haga contra el discovery de guardian. Lo que esta sección aporta es la receta: cómo registrar el cliente, qué configurar en cada plataforma y cómo manejar refresh, step-up y logout. Para validar tokens en un backend Dart, ver [10.8.8](#1088-dart-backend-y-flutter).

```mermaid
sequenceDiagram
    participant App as App Flutter
    participant Nav as Navegador del sistema
    participant AS as auth-server
    participant API as Tu API
    App->>Nav: authorizeAndExchangeCode con PKCE y resource
    Nav->>AS: GET /oauth2/authorize
    AS-->>Nav: login, MFA, terminos y consentimiento
    Nav-->>App: redirect con code
    App->>AS: POST /oauth2/token con code_verifier
    AS-->>App: access, refresh e id token
    App->>API: Bearer access token
    API-->>App: 401 insufficient_user_authentication con acr_values
    App->>Nav: login de nuevo con acr_values y max_age
    App->>AS: POST /oauth2/token grant refresh_token
    AS-->>App: access y refresh NUEVO
```

### 10.9.1 Registrar el cliente nativo

Con la API de administración (el mismo cuerpo se carga en admin-console, **Clientes OAuth → Nuevo cliente**, con _Tipo de aplicación_ = nativa):

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/clients" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"App móvil","type":"public","applicationType":"native",
       "grantTypes":["authorization_code","refresh_token"],
       "redirectUris":["com.example.app:/oauth2redirect","https://app.example.com/callback"],
       "postLogoutRedirectUris":["com.example.app:/logout"],
       "scopes":["openid","profile","email"],
       "audiences":["https://api.example.com"],
       "requireConsent":true}'
# 201 {"clientId":"cl_...","applicationType":"native","type":"public","requireConsent":true,"trustedFirstParty":false, ...}
```

El `clientId` lo genera el servidor y es lo que va en la app (no es un secreto: el cliente es público). Los campos y las razones de rechazo están en [4b, Clientes nativos](./04b-api-administracion.md#clientes-nativos-apps-móviles-y-de-escritorio-rfc-8252). **El `seed.json` no declara clientes OAuth propios** (solo los de la consola y de Mi cuenta, más tenants, recursos, captcha, términos y federación), así que el alta de la app se hace por la API, la consola o un API Client; si la guardás como código, que sea el `curl` de arriba en tu pipeline.

| Redirect                                                         | Pros                                                                                                                       | Contras                                                                                                                                                                                                |
| ---------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **App Link / Universal Link** `https://app.example.com/callback` | Solo la app dueña del dominio lo abre (verificado por el sistema). Puede omitir el consentimiento sin `trustedFirstParty`. | Exige publicar `assetlinks.json` y `apple-app-site-association` en tu dominio, y no abre desde un navegador embebido o en algunos emuladores.                                                          |
| **Esquema propio** `com.example.app:/oauth2redirect`             | Cero infraestructura: solo el manifiesto y el `Info.plist`.                                                                | Cualquier app instalada puede declarar el mismo esquema (RFC 8252 §8.6). PKCE evita que canjee el código, pero guardian muestra consentimiento siempre; omitirlo exige `trustedFirstParty` (auditado). |
| **Loopback** `http://127.0.0.1/callback`                         | Es lo indicado en escritorio y CLI. El puerto es libre.                                                                    | No sirve en móvil. Nunca `localhost`: es `127.0.0.1` o `[::1]`.                                                                                                                                        |

En producción móvil conviene el App Link; el esquema propio es el camino rápido para desarrollo y apps sin dominio. Se pueden registrar los dos y usar uno por entorno.

### 10.9.2 Configuración de la plataforma

**Android.** El esquema propio se declara en `android/app/build.gradle` (lo lee `flutter_appauth`; es solo el esquema, sin la ruta):

```groovy
android {
    defaultConfig {
        manifestPlaceholders += [appAuthRedirectScheme: 'com.example.app']
    }
}
```

Para un App Link, el `intent-filter` verificado en `AndroidManifest.xml` (la `activity` que recibe el redirect) y el archivo en `https://app.example.com/.well-known/assetlinks.json`:

```xml
<intent-filter android:autoVerify="true">
    <action android:name="android.intent.action.VIEW" />
    <category android:name="android.intent.category.DEFAULT" />
    <category android:name="android.intent.category.BROWSABLE" />
    <data android:scheme="https" android:host="app.example.com" android:pathPrefix="/callback" />
</intent-filter>
```

```json
[
  {
    "relation": ["delegate_permission/common.handle_all_urls"],
    "target": {
      "namespace": "android_app",
      "package_name": "com.example.app",
      "sha256_cert_fingerprints": ["AA:BB:CC:...:FF"]
    }
  }
]
```

**iOS.** El esquema propio va en `ios/Runner/Info.plist`:

```xml
<key>CFBundleURLTypes</key>
<array>
  <dict>
    <key>CFBundleURLSchemes</key>
    <array><string>com.example.app</string></array>
  </dict>
</array>
```

Para un Universal Link, el dominio asociado (`applinks:app.example.com`) en _Signing & Capabilities → Associated Domains_ y el archivo `https://app.example.com/.well-known/apple-app-site-association` (sin extensión, `application/json`, sin redirecciones):

```json
{
  "applinks": {
    "details": [{ "appIDs": ["TEAMID.com.example.app"], "components": [{ "/": "/callback*" }] }]
  }
}
```

### 10.9.3 La app: login, refresh, API, step-up y logout

Dependencias con versiones exactas en `pubspec.yaml`: `flutter_appauth: 13.3.0`, `flutter_secure_storage: 11.2.0` y `http: 1.7.0`. El ejemplo completo está en [`flutter_login.dart.txt`](../examples/no-libs/dart/lib/flutter_login.dart.txt) (la CI lo analiza con `flutter analyze` en un proyecto mínimo generado, Flutter 3.44.8) y la lógica pura, sin Flutter, en [`step_up.dart`](../examples/no-libs/dart/lib/step_up.dart), que sí se analiza y se prueba en la CI (`dart analyze --fatal-infos` y `dart test`).

**Login.** `authorizeAndExchangeCode` abre el navegador del sistema (nunca un `WebView`), hace PKCE solo y usa el discovery del `issuer`. El parámetro `resource` fija la audiencia del access token y, con ella, los `permissions` de esa API ([18b](./04b-api-administracion.md)); `prompt` y `acr_values` permiten forzar login o MFA:

```dart
// archivo: docs/examples/no-libs/dart/lib/flutter_login.dart.txt
    final result = await _appAuth.authorizeAndExchangeCode(
      AuthorizationTokenRequest(
        _clientId,
        _redirect,
        issuer: _issuer,
        scopes: _scopes,
        promptValues: prompt == null ? null : [prompt],
        additionalParameters: {
          'resource': _api,
          if (acrValues != null) 'acr_values': acrValues,
          if (maxAge != null) 'max_age': '$maxAge',
        },
      ),
    );
```

Todo lo que haga falta antes de emitir el código ocurre en el navegador y la app no hace nada: **MFA**, **aceptación de términos** ([11.13](./11-casos.md)), consentimiento y el login con Google o Apple ([11.12](./11-casos.md#1112-entrar-con-google-o-con-apple-web-y-móvil)), que son botones de la pantalla de guardian. El botón nativo con `id_token` local existe como variante **sin navegador**, solo para apps propias de confianza: ver [10.9.5](#1095-login-nativo-sin-navegador-solo-apps-propias).

**Guardado.** Access, refresh e id token van en `flutter_secure_storage`. Nunca en `SharedPreferences`, en un archivo ni en el log.

**Refresh con rotación.** Cada `refresh_token` sirve **una vez**: la respuesta trae uno nuevo y la app tiene que guardarlo siempre. Reusar uno ya usado hace que guardian revoque toda la familia ([5.7](./05-flujos.md#57-refresh-con-rotación-y-detección-de-reuso)). Por eso el servicio hace un solo refresh a la vez (dos hilos renovando con el mismo token parecen un reuso) y trata `invalid_grant` como sesión terminada:

```dart
// archivo: docs/examples/no-libs/dart/lib/flutter_login.dart.txt
    try {
      final r = await _appAuth.token(
        TokenRequest(_clientId, _redirect, issuer: _issuer, refreshToken: refreshToken, scopes: _scopes),
      );
      // La rotación entrega un refresh token NUEVO y el anterior deja de servir: guardá siempre el nuevo.
      await _save(r.accessToken, r.refreshToken ?? refreshToken, r.idToken, r.accessTokenExpirationDateTime);
    } on FlutterAppAuthPlatformException catch (e) {
      if (mustLogOut(e.platformErrorDetails.error)) {
        await _clear(); // vencido, revocado o reusado (guardian revocó la familia): no se reintenta
        throw const SessionExpired();
      }
      rethrow; // red caída u otro error transitorio: no cerrar la sesión
    }
```

**Llamar a la API.** `Authorization: Bearer <access token>`; si el access token vence en menos de un minuto se renueva antes (`needsRefresh`, con margen por si el reloj del dispositivo está corrido). Un 401 normal se reintenta **una vez** tras renovar.

**Step-up (RFC 9470).** Si la API exige MFA o una autenticación reciente responde `401` con `WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="urn:guardian:acr:2", max_age="300"`. La app lo lee con `parseStepUp` y vuelve a hacer login con esos valores (`prompt: 'login'`); el token nuevo trae el `acr` y el `auth_time` que la API pide:

```dart
// archivo: docs/examples/no-libs/dart/lib/step_up.dart
StepUpChallenge? parseStepUp(String? wwwAuthenticate) {
  if (wwwAuthenticate == null) return null;
  final header = wwwAuthenticate.trim();
  if (!header.toLowerCase().startsWith('bearer ')) return null;
  final params = <String, String>{
    for (final m in _param.allMatches(header)) m.group(1)!.toLowerCase(): m.group(2)!.replaceAll(r'\"', '"'),
  };
  if (params['error'] != 'insufficient_user_authentication') return null;
  final maxAge = int.tryParse(params['max_age'] ?? '');
  return StepUpChallenge(
    acrValues: params['acr_values'],
    maxAge: maxAge != null && maxAge >= 0 ? maxAge : null,
  );
}
```

**403 por permisos.** Un `403` significa que el usuario no tiene el permiso: reautenticar no lo arregla. Mostrá el aviso y, si hace falta, pedí el permiso a un administrador. Leer `permissions` del token sirve para mostrar u ocultar botones, pero la API es la que decide.

**Logout.** `endSession` con el `id_token` y el `post_logout_redirect_uri` registrado cierra la sesión en guardian (`/oauth2/logout`) y vuelve a la app; el servicio borra además todos los tokens locales (primero, para que un fallo de red no deje la sesión abierta en el teléfono).

### 10.9.4 Errores comunes

- **`redirect_uri` no coincide** (400, sin redirección): la comparación es exacta. Mayúsculas, otra ruta o una `/` de más fallan; el esquema de `build.gradle` (`com.example.app`) y el redirect de la app (`com.example.app:/oauth2redirect`) tienen que ser el mismo que el registrado.
- **Esquema sin punto** (`myapp:/cb`) o genérico (`intent`, `chrome`): el alta responde 422 `redirectUris`; usá dominio inverso.
- **`localhost` como loopback**: no se acepta; es `127.0.0.1` o `[::1]`.
- **Reloj del dispositivo corrido**: la app cree que el token vence antes o después. Calculá el vencimiento con `expires_in` del servidor y deja margen; si el reloj está muy mal, el chequeo de `iss`/`exp` de tu API es el que cuenta.
- **Tokens en `SharedPreferences`**: se leen con una copia de seguridad o un teléfono con root. Solo el almacén seguro.
- **Guardar el access token y olvidar el refresh nuevo**: la segunda renovación usa un refresh ya rotado, guardian lo toma por reuso y cierra la sesión.
- **Dos renovaciones en paralelo** (varias pantallas a la vez): mismo efecto; serializalas como hace `AuthService.refresh`.
- **`WebView` en vez del navegador del sistema**: Google lo bloquea y el login no comparte sesión con el navegador (RFC 8252 §8.12).
- **Cliente `confidential` para una app**: un nativo es siempre `public`; un secreto dentro del binario no es secreto.

### 10.9.5 Login nativo sin navegador (solo apps propias)

**Cuándo elegir cada uno.** El camino por defecto es el de [10.9.3](#1093-la-app-login-refresh-api-step-up-y-logout): `flutter_appauth` y el navegador del sistema (RFC 8252). Comparte sesión con el navegador, no maneja nunca la contraseña dentro de la app, y todo lo nuevo que agregue guardian (pantallas de MFA, términos, passkeys, enrolamiento de factores) funciona sin tocar la app. El login nativo de esta sección reemplaza las pantallas del servidor por pantallas **tuyas** que hablan JSON con [`/v1/native/login/*`](./04a-api-publica.md#login-nativo-sin-navegador-v1nativelogin): conviene solo si la app es **propia y de confianza** y necesitás una experiencia 100 % nativa (sin salto al navegador) o el botón nativo de Google o Apple.

| Criterio                             | AppAuth + navegador (por defecto)    | Login nativo sin navegador                                     |
| ------------------------------------ | ------------------------------------ | -------------------------------------------------------------- |
| La app ve la contraseña              | No                                   | Sí (la escribe la persona en tu pantalla)                      |
| Apps de terceros o que no controlás  | Sí                                   | **No**: solo `native` + `trustedFirstParty` (si no, 403)       |
| Enrolar un factor MFA (QR, passkey)  | Sí, en las pantallas de guardian     | No: `403 mfa_enrollment_required`, se hace en el navegador     |
| WebAuthn como segundo factor         | Sí                                   | No (necesita el origen de una página web)                      |
| SSO con otras apps en el dispositivo | Sí (cookie del navegador)            | No (no hay sesión de navegador)                                |
| Botón nativo de Google o Apple       | Solo por la pantalla web de guardian | Sí, con `id_token`                                             |
| Mantenimiento de la UI               | Ninguno                              | Tuyo: cada paso nuevo del servidor hay que dibujarlo en la app |

**Por qué no es ROPC.** El grant `password` (RFC 6749 §4.3) hace que la app mande credenciales directo al endpoint de tokens y se lleve tokens: se saltea MFA, términos, captcha y el consentimiento, y OAuth 2.1 lo eliminó. Acá **no se agrega ese grant**: los endpoints nativos nunca emiten tokens; solo avanzan una interacción de `/authorize` y, al final, entregan un **authorization code atado a PKCE** (`code_challenge` S256 obligatorio, `redirect_uri` registrada) que la app canjea en `/oauth2/token` con su `code_verifier`. Así se reutilizan refresh con rotación, DPoP, claims, auditoría, MFA por cliente y términos; un code robado no sirve sin el verifier.

**Alta del cliente.** Nativo y de confianza, sin consentimiento obligatorio (la persona usa tu propia app):

```bash
curl -sS -X POST "$AS/v1/admin/tenants/$T/clients" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"App móvil","type":"public","applicationType":"native","trustedFirstParty":true,
       "requireConsent":false,"grantTypes":["authorization_code","refresh_token"],
       "redirectUris":["com.example.app:/oauth2redirect"],
       "scopes":["openid","profile","email"],"audiences":["https://api.example.com"]}'
```

Para el botón de Google o Apple, cargá en la fuente de federación los `nativeClientIds` (client IDs de iOS y Android, o el bundle id) como se explica en [4a](./04a-api-publica.md#post-v1nativeloginflowfederated).

**El servicio de la app.** Solo texto de referencia (no se compila ni se prueba en la CI); `crypto` y `http` son los paquetes oficiales. La contraseña vive en memoria lo que dura la llamada y nunca se guarda ni se loguea:

```dart
import 'dart:convert';
import 'dart:math';
import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;

/// Resultado de un paso del flujo nativo: o hay que mostrar otra pantalla, o hay un code.
sealed class NativeStep {}
class NeedMfa extends NativeStep { final List<Map<String, dynamic>> factors; NeedMfa(this.factors); }
class NeedTerms extends NativeStep { final List<Map<String, dynamic>> documents; NeedTerms(this.documents); }
class Done extends NativeStep { final String code; Done(this.code); }

class NativeLoginException implements Exception {
  final int status;
  final String error; // invalid_grant, captcha_required, mfa_enrollment_required...
  final int? retryAfterSeconds;
  NativeLoginException(this.status, this.error, [this.retryAfterSeconds]);
}

class NativeAuthService {
  NativeAuthService(this._client);
  final http.Client _client;
  static const _base = 'https://auth.example.com';
  static const _clientId = 'cl_EXAMPLE';
  static const _redirect = 'com.example.app:/oauth2redirect';

  late String _verifier;
  late String _flowId;
  String? federationNonce;

  static String _random(int bytes) {
    final r = Random.secure();
    return base64Url.encode(List<int>.generate(bytes, (_) => r.nextInt(256))).replaceAll('=', '');
  }

  Future<Map<String, dynamic>> _post(String path, Map<String, dynamic> body, {Map<String, String>? headers}) async {
    final res = await _client.post(
      Uri.parse('$_base$path'),
      headers: {'Content-Type': 'application/json', ...?headers},
      body: jsonEncode({'client_id': _clientId, ...body}),
    );
    final json = jsonDecode(res.body) as Map<String, dynamic>;
    if (res.statusCode != 200) {
      throw NativeLoginException(res.statusCode, json['error'] as String? ?? 'server_error',
          int.tryParse(res.headers['retry-after'] ?? ''));
    }
    return json;
  }

  NativeStep _step(Map<String, dynamic> j) => switch (j['next']) {
        'mfa' => NeedMfa(List<Map<String, dynamic>>.from((j['mfa'] as Map)['factors'] as List)),
        'terms' => NeedTerms(List<Map<String, dynamic>>.from(j['documents'] as List)),
        _ => Done(j['code'] as String),
      };

  /// 1. Arranca el flujo con PKCE. Devuelve el captcha y las fuentes federadas que ofrece el servidor.
  Future<Map<String, dynamic>> start() async {
    _verifier = _random(32);
    final challenge = base64Url.encode(sha256.convert(utf8.encode(_verifier)).bytes).replaceAll('=', '');
    final j = await _post('/v1/native/login/start', {
      'redirect_uri': _redirect,
      'scope': 'openid profile email offline_access',
      'code_challenge': challenge,
      'code_challenge_method': 'S256',
      'state': _random(16),
    });
    _flowId = j['flow_id'] as String;
    federationNonce = j['federation_nonce'] as String?;
    return j;
  }

  /// 2a. Contraseña (con el token de captcha si `start` dijo que el tenant lo exige).
  Future<NativeStep> password(String email, String password, {String? captchaToken}) async =>
      _step(await _post('/v1/native/login/$_flowId/password', {'username': email, 'password': password},
          headers: {if (captchaToken != null) 'X-Captcha-Token': captchaToken}));

  /// 2b. Google: el SDK recibe `federationNonce` tal cual. Apple: el SHA-256 hexadecimal.
  Future<NativeStep> federated(String sourceId, String idToken, {Map<String, dynamic>? appleUser}) async =>
      _step(await _post('/v1/native/login/$_flowId/federated',
          {'source': sourceId, 'id_token': idToken, if (appleUser != null) 'user': appleUser}));

  String appleNonce() => sha256.convert(utf8.encode(federationNonce!)).toString();

  /// 3. Segundo factor: totp, otp (email o SMS, antes `sendOtp`) o recovery.
  Future<NativeStep> verifyMfa(String method, String code, {String? factorId}) async => _step(await _post(
      '/v1/native/login/$_flowId/mfa',
      {'action': 'verify', 'method': method, 'code': code, if (factorId != null) 'factor_id': factorId}));

  Future<void> sendOtp(String factorId) async =>
      _post('/v1/native/login/$_flowId/mfa', {'action': 'send_otp', 'factor_id': factorId});

  /// 4. Términos: se aceptan los documentos que mostró la app, con su versión.
  Future<NativeStep> acceptTerms(List<Map<String, dynamic>> documents) async => _step(await _post(
      '/v1/native/login/$_flowId/terms',
      {'accept': [for (final d in documents) {'id': d['id'], 'version': d['version']}]}));

  /// 5. Canje del code: es el endpoint normal. Guardá los tokens en flutter_secure_storage.
  Future<Map<String, dynamic>> redeem(String code) async {
    final res = await _client.post(Uri.parse('$_base/oauth2/token'), body: {
      'grant_type': 'authorization_code',
      'client_id': _clientId,
      'code': code,
      'redirect_uri': _redirect,
      'code_verifier': _verifier,
    });
    if (res.statusCode != 200) throw NativeLoginException(res.statusCode, 'invalid_grant');
    return jsonDecode(res.body) as Map<String, dynamic>;
  }
}
```

La pantalla decide por el tipo de `NativeStep` (`switch`): `NeedMfa` abre la pantalla de código, `NeedTerms` la de aceptación y `Done` llama a `redeem`. Los errores se muestran siempre con el mismo texto (`invalid_grant` = "credenciales incorrectas"); `captcha_required` abre el widget de captcha y reintenta; `mfa_enrollment_required` manda a la persona al flujo de navegador de 10.9.3; con `429` esperá `retryAfterSeconds`. Tras un `redeem` correcto, el refresh y el logout son exactamente los de [10.9.3](#1093-la-app-login-refresh-api-step-up-y-logout).

**Atestación de la app (opcional).** Si el cliente tiene la [atestación](./04a-api-publica.md#atestación-de-app-play-integrity-y-app-attest) en `shadow` o `enforce`, `start` devuelve `attestation.challenge` y la app manda la prueba junto con la contraseña o el `id_token`. Solo texto, sin código de plataforma: en **Android** se usa la API de Play Integrity (`IntegrityManager`, expuesta en Flutter por un plugin de la comunidad o por un canal de plataforma propio): se crea el proveedor con el número de proyecto de Google Cloud y se pide el token con `requestHash`/`nonce` igual al `challenge` (base64url); el resultado es el `integrity_token` que va en `{ "platform": "android", "integrity_token": ... }`. En **iOS** se usa `DCAppAttestService` (de nuevo con un plugin o un canal de plataforma): la primera vez `generateKey()` y `attestKey(keyId, clientDataHash)` con `clientDataHash = SHA-256(challenge en UTF-8)`, y se manda `{ "platform": "ios", "key_id", "attestation_object" }`; las siguientes veces `generateAssertion(keyId, clientDataHash)` y se manda `{ "platform": "ios", "key_id", "assertion" }`. Guardá el `keyId` en el almacenamiento seguro y generá una clave nueva si el servidor responde `attestation_failed` por clave desconocida. Pedí la prueba **después** de que `start` responda (el desafío es del flujo) y volvé a pedirla en cada reintento de contraseña. Recordá los límites: sube el costo del ataque pero no lo hace imposible, y Play Integrity y App Attest pueden no estar disponibles en emuladores o dispositivos sin servicios de Google.

**Errores comunes.**

- **Reusar el `flow_id` tras un error `404`**: el flujo se cerró (5 intentos fallidos, vencimiento o ya terminó). Llamá a `start` de nuevo con un `code_verifier` nuevo.
- **Pasar el `federation_nonce` de otro flujo al SDK** (o reusar un `id_token`): `401 invalid_grant`. Cada `start` trae un nonce nuevo y cada `id_token` se acepta una vez.
- **Apple con el nonce literal**: el `id_token` trae lo que recibió el SDK; con Apple hay que pasarle el SHA-256 hexadecimal (`appleNonce()`).
- **Usar el client ID web como `aud`**: el servidor solo acepta los `nativeClientIds` de la fuente.
- **Guardar la contraseña "para reintentar"**: no la guardes; pedila de nuevo.
