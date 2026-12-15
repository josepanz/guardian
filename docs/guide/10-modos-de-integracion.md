# 10. Modos de integración

guardian se puede adoptar de cuatro maneras. Este capítulo te ayuda a elegir y, para cada modo, muestra la secuencia, los pasos exactos y un ejemplo de punta a punta en Node. Las partes de Java viven en [el capítulo de librerías Java](./08-librerias-java.md) y se enlazan donde corresponde.

Antes de empezar conviene tener a mano:

- [Configuración](./03-configuracion.md): variables de entorno del auth-server.
- [API de administración](./04b-api-administracion.md): todos los endpoints `/v1/admin/...` que se usan acá.
- [Flujos](./05-flujos.md): secuencias de cada protocolo.
- [Librerías Node](./09-librerias-node.md): opciones de cada paquete.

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

| Clave de `config`                        | Default                | Efecto                                                                                                              |
| ---------------------------------------- | ---------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `issuer`, `clientId`                     | (obligatorias)         | Se exigen en el `id_token` (`iss` y `aud`)                                                                          |
| `authorizationEndpoint`, `tokenEndpoint` | (obligatorias)         | `https` en producción. El de autorización no pasa por la allowlist de salida (lo abre el navegador); el de token sí |
| `jwksUri` o `jwks`                       | una de las dos         | JWKS del IdP, por URL o estática                                                                                    |
| `scope`                                  | `openid email profile` | Scopes pedidos                                                                                                      |
| `tokenAuthMethod`                        | secreto en el cuerpo   | `client_secret_basic` manda `Authorization: Basic`                                                                  |
| `allowedAlgs`                            | `["RS256","ES256"]`    | Subconjunto de `RS256`, `ES256`, `EdDSA`                                                                            |
| `emailClaim`, `nameClaim`                | `email`, `name`        | Claims de donde salen los datos del usuario                                                                         |
| `trustUnverifiedEmail`                   | `false`                | Aceptar el email aunque `email_verified` no sea `true`                                                              |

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
