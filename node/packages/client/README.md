# @josepanz/guardian-client

Cliente saliente de guardian sobre `fetch`: estrategias de autenticación (Basic, API key, Bearer, OAuth `client_credentials` con caché y single-flight, firma GRS-1), reintentos con backoff solo en métodos idempotentes y timeouts.

## Instalación

Se publica en GitHub Packages (registro privado, scope `@josepanz`). Configurá el `.npmrc` como indica [`docs/install-node.md`](../../../docs/install-node.md) y después:

```bash
pnpm add @josepanz/guardian-client
```

Requiere Node `^22.24.0 || >=24.24.0`.

Depende de `@josepanz/guardian-core`; no requiere peers.

## Uso mínimo

```ts
import { clientCredentials, createClient } from "@josepanz/guardian-client";

const client = createClient({
  baseUrl: "https://api.example.com",
  auth: clientCredentials({
    tokenUrl: "https://auth.example.com/oauth2/token",
    clientId: "billing",
    clientSecret: process.env.CLIENT_SECRET ?? "",
    scope: "items:read",
  }),
});

const res = await client.request("/items");
```

## API

- **`createClient` / `GuardianClient`:** opciones `baseUrl`, `auth`, `fetch`, `timeoutMs`, `retry` y `allowInsecureHttp` (solo desarrollo; sin él exige https). `request(path, { method, headers, body })`.
- **Estrategias:** `basic`, `apiKey`, `bearer`, `clientCredentials`, `appAttestation`, `grs1` y `composite` (por ejemplo `apiKey` + `grs1`; dos estrategias que escriban `authorization` son un error).
- **`appAttestation`:** token de cliente sin usuario a cambio de la atestación de la app (Play Integrity / App Attest; la app aporta `prove(challenge)`, y en iOS puede devolver `clientDataHash`). Opcional `dpop: createDpopSigner()`: el canje lleva la prueba DPoP (reintenta una vez si el servidor pide nonce), el token sale ligado y cada request va con `Authorization: DPoP` y una prueba nueva. Detalle en la [guía 9](../../../docs/guide/09-librerias-node.md).

## Configuración

Sin `process.env`: los secretos los inyecta quien integra.

## Más información

- [Instalación de las librerías Node](../../../docs/install-node.md)
- [Arquitectura](../../../docs/ARCHITECTURE.md) y [modelo de seguridad](../../../docs/SECURITY-MODEL.md)
- [Guía para asistentes de código](../../../AGENTS.md)
- Licencia Apache-2.0 ([`LICENSE`](../../../LICENSE)).
