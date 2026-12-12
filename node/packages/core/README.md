# @josepanz/guardian-core

Core criptográfico de guardian en TypeScript: los algoritmos propios (GKD-1, GAK-1, GRS-1, GEE-1, GCT-1, GKB-1, GHE-1, SSS-1, OTP y tokens), los perfiles post-cuánticos y el pipeline de credenciales (`access`) que usan los adapters. Produce exactamente los mismos bytes que el core Java: ambos se validan contra los vectores de [`spec/`](../../../spec/README.md).

No lee `process.env`: toda la configuración llega por parámetros. Solo se exporta lo seguro para producción; las variantes con aleatoriedad inyectada (`*WithIv`, `*WithNonce`) existen solo para los vectores.

## Instalación

Se publica en GitHub Packages (registro privado, scope `@josepanz`). Configurá el `.npmrc` como indica [`docs/install-node.md`](../../../docs/install-node.md) y después:

```bash
pnpm add @josepanz/guardian-core
```

Requiere Node `^22.24.0 || >=24.24.0`.

## Uso mínimo

Cifrado en reposo con contexto (GEE-1) sobre un `KeyRing` derivado con GKD-1:

```ts
import { KeyRing, decrypt, encrypt } from "@josepanz/guardian-core";

// En producción las ROOT salen de un MasterKeyProvider (env, archivo, KMS o PKCS#11), nunca del código.
const ring = new KeyRing([{ version: 1, root: rootBytes, state: "active" }]);

const blob = encrypt(ring, {
  context: "user.email",
  recordId: "u-123",
  plaintext: Buffer.from("ana@example.com"),
});
const plain = decrypt(ring, { blob, context: "user.email", recordId: "u-123" });
```

API key GAK-1 derivada (el secreto se muestra una sola vez):

```ts
import { generateApiKey, parseApiKey } from "@josepanz/guardian-core";

const { key, kid } = generateApiKey(ring, {
  version: 1,
  tenant: "acme",
  client: "billing",
  generation: 1,
  env: "live",
});
parseApiKey(key); // { prefix, env, kid, secret, check }: solo parsea el formato, no valida
```

## Qué exporta

- **Derivación y claves:** `KeyRing`, `gkdSk`, `gkdChild`, `EnvMasterKeyProvider`, `FileMasterKeyProvider`, `KmsMasterKeyProvider`, `Pkcs11MasterKeyProvider`.
- **Algoritmos:** GAK-1 (`generateApiKey`, `validateApiKey`), GRS-1 (`signRequest`, `verifyRequest`), GEE-1 (`encrypt`, `decrypt`, `reencrypt`), GCT-1 (`issueCaptchaToken`, `verifyCaptchaToken`), GKB-1 (`wrapKey`, `unwrapKey`), GHE-1 (`gheSeal`, `gheOpen`), SSS-1 (`splitSecret`, `combineShares`), OTP (`hotp`, `totp`, códigos de recuperación), contraseñas Argon2id (`hashPassword`, `verifyPassword`).
- **Tokens y sesión:** `signAccessToken`, `verifyAccessTokenStrict`, `createRemoteJwksVerifier`, refresh con detección de reuso, CSRF, cookies y `BffSession`.
- **Post-cuántico:** `profileSpec`, `resolveProfile`, `validatePolicy` (perfiles `classic`, `hybrid` y `pq`), ML-KEM, X-Wing, ML-DSA y SLH-DSA.
- **Pipeline de acceso (`access`):** `GuardianPipeline`, `defineCredential`, `jwtCredential`, `apiKeyCredential`, `basicCredential`, `grsCredential`, `introspectionCredential`, `remote*Credential`, políticas y step-up.

El subpath `@josepanz/guardian-core/access` reexporta solo el pipeline de acceso.

## Configuración

Sin variables de entorno. La master key y los estados de versión (`active`, `verify-only`, `retired`) los provee quien integra (ver [`docs/OPERATIONS.md`](../../../docs/OPERATIONS.md), sección de rotación de la master key).

## Ceremonia de claves

El paquete trae el binario `guardian-keyceremony` (`generate`, `split`, `combine`, `verify-kcv`) para generar y repartir la master key con SSS-1:

```bash
npx guardian-keyceremony generate --bytes 32 --out root_v1.hex
```

## Más información

- [Instalación de las librerías Node](../../../docs/install-node.md)
- [Arquitectura](../../../docs/ARCHITECTURE.md) y [modelo de seguridad](../../../docs/SECURITY-MODEL.md)
- Especificaciones: [GKD-1](../../../spec/GKD-1.md), [GAK-1](../../../spec/GAK-1.md), [GRS-1](../../../spec/GRS-1.md), [GEE-1](../../../spec/GEE-1.md), [GCT-1](../../../spec/GCT-1.md), [GKB-1](../../../spec/GKB-1.md), [GHE-1](../../../spec/GHE-1.md), [PQ-PROFILES](../../../spec/PQ-PROFILES.md)
- [Guía para asistentes de código](../../../AGENTS.md)
- Licencia Apache-2.0 ([`LICENSE`](../../../LICENSE)).
