# @josepanz/guardian-express

Adapter Express (y Connect) de guardian: middlewares por ruta con el mismo pipeline de credenciales que NestJS. Express no tiene deny por defecto global: cada ruta protegida monta su middleware, y una política vacía deniega.

## Instalación

Se publica en GitHub Packages (registro privado, scope `@josepanz`). Configurá el `.npmrc` como indica [`docs/install-node.md`](../../../docs/install-node.md) y después:

```bash
pnpm add @josepanz/guardian-express
```

Requiere Node `^22.24.0 || >=24.24.0`.

Peers: `express` (>=4); `passport` es opcional.

## Uso mínimo

```ts
import express from "express";
import { createGuardian, currentPrincipal, jwtCredential } from "@josepanz/guardian-express";

const guardian = createGuardian({
  credentials: [
    jwtCredential({
      jwksUri: "https://auth.example.com/.well-known/jwks.json",
      issuer: "https://auth.example.com",
      audience: "https://auth.example.com/v1/client",
    }),
  ],
});

const app = express();
app.get("/orders", guardian.requirePermissions("orders:read"), (req, res) => {
  res.json({ subject: currentPrincipal(req).subject });
});
```

## API

- **`createGuardian(options)`** devuelve un `Guardian` con `authenticated`, `requirePermissions`, `requireScopes`, `requireAnyScope`, `requireAcr(acr, maxAge?)`, `anyOf` y `allOf`, además de `pipeline`.
- **Principal:** `currentPrincipal(req)`, `getPrincipal`, `setPrincipal`.
- **Cuerpo crudo para GRS-1:** `grsRawBodyMiddleware` (antes de los parsers) y `rawBodySaver` (como `verify` de `express.json`).
- **Credenciales (reexportadas del core):** `jwtCredential`, `apiKeyCredential`, `basicCredential`, `grsCredential`, `introspectionCredential`, `remote*Credential`.
- **Subpaths con peers opcionales:** `/captcha` (`captcha(options)`), `/mfa` (`stepUp(need)`), `/passport` (`GuardianPassportStrategy`) y `/bff` (`bff(options)`, `BffSession`).

## Configuración

Sin `process.env`. Ejemplo completo en [`examples/node-express`](../../../examples/node-express/README.md).

## Más información

- [Instalación de las librerías Node](../../../docs/install-node.md)
- [Arquitectura](../../../docs/ARCHITECTURE.md) y [modelo de seguridad](../../../docs/SECURITY-MODEL.md)
- [Ejemplo Express](../../../examples/node-express/README.md)
- [Guía para asistentes de código](../../../AGENTS.md)
- Licencia Apache-2.0 ([`LICENSE`](../../../LICENSE)).
