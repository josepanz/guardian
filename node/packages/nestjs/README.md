# @josepanz/guardian-nestjs

Adapter NestJS de guardian: un guard global con fallo cerrado, decorators de acceso y módulos opcionales para captcha, step-up MFA, Passport y sesión BFF. Delega la verificación en el pipeline de [`@josepanz/guardian-core`](../core/README.md).

## Instalación

Se publica en GitHub Packages (registro privado, scope `@josepanz`). Configurá el `.npmrc` como indica [`docs/install-node.md`](../../../docs/install-node.md) y después:

```bash
pnpm add @josepanz/guardian-nestjs
```

Requiere Node `^22.24.0 || >=24.24.0`.

Peers: `@nestjs/common` y `@nestjs/core` (>=10), `reflect-metadata`, `rxjs`; `passport` es opcional.

## Uso mínimo

```ts
import { Module } from "@nestjs/common";
import { GuardianModule, jwtCredential } from "@josepanz/guardian-nestjs";

@Module({
  imports: [
    GuardianModule.forRoot({
      // El guard es global: toda ruta debe declarar @Public() o una exigencia de acceso.
      credentials: [
        jwtCredential({
          jwksUri: "https://auth.example.com/.well-known/jwks.json",
          issuer: "https://auth.example.com",
          audience: "https://auth.example.com/v1/client",
        }),
      ],
    }),
  ],
})
export class AppModule {}
```

```ts
import { Controller, Get } from "@nestjs/common";
import {
  CurrentPrincipal,
  Public,
  RequirePermissions,
  type Principal,
} from "@josepanz/guardian-nestjs";

@Controller("orders")
export class OrdersController {
  @Get()
  @RequirePermissions("orders:read")
  list(@CurrentPrincipal() p: Principal) {
    return { subject: p.subject };
  }

  @Get("health")
  @Public()
  health() {
    return { ok: true };
  }
}
```

## API

- **Módulo:** `GuardianModule.forRoot({ credentials, global?, now? })` y `forRootAsync`. Sin credenciales el módulo no arranca. Con `global: false` el guard se aplica con `@UseGuards(GuardianGuard)`.
- **Decorators:** `@Public`, `@Authenticated`, `@RequirePermissions`, `@RequireScopes`, `@RequireAnyScope`, `@RequireAcr`, `@AcceptCredentials`, `@Policy`, `anyOf`, `allOf`, `@CurrentPrincipal`.
- **Credenciales (reexportadas del core):** `jwtCredential`, `apiKeyCredential`, `basicCredential`, `grsCredential`, `introspectionCredential`, `remoteApiKeyCredential`, `remoteBasicCredential`, `remoteGrsCredential`, `RemoteCredentialClient`, `RevocationFeed`.
- **Subpaths con peers opcionales** (el paquete raíz nunca los importa): `/captcha` (`CaptchaGuard`, `RequireCaptcha`, `GuardianCaptchaModule`), `/mfa` (`StepUpGuard`, `StepUp`), `/passport` (`GuardianPassportStrategy`) y `/bff` (`GuardianBffModule`, `BffController`).

## Configuración

Sin `process.env`: todo llega por las opciones del módulo. Ver el ejemplo ejecutable en [`examples/node-nestjs`](../../../examples/node-nestjs/README.md).

## Más información

- [Instalación de las librerías Node](../../../docs/install-node.md)
- [Arquitectura](../../../docs/ARCHITECTURE.md) y [modelo de seguridad](../../../docs/SECURITY-MODEL.md)
- [Ejemplo NestJS](../../../examples/node-nestjs/README.md)
- [Guía para asistentes de código](../../../AGENTS.md)
- Licencia Apache-2.0 ([`LICENSE`](../../../LICENSE)).
