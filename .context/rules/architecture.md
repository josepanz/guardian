# Regla: arquitectura

## Capas

```
spec/  (normativo)  ->  node/packages/core   java/guardian-core
                              ^                       ^
              nestjs, express, client, react    servlet-*, client, spring-boot*-starter
                              ^
                       apps/auth-server  ->  Prisma / PostgreSQL / Redis
```

- Un adapter depende del core de su lenguaje; el core no depende de nadie del repo. Prohibido el ciclo y prohibido que un adapter reimplemente criptografía.
- `core` en Node: cero dependencias de producción salvo `jose`. En Java: nimbus-jose-jwt y bcprov (este último solo donde el JDK no cubre Argon2 o Ed25519 en Java 8). Toda dependencia nueva exige justificarla en la propuesta.
- El `auth-server` consume `@josepanz/guardian-core`; no copia código del core.
- **Fronteras entre paquetes Node (ESLint `no-restricted-imports`, por paquete):** `nestjs`, `express`, `client` y `react` no importan `node:crypto` ni `crypto` (la criptografía vive en el core) y solo consumen el core por su API pública, `@josepanz/guardian-core`; las rutas internas (`@josepanz/guardian-core/*`, `core/src`, `core/dist`) están prohibidas. La regla está en `node/eslint.config.mjs`; un cambio que la necesite relajada es un cambio de arquitectura y va en la propuesta de `openspec/`.
- **Lint de tipos:** `strictTypeChecked` + `stylisticTypeChecked` con `projectService`; la familia `no-unsafe-*` en error. Los `eslint-disable` exigen descripción y regla explícita (plugin `eslint-comments`); se corrige con tipos y narrowing, no con disables.

## Patrones esperados

- **Strategy** para todo lo intercambiable: `MasterKeyProvider` (env, file, vault, aws-kms, gcp-kms, azure-kv, pkcs11), `IdentitySource`, proveedores de SMS y email, `ChallengeKind` del captcha, algoritmos de firma por perfil.
- **Adapter** para proveedores externos (Twilio, SES, Turnstile...): opcionales, detrás de una interfaz, con timeout y circuit breaker.
- **Chain of responsibility** para la validación en capas de API keys (formato, CRC, entorno, lookup, estado, recálculo) y para guards.
- **Template method** para los grants OAuth: validar cliente, validar parámetros, emitir, auditar.
- **Módulos NestJS:** providers con alcance de módulo; guards antes que middleware para autenticación y autorización.

## Reglas de diseño

1. **Fallo cerrado**: sin configuración o sin dependencia crítica (store de nonces, JWKS) se rechaza; nunca se degrada en silencio.
2. **Agilidad criptográfica**: todo formato lleva identificador de versión o algoritmo (`gee1`, `gkb1`, `ghe1`, `kid`). Los algoritmos permitidos salen de un registro por perfil (`classic`, `hybrid`, `pq`), no de constantes sueltas.
3. **Multi-tenant** por construcción: toda consulta y toda clave derivada incluye el contexto `tenant`.
4. **Kill-switches** de seguridad por configuración: permitidos, con warning al arrancar y métrica; nunca silenciosos.
5. Sin estado en el proceso para nada que deba ser consistente entre pods (nonces, rate limit, revocaciones); Redis con fallback en memoria solo con warning.
6. Un archivo, una responsabilidad; funciones cortas; preferir composición sobre herencia.

## Cómo decidir

Si dos soluciones sirven, elegir la más simple y segura y anotar la decisión en la propuesta de `openspec/` o en el PR. Si la decisión cambia un contrato público o un formato, es un cambio de spec (ver `spec-parity.md`).
