# AGENTS.md — guía para asistentes de código

Instrucciones para cualquier asistente o persona que trabaje en este repositorio. Es el punto de entrada; el detalle vive en [`.context/CONTEXT.md`](.context/CONTEXT.md).

## Qué es guardian

Toolkit de seguridad genérico y multi-lenguaje en un monorepo: `auth-server` (NestJS, OAuth 2.1 / OIDC), librerías Node (`@josepanz/guardian-*`), librerías Java (`io.github.josepanz.guardian:*`, bytecode 8) y `spec/` con algoritmos normativos y vectores JSON que Node y Java deben reproducir byte a byte. Plan por oleadas en [`docs/WORKPLAN.md`](docs/WORKPLAN.md).

## Capas y dónde vive cada cosa

| Capa           | Ruta                                                                                             | Regla central                                                  |
| -------------- | ------------------------------------------------------------------------------------------------ | -------------------------------------------------------------- |
| Especificación | `spec/*.md`, `spec/vectors/*.json`, `spec/reference/`                                            | Fuente de verdad. Los vectores se generan, no se editan a mano |
| Core Node      | `node/packages/core`                                                                             | Cero dependencias salvo `jose`; Node >= 22.24                  |
| Adapters Node  | `node/packages/{nestjs,express,client,captcha-widget,react}`                                     | Delgados: sin criptografía propia, usan `core`                 |
| Servidor       | `node/apps/auth-server`                                                                          | NestJS 11, Prisma, PostgreSQL, Redis opcional; Node >= 22.24   |
| Consola        | `node/apps/admin-console`                                                                        | React y Vite, sin tokens en `localStorage`                     |
| Core Java      | `java/guardian-core`                                                                             | `--release 8`; deps: nimbus-jose-jwt y bcprov                  |
| Adapters Java  | `java/guardian-{servlet-javax,servlet-jakarta,client,spring-boot2-starter,spring-boot3-starter}` | Delgados sobre el core                                         |
| Despliegue     | `deploy/` (Docker, k8s)                                                                          | Sin `latest` en prod; límites de recursos obligatorios         |

Dependencia permitida: adapters -> core -> (nada propio). Nunca al revés. `spec/` no depende de código.

## Convenciones

- **Idioma:** comentarios y documentación en español; identificadores en inglés.
- **Comentario de cabecera** en cada archivo de mecanismo: patrón aplicado (strategy, adapter, chain, template method...) y por qué, en una o dos líneas.
- **TypeScript:** `strict`, ESM con exports dual ESM/CJS (tsup), sin `any` (usar `unknown` y narrowing). Ver [`.context/rules/typescript.md`](.context/rules/typescript.md).
- **Java:** los módulos `--release 8` no usan `var`, records ni APIs posteriores. Ver [`.context/rules/java.md`](.context/rules/java.md).
- **Genericidad:** sin nombres de empresas, productos, socios, países, hosts internos ni prefijos telefónicos fijos. Usar `tenant` y `organization`; en ejemplos, `example.com` o `example.org`. Los proveedores públicos (Twilio, SES, Turnstile, Vault, KMS...) pueden nombrarse como adapters opcionales.
- **Sin trazas de herramientas** en commits, código, docs ni nombres de archivo: nada de pies de página generados ni trailers de coautoría.

## Reglas no negociables

1. **No se inventan primitivas criptográficas.** Solo HKDF/HMAC-SHA256, AES-256-GCM, ECDSA P-256, Ed25519, Argon2id y los estándares PQC de NIST. Ver [`rules/crypto.md`](.context/rules/crypto.md).
2. **Fallo cerrado.** Configuración ausente, store de nonces caído o clave desconocida implican rechazo. `open` y `shadow` son explícitos, con warning al arrancar y métrica.
3. **Paridad.** Un cambio de algoritmo toca spec, vectores, Node y Java en el mismo PR. Ver [`rules/spec-parity.md`](.context/rules/spec-parity.md).
4. **Tiempo constante** para comparar MAC, hashes y tokens; **CSPRNG** para todo valor aleatorio; **nunca** loguear secretos, tokens ni PII sin enmascarar.
5. **Toda ruta de administración** declara `@RequirePermissions` o `@Public`; un test e2e lo verifica (anti-BFLA). Lo ajeno y lo inexistente responden igual: 404 (anti-BOLA).

## Comandos

```bash
# Node (desde node/)
pnpm install
pnpm -r lint && pnpm -r build && pnpm -r test
pnpm format:check
# prisma validate y generate no necesitan .env: el wrapper inyecta una GUARDIAN_DATABASE_URL de placeholder
# (una real del entorno tiene precedencia)
pnpm --filter @josepanz/guardian-auth-server prisma:validate

# Java (desde java/)
./gradlew build --max-workers=2
./gradlew spotlessApply
./gradlew build -PtestJdk=17        # JDK de ejecución de los tests

# Versión lockstep
node scripts/set-version.mjs 1.2.3
```

Recursos de la máquina: no correr build, test y lint en paralelo; `--maxWorkers=2` en vitest y `--max-workers=2` en Gradle; no levantar servicios en segundo plano.

## Definición de hecho

- Node: lint, build y test en verde; cobertura 80/70/80/80 desde la oleada 11.
- Java: `./gradlew build --max-workers=2` en verde (Spotless, javadoc y tests).
- Los tests de conformidad cargan vectores de `spec/vectors`; si no, no cuentan.
- Sin secretos, sin PII en logs, errores genéricos hacia afuera.
- Docs y spec actualizadas; `grep -riE "<palabras vetadas>"` limpio (ver [`rules/security.md`](.context/rules/security.md) y el WORKPLAN).

## Flujo de trabajo

1. Rama `feature/<slug>`, `bugfix/<slug>` o `chore/<slug>` desde `develop`; nunca trabajar directo en `master`, `qa` ni `develop`.
2. Cambios grandes: propuesta en `openspec/` antes de codificar ([`skills/openspec-workflow`](.context/skills/openspec-workflow/SKILL.md)).
3. TDD: test (con vectores si aplica), implementación, refactor ([`documentation/manual-tdd-sdd.md`](.context/documentation/manual-tdd-sdd.md)).
4. Commits conventional en español, pocos y lógicos, sin trailers ([`commands/commit.md`](.context/commands/commit.md)).
5. PR/MR con merge commit; ver [`rules/git-workflow.md`](.context/rules/git-workflow.md).

## Agentes y comandos disponibles

- Agentes (`.context/agents/`): `code-reviewer`, `security-auditor`, `crypto-reviewer`, `parity-checker`, `db-advisor`, `testing-agent`.
- Comandos (`.context/commands/`): `code-review`, `security-review`, `threat-model`, `parity-check`, `add-grant`, `add-identity-source`, `add-notification-provider`, `add-challenge-kind`, `commit`, `feature-delivery`.
- Skills (`.context/skills/`): `feature-delivery`, `openspec-workflow`, `spec-vector-update`.

## Si falta información

No leer otros repositorios del equipo. Elegir la opción más simple y segura, y dejarla anotada en el PR o en el reporte de la oleada.
