# Guía de contribución

Gracias por querer mejorar guardian. Este documento explica cómo preparar el entorno, cómo trabajar con ramas y commits, qué se exige antes de abrir un PR y cómo extender el proyecto sin romper la paridad entre lenguajes.

Al participar aceptás el [Código de Conducta](CODE_OF_CONDUCT.md). Las vulnerabilidades **no** se reportan por issues públicos: seguí [SECURITY.md](SECURITY.md).

## Setup

Requisitos:

- Node `^22.24.0 || >=24.24.0` (`.nvmrc` fija 24.24.0) y pnpm 10 (para `node/`).
- JDK 8 o superior (para `java/`). No hace falta instalar Gradle: se usa `./gradlew`.
- Python 3.11 o superior con `cryptography` (para el generador de vectores de `spec/reference/`, a partir de la oleada 1).

```bash
cd node && pnpm install          # instala dependencias y activa los hooks de husky
cd ../java && ./gradlew build --max-workers=2
```

Los JDK 11, 17 y 21 que necesiten los toolchains los obtiene Gradle con auto-provisioning; no se instalan en el sistema.

Recursos: no corras build, test y lint en paralelo. Usá `--maxWorkers=2` en vitest y `--max-workers=2` en Gradle.

## Flujo de ramas (gitflow)

- Permanentes: `master` (estable), `develop` (prerelease `-beta.N`, canal `beta`) y `qa` (release candidate `-rc.N`, canal `next`); `master` publica en `latest`.
- Trabajo: `feature/<slug>`, `bugfix/<slug>` y `chore/<slug>` nacen de `develop` y vuelven con PR/MR y **merge commit**.
- `release/<x.y>` va de `develop` a `qa` y luego a `master`.
- `hotfix/<slug>` nace de `master` y se retroporta de forma obligatoria a `develop` y `qa`.

Protección (rulesets de GitHub; el rol de admin del repo puede saltearlas):

| Rama o tag | Reglas                                                                                                                                                                                   |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `develop`  | Sin borrado ni force-push; cambios solo por PR (merge commit o squash).                                                                                                                  |
| `qa`       | Sin borrado ni force-push; cambios solo por PR con merge commit.                                                                                                                         |
| `master`   | Sin borrado ni force-push. No exige PR porque el release estable commitea `CHANGELOG.md` y las versiones de vuelta; las promociones igual se hacen por PR desde `develop` o `release/*`. |
| `v*`       | Los tags de release no se mueven ni se borran.                                                                                                                                           |

Detalle completo en [`.context/rules/git-workflow.md`](.context/rules/git-workflow.md).

## Commits

Conventional commits, con el asunto en español y en modo imperativo corto:

```
feat(core): agrega derivación jerárquica GKD-1
fix(auth-server): cierra la carrera en la rotación del refresh token
docs: aclara la matriz de compatibilidad Java
```

- Tipos: `feat`, `fix`, `docs`, `refactor`, `test`, `perf`, `build`, `ci`, `chore`.
- Pocos commits y lógicos; sin commits "wip".
- `commitlint` corre en el hook `commit-msg` y valida el formato.
- Los commits no llevan trailers de coautoría ni pie de página generado.

La versión es lockstep: semantic-release calcula un único número semver para npm, Maven y la imagen de contenedor a partir de los commits.

## Definición de hecho (DoD)

Un PR está listo cuando, en lo que toque:

- Node: `pnpm -r lint && pnpm -r build && pnpm -r test` en verde, cumpliendo el umbral de cobertura de cada paquete (valores de su `vitest.config`, en %):

  | Paquete / app             | Sentencias | Ramas | Funciones | Líneas |
  | ------------------------- | ---------- | ----- | --------- | ------ |
  | `packages/core`           | 90         | 90    | 90        | 90     |
  | `packages/client`         | 90         | 88    | 75        | 95     |
  | `packages/express`        | 85         | 60    | 90        | 85     |
  | `packages/nestjs`         | 90         | 80    | 95        | 92     |
  | `packages/react`          | 85         | 85    | 78        | 90     |
  | `packages/captcha-widget` | 55         | 50    | 50        | 55     |
  | `apps/auth-server`        | 80         | 70    | 80        | 80     |
  | `apps/admin-console`      | 90         | 78    | 90        | 93     |
  | `apps/login-ui`           | 85         | 75    | 90        | 90     |

- Java: `./gradlew build --max-workers=2` en verde (incluye Spotless y Javadoc).
- Los tests de conformidad cargan los vectores de `spec/vectors`; un test que no los carga no cuenta como prueba de conformidad.
- Sin secretos, tokens ni PII en logs, fixtures o mensajes de error.
- Documentación actualizada (spec, README del paquete o `docs/`).
- Sin nombres de empresas ni dominios reales: en ejemplos se usa `example.com` o `example.org`.

## Reglas de código

- **TypeScript:** modo estricto, ESM con exports dual ESM/CJS (tsup), sin `any` (`unknown` más narrowing). Ver [`.context/rules/typescript.md`](.context/rules/typescript.md).
- **Java:** los módulos con `--release 8` no usan `var`, records ni APIs posteriores a Java 8. Ver [`.context/rules/java.md`](.context/rules/java.md).
- **Criptografía:** no se inventan primitivas; todo se construye sobre HKDF, HMAC-SHA256, AES-256-GCM, ECDSA P-256, Ed25519 y Argon2id. Ver [`.context/rules/crypto.md`](.context/rules/crypto.md).
- Cada archivo de mecanismo lleva un comentario de cabecera corto con el patrón que aplica y por qué. Comentarios y docs en español; identificadores en inglés.

## Paridad de vectores

`spec/` es la fuente de verdad. Todo cambio de un algoritmo (GKD-1, GAK-1, GRS-1, GEE-1, GCT-1, GKB-1, SSS-1, GHE-1, OTP o TOKENS) toca **en el mismo PR**:

1. el documento normativo en `spec/`;
2. el generador de referencia en `spec/reference/` y los vectores regenerados en `spec/vectors/`;
3. la implementación Node (`node/packages/core`);
4. la implementación Java (`java/guardian-core`).

Los vectores se regeneran con el script indicado en `spec/README.md` y se commitean; la CI falla si los commiteados difieren de los generados. Un vector nunca se edita a mano. Procedimiento paso a paso: [`.context/skills/spec-vector-update/SKILL.md`](.context/skills/spec-vector-update/SKILL.md).

## Cómo agregar...

### Un propósito GKD

1. Agregalo a la lista cerrada de `purpose` en `spec/GKD-1.md` y justificá por qué no sirve uno existente.
2. Sumá el enum en `node/packages/core` y en `java/guardian-core`.
3. Agregá vectores (al menos uno positivo y uno con segmento inválido) y regeneralos.
4. Actualizá `.context/rules/crypto.md` si cambia alguna regla.

### Un grant OAuth

Seguí el comando [`.context/commands/add-grant.md`](.context/commands/add-grant.md): handler en `auth-server`, registro en el módulo de tokens, validación de parámetros con whitelist, rate limit, auditoría, tests e2e y entrada en el documento de descubrimiento. Los grants `implicit` y `password` están prohibidos.

### Un proveedor (identidad, notificaciones o captcha)

- Fuente de identidad: [`.context/commands/add-identity-source.md`](.context/commands/add-identity-source.md).
- Proveedor de SMS o email: [`.context/commands/add-notification-provider.md`](.context/commands/add-notification-provider.md).
- Tipo de desafío de captcha: [`.context/commands/add-challenge-kind.md`](.context/commands/add-challenge-kind.md).

Todo proveedor es un adapter opcional detrás de una interfaz (strategy), con circuit breaker, timeouts y errores genéricos hacia afuera.

## Cambios grandes

Para cambios que afecten el diseño, una especificación o un contrato público, abrí primero una propuesta en `openspec/` (ver [`openspec/README.md`](openspec/README.md)) y discutila en un issue antes de escribir código.

## Revisión

Todo PR necesita CI verde y una revisión. En qa y master el CI pesado (imágenes, Trivy, humo) se saltea si ya pasó en develop; ver [`docs/guide/12-operacion.md`](docs/guide/12-operacion.md) (sección 12.8, variables `FULL_CI_QA` y `FULL_CI_MASTER`). El owner puede hacer bypass. Se espera que los revisores sigan la checklist de [`.context/agents/code-reviewer.md`](.context/agents/code-reviewer.md).
