# Regla: gitflow

## Ramas permanentes

| Rama      | Rol                  | Release                  |
| --------- | -------------------- | ------------------------ |
| `master`  | producción y estable | versión estable          |
| `qa`      | validación previa    | `-rc.N` (canal `next`)   |
| `develop` | integración          | `-beta.N` (canal `beta`) |

Las tres están protegidas: solo se cambian por PR/MR con CI verde y 1 revisión (el owner puede hacer bypass). El historial lineal **no** se exige porque se usan merge commits. Los tags los crea y firma semantic-release.

## Ramas de trabajo

- `feature/<slug>`, `bugfix/<slug>` y `chore/<slug>` nacen de `develop` y vuelven con PR/MR y **merge commit** (`--no-ff`).
- `release/<x.y>` sale de `develop`, pasa a `qa` y luego a `master`.
- `hotfix/<slug>` nace de `master`; el backport a `develop` y `qa` es **obligatorio** en el mismo ciclo.
- Las ramas puente `-dev`/`-qa` del flujo del starter son opcionales; se documentan para cuando haya varias personas.
- `<slug>` en kebab-case, corto y descriptivo (`feature/gkd1-core-node`). Las ramas por oleada siguen `feature/w<N>-<slug>`.
- Borrar la rama de trabajo después de mergear.

## Commits

- Conventional commits, asunto en español: `feat(core): agrega derivación GKD-1`.
- Tipos: `feat`, `fix`, `docs`, `refactor`, `test`, `perf`, `build`, `ci`, `chore`. Scope opcional (nombre del paquete o `java`, `spec`, `deploy`).
- Cambio incompatible: `!` tras el tipo o pie `BREAKING CHANGE:`.
- Pocos commits y lógicos; sin "wip" ni "fix typo" sueltos (squash local antes del PR).
- **Sin trailers** de coautoría ni pies de página generados. `commitlint` (hook `commit-msg`) valida el formato.

## Versionado

Lockstep con semantic-release: un único semver para npm, Maven y la imagen `ghcr.io/josepanz/guardian-auth-server`. `feat` sube minor, `fix` y `perf` suben patch, `!` sube major. `scripts/set-version.mjs` propaga la versión a `package.json` y `java/gradle.properties`.

## PR / MR

- Usar la plantilla de `.github/pull_request_template.md` o `.gitlab/merge_request_templates/default.md`.
- El PR describe qué y por qué, lista áreas tocadas y confirma paridad (spec, vectores, Node y Java) cuando hay cambio de algoritmo.
- Ningún PR mezcla refactors no relacionados.

## Hooks locales

`husky`: `pre-commit` ejecuta lint-staged (prettier); `commit-msg` ejecuta commitlint. Java se formatea con `./gradlew spotlessApply`. No se usa `--no-verify`.
