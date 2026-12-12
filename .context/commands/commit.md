# Comando: commit

Prepara un commit conforme a las reglas de guardian.

## Pasos

1. `git status` y `git diff --staged`: confirmar que solo entra lo que corresponde. Nunca commitear `.env`, claves, `*.pem`, `*.p12` ni `build/`, `dist/`, `node_modules/`.
2. Verificar la DoD del área tocada (una verificación por vez): `pnpm -r lint && pnpm -r build && pnpm -r test` y/o `./gradlew build --max-workers=2`.
3. Si cambia un algoritmo, confirmar paridad (`parity-check`).
4. Buscar términos vetados y secretos en el diff.
5. Redactar el mensaje en conventional commits, asunto en español, imperativo, <= 72 caracteres:
   `feat(core): agrega derivación jerárquica GKD-1`.
6. Cuerpo opcional: qué y por qué (no cómo), líneas <= 120 caracteres. Cambio incompatible: `!` o `BREAKING CHANGE:`.
7. **Sin trailers** de coautoría ni pies de página generados.
8. Dejar que corran los hooks (`pre-commit` con lint-staged y `commit-msg` con commitlint); no usar `--no-verify`. Si fallan, corregir y crear un commit nuevo.

## Tipos y scopes

Tipos: `feat`, `fix`, `docs`, `refactor`, `test`, `perf`, `build`, `ci`, `chore`. Scopes: `core`, `nestjs`, `express`, `client`, `captcha-widget`, `react`, `auth-server`, `admin-console`, `java`, `spec`, `deploy`, `ci`, `docs`, `deps`, `release`.
