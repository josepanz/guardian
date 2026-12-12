## Qué cambia

<!-- Resumen corto y el porqué. Enlazá el issue o la propuesta de openspec si existe. -->

## Tipo de cambio

- [ ] `feat`: funcionalidad nueva
- [ ] `fix`: corrección
- [ ] `refactor` / `perf` / `test` / `docs` / `build` / `ci` / `chore`
- [ ] Cambio incompatible (breaking): describilo abajo

## Áreas tocadas

- [ ] `spec/` (algoritmo o vectores)
- [ ] `node/` (indicá paquete o app)
- [ ] `java/` (indicá módulo)
- [ ] `deploy/` o CI
- [ ] Documentación

## Checklist

- [ ] Los commits siguen conventional commits y no tienen trailers.
- [ ] `pnpm -r lint && pnpm -r build && pnpm -r test` en verde (si toca Node).
- [ ] `./gradlew build --max-workers=2` en verde (si toca Java).
- [ ] **Paridad:** si cambia un algoritmo, el mismo MR actualiza spec, vectores, Node y Java.
- [ ] Los tests de conformidad cargan los vectores de `spec/vectors`.
- [ ] Sin secretos, tokens ni PII en código, logs ni fixtures; fallo cerrado ante configuración ausente.
- [ ] Sin nombres de empresas ni dominios reales (ejemplos con `example.com`).
- [ ] Docs actualizadas.

## Notas para quien revisa

<!-- Decisiones de diseño, riesgos, cómo probarlo. -->

/assign_reviewer @josepanz
