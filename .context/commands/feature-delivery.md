# Comando: feature-delivery

Entrega una funcionalidad de punta a punta. Es la versión corta de [`skills/feature-delivery/SKILL.md`](../skills/feature-delivery/SKILL.md).

## Pasos

1. **Rama:** `git checkout develop && git checkout -b feature/<slug>`.
2. **Alcance:** si el cambio toca diseño, formato o contrato público, abrir propuesta en `openspec/` (skill `openspec-workflow`).
3. **Test primero:** escribir el test rojo, con vectores si hay algoritmo y con casos negativos de seguridad.
4. **Implementar** lo mínimo que lo pone en verde, respetando capas y reglas (`architecture.md`, `typescript.md`, `java.md`, `crypto.md`).
5. **Paridad:** si cambia un algoritmo, actualizar spec, generador, vectores, Node y Java (skill `spec-vector-update`).
6. **Seguridad:** correr `security-review` si hay endpoints, guards o criptografía.
7. **DoD, una verificación por vez:** `pnpm -r lint && pnpm -r build && pnpm -r test` y `./gradlew build --max-workers=2`.
8. **Revisión propia:** `code-review` sobre el diff.
9. **Commits:** `commit` (pocos y lógicos, sin trailers).
10. **PR/MR a `develop`** con la plantilla; merge commit tras CI verde y revisión.

## Reporte final

Qué se hizo, archivos clave, dependencias y variables de entorno nuevas, resultados de la DoD con números y pendientes.
