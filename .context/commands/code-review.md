# Comando: code-review

Revisión completa del cambio actual con la checklist de guardian.

## Uso

`code-review [rama | rango | archivos]` (por defecto, el diff de la rama actual contra `develop`).

## Pasos

1. `git diff develop...HEAD --stat` para dimensionar el cambio; si supera ~800 líneas, proponer dividirlo.
2. Leer `AGENTS.md` y las reglas del área tocada.
3. Aplicar la checklist del agente `code-reviewer`: seguridad, rendimiento, fiabilidad, mantenibilidad, compatibilidad de lenguaje y genericidad.
4. Delegar según el contenido: `crypto-reviewer` (criptografía), `security-auditor` (endpoints), `parity-checker` (algoritmos), `db-advisor` (Prisma/SQL), `testing-agent` (tests).
5. Ejecutar las verificaciones de la DoD, una por vez: `pnpm -r lint`, `pnpm -r build`, `pnpm -r test` y `./gradlew build --max-workers=2` según el área.

## Salida

Hallazgos por severidad (crítico, advertencia, estilo), máximo 5 por respuesta, con `archivo:línea` y el cambio mínimo sugerido. Veredicto final: aprobar, aprobar con cambios o rechazar.
