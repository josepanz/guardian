---
name: feature-delivery
description: Entrega de una funcionalidad de guardian de punta a punta (rama, propuesta, TDD, paridad, DoD, commits y PR). Usar al implementar cualquier feature o fix no trivial.
---

# Skill: feature-delivery

Flujo estándar para entregar un cambio en guardian sin saltarse seguridad ni paridad.

## Cuándo usarlo

Cualquier `feat` o `fix` que toque código de producción. Los cambios de solo documentación pueden omitir los pasos 3 a 6.

## Procedimiento

1. **Preparar la rama.** `git checkout develop`, actualizar y crear `feature/<slug>` (o `bugfix/<slug>`, `chore/<slug>`). Nunca trabajar sobre `master`, `qa` ni `develop`.
2. **Entender el alcance.** Leer `AGENTS.md`, la sección relevante de `docs/WORKPLAN.md` y la regla del área. Si falta información, elegir la opción más simple y segura y anotarla.
3. **Decidir si necesita propuesta.** Cambia un algoritmo, un formato, un contrato público o una dependencia: seguir el skill `openspec-workflow` y esperar la aprobación del owner.
4. **Test primero (TDD).** Rojo con el caso feliz, el borde y el negativo de seguridad. Si hay algoritmo, el test carga vectores de `spec/vectors`.
5. **Implementar** el mínimo para verde, respetando capas (adapters sobre el core), `any` prohibido en TS y `--release 8` en Java.
6. **Paridad.** Si el algoritmo cambia: skill `spec-vector-update` (spec, generador, vectores, Node y Java en el mismo PR).
7. **Seguridad.** Endpoints nuevos con `@RequirePermissions` o `@Public`, rate limit, validación con whitelist, errores genéricos, sin PII en logs; correr `security-review`.
8. **Refactor** con los tests en verde; agregar el comentario de cabecera (patrón y por qué) en los archivos de mecanismo.
9. **DoD.** Una verificación por vez y sin paralelismo: `pnpm -r lint`, `pnpm -r build`, `pnpm -r test` (vitest/jest con `--maxWorkers=2`) y `./gradlew build --max-workers=2`.
10. **Revisión propia** con `code-review` sobre `git diff develop...HEAD`.
11. **Commits.** Pocos, lógicos, conventional commits en español, sin trailers (`commit`).
12. **PR/MR a `develop`** con la plantilla; merge commit tras CI verde y 1 revisión.
13. **Reporte.** Qué se hizo, archivos clave, dependencias y variables de entorno nuevas, resultados de la DoD con números y pendientes.

## Criterios de salida

- Tests en verde, con vectores donde corresponda y negativos de seguridad.
- Sin secretos, sin PII en logs, fallo cerrado.
- Docs actualizadas; términos vetados ausentes.
- Historial limpio y sin trailers.
