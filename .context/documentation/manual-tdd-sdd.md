# Manual: TDD y SDD en guardian

Cómo se combinan el diseño dirigido por especificación (SDD) y el desarrollo guiado por tests (TDD) en este repositorio.

## Idea central

1. **La especificación manda.** Para los algoritmos propios, la spec en `spec/` y los vectores JSON son la fuente de verdad; el código la satisface. Para lo demás (grants, fuentes de identidad, endpoints), la fuente es la propuesta de `openspec/` y el WORKPLAN.
2. **Los tests demuestran la spec.** Un test de conformidad carga vectores del archivo; un test que no los carga no prueba conformidad.
3. **Seguridad como parte del contrato.** Los casos negativos (firma alterada, replay, permiso ausente, recurso ajeno) son requisitos, no extras.

## Ciclo de trabajo

### Fase SDD (antes de codificar)

1. ¿El cambio toca un algoritmo, un formato o un contrato público? Si sí, escribir o actualizar el documento de diseño con [`SDD_template.md`](SDD_template.md) y la propuesta en `openspec/` (skill `openspec-workflow`).
2. Definir los requisitos como escenarios verificables con MUST/SHOULD.
3. Para algoritmos: escribir primero el texto normativo y el generador de referencia, y producir los vectores (skill `spec-vector-update`).

### Fase TDD (al codificar)

1. **Rojo.** Un test que falla por la razón correcta: primero el vector o el caso de la spec, luego el borde, luego el negativo.
2. **Verde.** La implementación mínima que lo pasa; sin generalizar antes de tiempo.
3. **Refactor.** Con los tests en verde: nombres, duplicación, comentario de cabecera del patrón. La paridad Node y Java se mantiene corriendo ambas suites.
4. Repetir con el siguiente escenario.

### Cierre

DoD (una verificación por vez), `security-review` si aplica, `code-review` sobre el diff, commits conventional en español sin trailers y PR con merge commit.

## Reglas prácticas

- Un test por comportamiento; nombres en español que describen el resultado esperado.
- Reloj y RNG inyectados; sin `sleep`; sin red externa.
- No se ajusta un vector para que el código pase: si el vector y el código discrepan, se decide cuál es correcto contra la spec y el RFC, y se corrige el que corresponda en el mismo PR.
- Un bug se reproduce primero con un test rojo (y, si la spec era ambigua, con un vector nuevo) y recién después se arregla.
- Los tests e2e anti-BFLA y los de fallo cerrado se mantienen siempre; se amplían, no se debilitan.

## Cuándo no hace falta el ciclo completo

Cambios de documentación, de formato o refactors sin cambio de comportamiento con cobertura existente pueden omitir la fase SDD; la fase TDD sigue valiendo para todo cambio de comportamiento.
