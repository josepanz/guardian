---
name: openspec-workflow
description: Flujo de propuestas y especificaciones con openspec/ para cambios de diseño, formatos o contratos públicos de guardian. Usar antes de codificar cambios grandes.
---

# Skill: openspec-workflow

`openspec/` guarda las propuestas de cambio y las especificaciones vivas del producto, separadas de la normativa criptográfica de `spec/`. Se usa **antes** de escribir código cuando el cambio es grande o riesgoso.

## Cuándo se necesita una propuesta

- Nuevo algoritmo, formato, `purpose` GKD, `usage` GKB o `kemId` GHE.
- Nuevo grant, fuente de identidad, proveedor, tipo de desafío o endpoint público.
- Cambio incompatible de API, de esquema de DB o de configuración.
- Dependencia de producción nueva.

Los fixes pequeños y los refactors internos no la necesitan.

## Estructura

```
openspec/
  README.md        # convenciones
  config.yaml      # contexto del proyecto y reglas de los artefactos
  templates/       # proposal.md, design.md, spec.md, tasks.md
  changes/<slug>/  # una carpeta por cambio en curso
  specs/           # especificación viva (se actualiza al archivar)
```

## Procedimiento

1. Crear `openspec/changes/<slug>/` copiando los templates de `openspec/templates/`.
2. **`proposal.md`:** problema, objetivo, alcance, fuera de alcance, riesgos y alternativas. Aprobación del owner antes de seguir.
3. **`design.md`:** decisiones técnicas, impacto en capas, seguridad y paridad (qué piezas de spec, vectores, Node y Java se tocan), compatibilidad Java, migraciones.
4. **`spec.md`:** requisitos como escenarios verificables (MUST/SHOULD, RFC 2119), con casos negativos.
5. **`tasks.md`:** lista ordenada y chica de tareas (test, implementación, paridad, docs, DoD), cada una con criterio de aceptación.
6. Implementar con `feature-delivery`, tildando tareas.
7. Al cerrar, fusionar `spec.md` en `openspec/specs/` y archivar la carpeta del cambio (`openspec/changes/archive/<fecha>-<slug>/`).

## Reglas

- Una propuesta por cambio; nombres en kebab-case.
- Escribir en español; identificadores en inglés; ejemplos con `example.com`.
- La propuesta cita el WORKPLAN o la spec afectada; no duplica el diseño existente.
- Si la propuesta contradice una regla de `.context/rules/`, se declara explícitamente y se pide excepción al owner.
