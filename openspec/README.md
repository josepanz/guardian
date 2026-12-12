# openspec

Propuestas de cambio y especificaciones vivas de guardian. Complementa a `spec/` (que contiene la normativa criptográfica y los vectores) y a `docs/WORKPLAN.md` (el plan por oleadas).

## Para qué sirve

Pensar y acordar un cambio grande **antes** de codificarlo: problema, alcance, diseño, requisitos verificables y tareas. Una vez implementado, la especificación queda como referencia viva.

## Estructura

```
openspec/
  README.md          este archivo
  config.yaml        contexto del proyecto y reglas de los artefactos
  templates/         proposal.md, design.md, spec.md, tasks.md
  changes/<slug>/    cambios en curso (una carpeta por cambio)
  changes/archive/   cambios ya implementados (<fecha>-<slug>)
  specs/<área>/      especificación viva por área
```

## Flujo

1. `changes/<slug>/` con los cuatro templates completados.
2. Aprobación del owner sobre `proposal.md` y `design.md`.
3. Implementación con TDD y tildando `tasks.md` (skill `feature-delivery`).
4. Al terminar, `spec.md` se fusiona en `specs/<área>/` y la carpeta del cambio se mueve a `archive/`.

Detalle en [`.context/skills/openspec-workflow/SKILL.md`](../.context/skills/openspec-workflow/SKILL.md).

## Convenciones

- Nombres en kebab-case. Redacción en español; identificadores en inglés; hosts de ejemplo con `example.com`.
- Requisitos con MUST, SHOULD y MAY (RFC 2119), cada uno con un escenario verificable, incluidos los negativos de seguridad.
- Todo cambio que toque un algoritmo declara las piezas de paridad: spec, generador, vectores, Node y Java.
- Sin secretos, sin nombres de empresas.
