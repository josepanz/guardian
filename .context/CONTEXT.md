# Índice de contexto

Mapa de la capa para asistentes de código de guardian. Empezar por [`AGENTS.md`](../AGENTS.md) y consultar acá según la tarea.

## Reglas (`rules/`)

| Archivo                                                    | Cuándo leerlo                                                       |
| ---------------------------------------------------------- | ------------------------------------------------------------------- |
| [`architecture.md`](rules/architecture.md)                 | Antes de crear módulos, paquetes o dependencias entre capas         |
| [`typescript.md`](rules/typescript.md)                     | Todo cambio en `node/`                                              |
| [`java.md`](rules/java.md)                                 | Todo cambio en `java/`; qué se permite en cada `--release`          |
| [`crypto.md`](rules/crypto.md)                             | Cualquier código que derive, firme, cifre o compare secretos        |
| [`security.md`](rules/security.md)                         | Checklist ASVS L2, API Top 10 y RFC 9700 para cada endpoint o guard |
| [`spec-parity.md`](rules/spec-parity.md)                   | Cualquier cambio de algoritmo, formato o vector                     |
| [`test.md`](rules/test.md)                                 | Al escribir o revisar tests                                         |
| [`error-handling.md`](rules/error-handling.md)             | Al definir errores, respuestas HTTP y logs                          |
| [`database-conventions.md`](rules/database-conventions.md) | Esquema Prisma, migraciones y consultas                             |
| [`git-workflow.md`](rules/git-workflow.md)                 | Ramas, commits, PR/MR y releases                                    |
| [`infra.md`](rules/infra.md)                               | Docker, Kubernetes y CI/CD                                          |
| [`datetime.md`](rules/datetime.md)                         | Todo manejo de fechas, TTL y reloj                                  |

## Agentes (`agents/`)

`code-reviewer`, `security-auditor`, `crypto-reviewer`, `parity-checker`, `db-advisor`, `testing-agent`. Cada uno define alcance, entradas, checklist y formato de salida.

## Comandos (`commands/`)

Procedimientos paso a paso: `code-review`, `security-review`, `threat-model`, `parity-check`, `add-grant`, `add-identity-source`, `add-notification-provider`, `add-challenge-kind`, `commit`, `feature-delivery`.

## Skills (`skills/`)

- [`feature-delivery`](skills/feature-delivery/SKILL.md): entrega de una funcionalidad de punta a punta.
- [`openspec-workflow`](skills/openspec-workflow/SKILL.md): propuestas y especificaciones con `openspec/`.
- [`spec-vector-update`](skills/spec-vector-update/SKILL.md): cambiar un algoritmo y regenerar vectores sin romper la paridad.

## Documentación (`documentation/`)

- [`SDD_template.md`](documentation/SDD_template.md): plantilla de documento de diseño.
- [`manual-tdd-sdd.md`](documentation/manual-tdd-sdd.md): cómo se combinan TDD y diseño dirigido por especificación en este repo.

## Fuentes de verdad

1. [`docs/WORKPLAN.md`](../docs/WORKPLAN.md): diseño completo y oleadas.
2. `spec/`: algoritmos normativos y vectores (desde la oleada 1).
3. `openspec/`: propuestas de cambio en curso.
