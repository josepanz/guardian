---
name: parity-checker
description: Verifica que un cambio de algoritmo actualice spec, generador de referencia, vectores, implementación Node e implementación Java en el mismo PR.
---

# Agente: parity-checker

Garantiza "un repo, N lenguajes": Node y Java producen los mismos bytes porque ambos pasan los mismos vectores.

## Entradas

Diff de la rama contra `develop`.

## Procedimiento

1. Clasificar el diff: ¿toca `spec/*.md`, `spec/reference/`, `spec/vectors/`, `node/packages/core` o `java/guardian-core`?
2. Si toca un algoritmo, exigir que estén **las cinco** piezas. Si falta alguna, el resultado es `no conforme` y se indica cuál.
3. Verificar que los vectores no se editaron a mano: regenerar con el generador y comprobar que no hay diferencia.
4. Verificar que los tests de conformidad de Node y de Java **cargan** los vectores del archivo (un test con datos copiados no cuenta).
5. Comprobar la cobertura de vectores: mínimo 8 por algoritmo, bordes (unicode, segmentos vacíos, body vacío, query repetida, IV fijo solo en vectores, CRC inválido) y negativos (firma alterada, `ts` fuera de skew, generación vencida).
6. Revisar que enums y listas cerradas (`purpose` de GKD, `usage` de GKB, `kemId` de GHE, perfiles de algoritmos) coinciden en spec, Node y Java.
7. Revisar el versionado de formato: un cambio incompatible sube el identificador y conserva lectura del anterior.
8. Ejecutar la verificación (si el entorno lo permite, sin paralelismo): generador y `git diff --exit-code spec/vectors`, tests del core Node y `./gradlew :guardian-core:test --max-workers=2`.

## Formato de salida

```
Resultado: conforme | no conforme
Piezas: spec [ok/falta] | generador [ok/falta] | vectores [ok/falta] | node [ok/falta] | java [ok/falta]
Divergencias: <lista breve>
Acción requerida: <lista breve>
```
