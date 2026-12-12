# Comando: parity-check

Comprueba la paridad entre `spec/`, el generador de referencia, los vectores y los dos cores.

## Uso

`parity-check [algoritmo]` (por defecto, todos los afectados por el diff).

## Pasos

1. Identificar los algoritmos tocados: `git diff develop...HEAD --name-only | grep -E "^(spec|node/packages/core|java/guardian-core)/"`.
2. Verificar las cinco piezas: spec, generador, vectores, Node, Java. Falta una, no conforme.
3. Regenerar y comparar (desde la raíz, sin paralelismo): `python spec/reference/generate.py && git diff --exit-code spec/vectors`.
4. Tests del core Node: `cd node && pnpm --filter @josepanz/guardian-core test`.
5. Tests del core Java: `cd java && ./gradlew :guardian-core:test --max-workers=2` (y `-PtestJdk=8` más una versión moderna para algoritmos sensibles al JDK).
6. Confirmar que los tests cargan los vectores desde `spec/vectors` y que hay casos negativos.
7. Revisar listas cerradas (`purpose`, `usage`, `kemId`, perfiles) idénticas en spec, Node y Java.

## Salida

El formato del agente `parity-checker`: resultado, estado de las cinco piezas, divergencias y acciones. Hasta la oleada 1 no existen `spec/reference` ni los vectores; el comando lo indica y termina.
