---
name: spec-vector-update
description: Procedimiento para cambiar un algoritmo de guardian y regenerar vectores manteniendo la paridad entre spec, generador de referencia, Node y Java.
---

# Skill: spec-vector-update

Cualquier cambio de GKD-1, GAK-1, GRS-1, GEE-1, GCT-1, GKB-1, SSS-1, GHE-1, OTP o TOKENS sigue este procedimiento. Todo ocurre **en el mismo PR**.

## Prerrequisitos

- Leer `.context/rules/spec-parity.md` y `.context/rules/crypto.md`.
- Propuesta aprobada en `openspec/` si el cambio altera un formato público.
- Python 3.11 con `cryptography` disponible; JDK 8 y pnpm listos.

## Procedimiento

1. **Spec primero.** Editar `spec/<ALGORITMO>.md` con lenguaje normativo (MUST/SHOULD). Si el cambio es incompatible, subir el identificador del formato (`gee1` a `gee2`) y mantener la lectura del anterior.
2. **Generador de referencia.** Actualizar `spec/reference/` (Python, stdlib más `cryptography`). El generador es independiente de Node y de Java; no importa nada de ellos.
3. **Regenerar vectores.** `python spec/reference/generate.py`. Nunca editar `spec/vectors/*.json` a mano. Cada vector: `description`, `inputs` (hex o `utf8`) y `expected`.
4. **Cobertura de vectores.** Mínimo 8 por algoritmo, con bordes (unicode en segmentos, segmentos vacíos con rechazo, body vacío, query repetida, IV fijo **solo** en vectores, CRC inválido) y negativos (firma alterada, `ts` fuera de skew, generación vencida).
5. **Rojo en Node.** El test de conformidad de `node/packages/core` carga los vectores y falla con la implementación vieja.
6. **Rojo en Java.** Igual en `java/guardian-core` (JUnit 5 que lee el mismo JSON).
7. **Implementar en ambos lenguajes** hasta verde. Mantener las listas cerradas (`purpose`, `usage`, `kemId`, perfiles) idénticas.
8. **Verificar la regeneración:** `python spec/reference/generate.py && git diff --exit-code spec/vectors`; la CI (`ci-spec`) hace lo mismo.
9. **Ejecutar** (una cosa por vez): `pnpm --filter @josepanz/guardian-core test` y `./gradlew :guardian-core:test --max-workers=2` (con `-PtestJdk=8` y una versión moderna).
10. **Revisión:** agentes `crypto-reviewer` y `parity-checker`.
11. **Commit:** `feat(spec): ...` o `fix(spec): ...` más los commits de Node y Java; si es incompatible, `!` o `BREAKING CHANGE:`.

## Casos especiales

- **ML-DSA** no es determinista por defecto: usar la variante determinista o verificar firmas dadas; no comparar bytes de firmas aleatorias.
- **Sanity checks externos:** RFC 5869 (casos 1 a 3) para HKDF, RFC 6238 Apéndice B para TOTP, ACVP y los KAT de X-Wing en `spec/vectors/pq/`.
- Un bug de implementación con spec ambigua: aclarar la spec, agregar un vector que lo cubra y corregir ambos lenguajes.
