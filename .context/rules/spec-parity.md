# Regla: paridad entre spec, vectores, Node y Java

guardian existe como "un repo, N lenguajes" gracias a que Node y Java producen **los mismos bytes** para las mismas entradas. La paridad la garantizan los vectores de `spec/vectors`.

## Regla

Todo cambio de algoritmo, formato o parámetro de GKD-1, GAK-1, GRS-1, GEE-1, GCT-1, GKB-1, SSS-1, GHE-1, OTP o TOKENS toca, **en el mismo PR**:

1. `spec/<ALGORITMO>.md`: texto normativo con MUST/SHOULD (RFC 2119).
2. `spec/reference/`: generador independiente en Python 3.11 (stdlib más `cryptography`).
3. `spec/vectors/*.json`: regenerados con el generador, nunca editados a mano.
4. `node/packages/core`: implementación TypeScript.
5. `java/guardian-core`: implementación Java (bytecode 8).

Un PR que toca solo una de las cinco es rechazado. La CI (`ci-spec`) falla si los vectores commiteados difieren de los que genera el generador.

## Vectores

- Formato: `description`, `inputs` (hex o `utf8`) y `expected`. Mínimo 8 vectores por algoritmo.
- Casos borde obligatorios: unicode en segmentos, segmentos vacíos (rechazo), body vacío, query repetida, IV fijo (**solo** en vectores), CRC inválido.
- **Vectores negativos:** firma alterada, `ts` fuera de skew, generación vencida, versión `retired`.
- Sanity checks externos: HKDF con los casos 1 a 3 de RFC 5869; TOTP con el Apéndice B de RFC 6238; PQC con los KAT de NIST (ACVP) y los de X-Wing del draft en `spec/vectors/pq/`.
- ML-DSA no es determinista por defecto: usar la variante determinista o verificar firmas dadas.
- Un test que no carga vectores no cuenta como prueba de conformidad.

## Qué cuenta como "cambio de algoritmo"

- Cambiar `info`, AAD, orden de campos, longitud de salida, codificación o alfabeto.
- Agregar un `purpose` GKD, un `usage` GKB o un `kemId` GHE.
- Cambiar un valor por defecto que afecte bytes (skew, TTL, parámetros de Argon2id).
- Corregir un bug de una implementación: si el spec era ambiguo, se aclara el spec y se agrega un vector que lo cubra.

## Versionado de formatos

Un cambio incompatible de formato sube el identificador (`gee1` a `gee2`) y mantiene la lectura del anterior mientras haya datos vivos. Nunca se reinterpreta un identificador existente.

## Cómo verificar

Comando `parity-check`, agente `parity-checker` y skill `spec-vector-update`. Antes de pedir revisión:

```bash
python spec/reference/generate.py && git diff --exit-code spec/vectors
cd node && pnpm --filter @josepanz/guardian-core test
cd ../java && ./gradlew :guardian-core:test --max-workers=2
```

(El generador y los vectores llegan en la oleada 1.)
