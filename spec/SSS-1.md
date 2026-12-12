# SSS-1 — Shamir k-de-n sobre GF(256) y componentes XOR

Versión del formato: `sss1` / `xor1`. Vectores: `spec/vectors/sss1.json`. Depende de GKD-1 y GKB-1 (KCV).

MUST, SHOULD y MAY según RFC 2119 / RFC 8174.

## 1. Alcance

Ceremonia de master key con control dual y conocimiento dividido: dos mecanismos para repartir un secreto entre custodios.

- **Componentes XOR:** `ROOT = C1 ⊕ C2 ⊕ … ⊕ Cn`; hacen falta los `n`. Cada custodio verifica su componente con un KCV.
- **Shamir k-de-n:** cualquier subconjunto de `k` shares recupera el secreto; `k−1` no revelan nada. Construcción de SLIP-0039 sin la capa mnemónica: GF(256) byte a byte, shares con índice y un checksum HMAC del secreto.

El secreto MUST medir entre 16 y 1024 bytes (una `ROOT` de GKD-1 mide al menos 32).

## 2. Aritmética en GF(256)

- Los elementos son bytes; la suma es XOR.
- El producto es el de AES (FIPS 197): polinomio irreducible `x^8 + x^4 + x^3 + x + 1` = `0x11B`. Algoritmo: `r = 0; mientras b != 0 { si b & 1: r ^= a; a <<= 1; si a & 0x100: a ^= 0x11B; b >>= 1 }`.
- Inverso: `a^254` (con `0` sin inverso: `DIVISION_BY_ZERO`).
- Las implementaciones MUST evitar ramas y accesos a tabla dependientes del secreto cuando sea razonable (ver §6).

## 3. Shamir

### 3.1 División

Entradas: `secret` (`L` bytes), `k` y `n` con `2 <= k <= n <= 255`, un `setId` de 4 bytes aleatorios (identifica el reparto) y, para cada byte `j` del secreto, `k − 1` coeficientes aleatorios `a_1..a_{k−1}` uniformes en 0..255 (CSPRNG).

```
f_j(x) = secret[j] ⊕ a_1·x ⊕ a_2·x² ⊕ … ⊕ a_{k−1}·x^{k−1}       (en GF(256))
y_i[j] = f_j(x_i)                        con x_i = i, para i = 1..n  (índices 1..255; el índice 0 está prohibido)
checksum = HMAC-SHA256(secret, "sss1-checksum")[0..4]             (4 bytes; clave = el secreto, mensaje = 13 bytes ASCII)
```

Los coeficientes son uniformes, incluido 0 (no se fuerza `a_{k−1} ≠ 0`; hacerlo sesgaría la distribución). En los vectores los coeficientes entran como `coefficients_hex`, con el orden `coeffs[j·(k−1) + (i−1)] = a_i` del byte `j`.

Parámetros inválidos (`k < 2`, `k > n`, `n > 255`, secreto fuera de rango, `setId` de largo ≠ 4, cantidad de coeficientes ≠ `L·(k−1)`): `INVALID_PARAMS`.

### 3.2 Serialización de un share

Binario (`12 + L` bytes):

| Offset | Largo | Campo                              |
| ------ | ----- | ---------------------------------- |
| 0      | 1     | versión = `0x01`                   |
| 1      | 4     | `setId`                            |
| 5      | 1     | `k`                                |
| 6      | 1     | `n`                                |
| 7      | 1     | índice `x` (1..`n`)                |
| 8      | 4     | `checksum`                         |
| 12     | `L`   | `y` (un byte por byte del secreto) |

Texto: `"sss1." b64u(binario)`. Un share MUST rechazarse (`INVALID_SHARE`) si: no empieza con `sss1.`, el `b64u` no es estricto, la versión no es 1, `L < 16` o `L > 1024`, `k < 2`, `n < k`, `x = 0` o `x > n`.

Cada share lleva `setId`, `k`, `n` y el checksum; no revelan el secreto.

### 3.3 Recombinación

1. Parsear todos los shares (`INVALID_SHARE`).
2. Todos MUST compartir `setId`, `k`, `n`, `checksum` y `L`; si no: `SET_MISMATCH`.
3. Los índices MUST ser distintos: `DUPLICATE_INDEX`.
4. Si hay menos de `k` shares: `INSUFFICIENT_SHARES`.
5. Se usan exactamente los `k` shares de menor índice (los sobrantes se ignoran). Interpolación de Lagrange en `x = 0`, byte a byte: `secret[j] = ⊕_i y_i[j] · Π_{m≠i} x_m / (x_m ⊕ x_i)`.
6. Se recalcula `checksum` del secreto recuperado y se compara en tiempo constante con el de los shares; si difiere: `CHECKSUM_MISMATCH` (share corrupto o mal transcrito). El secreto MUST NOT devolverse si falla.

El KCV del secreto recuperado (GKB-1 §5) SHOULD mostrarse al operador para confirmación.

## 4. Componentes XOR

- División en `n >= 2` componentes del mismo largo `L`: `C1..C_{n−1}` aleatorios y `C_n = ROOT ⊕ C1 ⊕ … ⊕ C_{n−1}`. Si `n < 2`, el largo difiere o el secreto está fuera de rango: `INVALID_PARAMS`.
- Serialización: `"xor1." b64u(0x01 ‖ n ‖ índice ‖ componente)` con el índice 1..`n`. Cada componente se acompaña de su KCV (`kcv(C_i)`, GKB-1 §5) que se muestra al custodio por separado; el KCV de la `ROOT` también.
- Recombinación: todos los componentes MUST tener el mismo `n` y largo (`SET_MISMATCH`), índices distintos (`DUPLICATE_INDEX`) y deben estar los `n` (`INSUFFICIENT_COMPONENTS`). Componente mal formado: `INVALID_COMPONENT`. Si se pasa un KCV esperado de la `ROOT` y no coincide: `KCV_MISMATCH`.
- Hasta `n − 1` componentes no revelan nada de la `ROOT`, siempre que `C1..C_{n−1}` sean aleatorios uniformes: MUST generarse con CSPRNG.

## 5. CLI de ceremonia

`guardian-keyceremony` (Node y Java) con `generate`, `split`, `combine` y `verify-kcv`. Imprime los shares una sola vez y nunca los escribe a disco salvo `--out` explícito. Cada acción se audita (GKB-1 §4).

## 6. Consideraciones de seguridad

- **Secreto perfecto:** con coeficientes uniformes, `k − 1` shares no dan información sobre el secreto (en teoría de la información).
- **Integridad:** Shamir no detecta shares alterados por sí mismo; el checksum HMAC lo detecta al recombinar (probabilidad de falso aceptado 2^−32 si el atacante no conoce el secreto). No identifica cuál share es el defectuoso.
- **El checksum filtra 32 bits** de un HMAC con clave igual al secreto: inofensivo para secretos de alta entropía (los de ceremonia). No debe usarse SSS-1 para repartir secretos de baja entropía.
- **Canales laterales:** la multiplicación por bucle con `if` depende del secreto; implementaciones SHOULD usar variantes sin ramas o tablas constantes. La ceremonia ocurre en un entorno controlado.
- **Custodios:** cada share SHOULD entregarse a una persona distinta y por un canal distinto; los componentes XOR exigen a los `n` custodios.
- **Higiene:** `secret`, coeficientes y `y` se borran de memoria al terminar; no se loguean; los shares se imprimen una vez.
- **Aleatoriedad:** coeficientes y `setId` salen de CSPRNG en producción; los vectores los fijan.

## 7. Decisiones sobre ambigüedades

- El plan pide "un checksum HMAC del secreto" sin más detalle: se define como `HMAC-SHA256(secret, "sss1-checksum")` truncado a 4 bytes y repetido en cada share.
- Formato de share y de componente: definidos aquí (el plan no los fija).
- Con más de `k` shares se usan los `k` de menor índice; los sobrantes no se validan entre sí (si el checksum pasa, el secreto es correcto).
- Shares con `x > n` se consideran inválidos.

## 8. Vectores

`sss1.json`: `gf-mul` y `gf-inv` (incluido el par inverso `0x53·0xCA = 1` y los ejemplos de FIPS 197), `sss1-split` (varios `k`/`n`, secreto de 16 y de 64 bytes, índices altos con `n = 255`, rechazos), `sss1-combine` (subconjuntos distintos, orden, más de `k`, insuficientes, duplicados, conjuntos mezclados, checksum, versión, índice 0, truncados), `sss1-parse`, `xor-split` y `xor-combine` (con KCV).
