# Procedencia de los vectores post-cuánticos

Los archivos de esta carpeta los consumen `node/packages/core` y `java/guardian-core`; los verifica `python spec/reference/generate.py --check` (con las libs de `spec/reference/requirements-pq.txt`).

## KAT oficiales de NIST (ACVP)

- Repositorio: <https://github.com/usnistgov/ACVP-Server>, rama `master`, commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (release `RELEASE/v1.1.0.44`, 2026-12-01).
- Ruta: `gen-val/json-files/<carpeta>/internalProjection.json` (prompt y resultado esperado ya unidos). URL base: `https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/`.

| Carpeta ACVP                | FIPS | SHA-256 de `internalProjection.json`                               | Archivo local  | Selección (determinista)                                                                              |
| --------------------------- | ---- | ------------------------------------------------------------------ | -------------- | ----------------------------------------------------------------------------------------------------- |
| `ML-KEM-keyGen-FIPS203`     | 203  | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` | `mlkem.json`   | ML-KEM-768 y ML-KEM-1024: 10 casos de cada uno                                                        |
| `ML-KEM-encapDecap-FIPS203` | 203  | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` | `mlkem.json`   | encapsulation (AFT) y decapsulation (VAL): 10 casos por parámetro                                     |
| `ML-DSA-keyGen-FIPS204`     | 204  | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` | `mldsa65.json` | ML-DSA-65: 10 casos                                                                                   |
| `ML-DSA-sigGen-FIPS204`     | 204  | `ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6` | `mldsa65.json` | ML-DSA-65, determinista, interfaz externa, modo puro (con contexto): los 10 casos de menor mensaje    |
| `ML-DSA-sigVer-FIPS204`     | 204  | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` | `mldsa65.json` | ML-DSA-65, interfaz externa, modo puro: 12 casos (todos los válidos y los inválidos de menor mensaje) |
| `SLH-DSA-keyGen-FIPS205`    | 205  | `37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592` | `slhdsa.json`  | SLH-DSA-SHA2-128s: 10 casos                                                                           |
| `SLH-DSA-sigVer-FIPS205`    | 205  | `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0` | `slhdsa.json`  | SLH-DSA-SHA2-128s, externa, modo puro: 10 casos (hasta 5 válidos y los inválidos de menor mensaje)    |

- Los datos de NIST no se modifican: solo se pasan a minúscula, se renombran los campos y cada vector lleva su `source` (`acvp`, `tcId`).
- `spec/reference/acvp_select.py --src <carpeta con las 7 carpetas ACVP>` regenera `mlkem.json`, `mldsa65.json` y `slhdsa.json`. `generate.py --check` no descarga nada: recalcula cada vector con la referencia y exige que coincida con lo que dice NIST.
- La firma ML-DSA de producción es aleatoria; solo `mldsa-sign-det` (variante determinista de ACVP) compara bytes.
- SLH-DSA: no hay una referencia independiente en Python; se toman verbatim de NIST y se verifican en Node (`@noble/post-quantum`) y en Java (BouncyCastle).

## X-Wing

- Draft: `draft-connolly-cfrg-xwing-kem-11` (rev. 11, septiembre de 2026), apéndice C (3 vectores: `seed`, `eseed`, `pk`, `ct`, `ss`).
- URL: <https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt> (SHA-256 `1353f61f0d706199d86b6802eab83cabbb5195b2d99fb35bca20f5e4f83db786`); página del draft: <https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/>.
- Los tres vectores están copiados en `spec/reference/xwing_draft11.json`; `xwing.json` los incluye y agrega derivados (otras semillas, rechazo implícito, largos inválidos) calculados con la referencia.

## Referencia independiente

`spec/reference/pqref.py`: `kyber-py` 1.2.0 (FIPS 203) y `dilithium-py` 1.5.1 (FIPS 204), PyPI, de Giacomo Pope; implementaciones de referencia en Python puro, **no aptas para producción**, usadas solo para producir y chequear vectores. `cryptography` (≥ 47) aporta X25519 y ES256 determinista (RFC 6979). Contrastadas contra todos los vectores de NIST de esta carpeta (salvo SLH-DSA) y contra el draft de X-Wing.

## Fixtures de interoperabilidad (`cross/`)

`cross/node.json` y `cross/java.json` los escriben los tests de cada lado (`GUARDIAN_WRITE_CROSS=1`), con claves de prueba efímeras. No los toca el generador. Cada lado verifica y abre los dos archivos.

## Librerías bajo prueba

Node: `@noble/post-quantum` 0.8.0 (`node:crypto` de Node 22.16 no trae ML-KEM ni ML-DSA). Java: BouncyCastle `bcprov-jdk18on` 1.87.
