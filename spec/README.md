# spec — especificaciones normativas y vectores de conformidad

`spec/` es la fuente de verdad de los algoritmos propios de guardian. Node y Java deben producir **los mismos bytes** para las mismas entradas; lo garantizan los vectores de `spec/vectors/`. Las implementaciones se escriben contra estos documentos y estos vectores, no al revés.

MUST, SHOULD y MAY se interpretan según RFC 2119 / RFC 8174.

## Documentos

| Spec                                      | Qué define                                                                                                           |
| ----------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| [GKD-1](GKD-1.md)                         | Derivación jerárquica de claves desde la master key; convenciones comunes (`LP`, `b64u`, `b62`, HKDF, errores)       |
| [GAK-1](GAK-1.md)                         | Formato de API key derivada, modo importado, validación en capas, rotación y revocación                              |
| [GRS-1](GRS-1.md)                         | Firma de requests HTTP (HMAC, ES256, Ed25519) con anti-replay                                                        |
| [GEE-1](GEE-1.md)                         | Cifrado en reposo con contexto y recordId                                                                            |
| [GCT-1](GCT-1.md)                         | Token de captcha de un solo uso                                                                                      |
| [GKB-1](GKB-1.md)                         | Key block con atributos ligados, KCV y huellas                                                                       |
| [SSS-1](SSS-1.md)                         | Shamir k-de-n sobre GF(256) y componentes XOR                                                                        |
| [GHE-1](GHE-1.md)                         | Envelope híbrido (X-Wing) y post-cuántico (ML-KEM-1024) con HKDF y AES-256-GCM                                       |
| [PQ-PROFILES](PQ-PROFILES.md)             | Perfiles `classic`, `hybrid` y `pq`; JWS híbrido, JWK `AKP`, `GRS1-MLDSA65`, SLH-DSA                                 |
| [OTP](OTP.md)                             | HOTP, TOTP, OTP por email/SMS y códigos de recuperación                                                              |
| [TOKENS](TOKENS.md)                       | JWT de acceso, refresh, cookies BFF, CSRF y CORS                                                                     |
| [REMOTE-VERIFIER](REMOTE-VERIFIER.md)     | Contrato del verificador remoto de un integrador: ida y vuelta firmadas con GRS-1 y respuesta ligada al pedido       |
| [CREDENTIAL-VERIFY](CREDENTIAL-VERIFY.md) | Verificación remota de credenciales de API Clients (`POST /v1/credentials/verify`), caché, feed SSE y ligadura `cnf` |
| [AUDIT-CHAIN](AUDIT-CHAIN.md)             | Cadena de auditoría con hash encadenado (MAC con clave por ámbito); Java pendiente                                   |

GHE-1 y los perfiles post-cuánticos (`spec/vectors/pq/`) son de la oleada 3b. **Advertencia:** PQC se estandarizó en 2024, las librerías son nuevas y JOSE para ML-DSA sigue en draft; por eso el perfil por defecto es `classic` y `hybrid` se recomienda para datos de larga vida.

## Vectores

`spec/vectors/*.json` los genera `spec/reference/generate.py`: una implementación de referencia independiente (Python 3.11 o superior, solo stdlib y `cryptography`) que no comparte código con Node ni con Java. **Nunca se editan a mano.**

| Archivo                  | Algoritmo                                                                                     | Vectores | Negativos |
| ------------------------ | --------------------------------------------------------------------------------------------- | -------- | --------- |
| `hkdf.json`              | HKDF-SHA256 (sanidad del generador)                                                           | 8        | 1         |
| `gkd1.json`              | GKD-1                                                                                         | 29       | 15        |
| `gak1.json`              | GAK-1                                                                                         | 39       | 23        |
| `grs1.json`              | GRS-1                                                                                         | 57       | 26        |
| `gee1.json`              | GEE-1                                                                                         | 27       | 17        |
| `gct1.json`              | GCT-1                                                                                         | 28       | 17        |
| `gkb1.json`              | GKB-1                                                                                         | 43       | 24        |
| `sss1.json`              | SSS-1                                                                                         | 44       | 19        |
| `otp.json`               | OTP (HOTP, TOTP, OTP de email/SMS, códigos de recuperación)                                   | 69       | 19        |
| `tokens.json`            | TOKENS (refresh, CSRF, cookies, CORS, JWT de acceso)                                          | 58       | 37        |
| `remote-verifier.json`   | REMOTE-VERIFIER (claves por dirección, firma y verificación de pedido y respuesta)            | 36       | 21        |
| `credential-verify.json` | CREDENTIAL-VERIFY (validación del pedido, canonical, GRS-1 por insumos, TTL y clave de caché) | 70       | 43        |
| `audit-chain.json`       | AUDIT-CHAIN (hash encadenado, ac1 y ac2; solo Node por ahora)                                 | 58       | 40        |

Los vectores post-cuánticos viven en `spec/vectors/pq/` (procedencia en `pq/SOURCES.md`):

| Archivo                | Contenido                                                               | Vectores | Negativos |
| ---------------------- | ----------------------------------------------------------------------- | -------- | --------- |
| `pq/mlkem.json`        | ML-KEM-768/1024 (KAT de NIST: keyGen, encapsulation, decapsulation)     | 60       | 0         |
| `pq/mldsa65.json`      | ML-DSA-65 (KAT de NIST: keyGen, firma determinista, verificación)       | 32       | 0         |
| `pq/slhdsa.json`       | SLH-DSA-SHA2-128s (KAT de NIST: keyGen, verificación)                   | 20       | 0         |
| `pq/xwing.json`        | X-Wing (draft-11 apéndice C y derivados)                                | 24       | 5         |
| `pq/ghe1.json`         | GHE-1                                                                   | 45       | 31        |
| `pq/jws.json`          | JWK `AKP` y JWS híbrido (JSON general, compacto con `pqs`, perfil `pq`) | 46       | 32        |
| `pq/grs1-mldsa65.json` | `GRS1-MLDSA65`                                                          | 16       | 10        |
| `pq/cross/*.json`      | fixtures Node <-> Java (los escriben los tests, no el generador)        | -        | -         |

Los de verificación de ML-DSA y SLH-DSA expresan el resultado como `{ "valid": true|false }`.

### Formato

```json
{
  "algorithm": "GKD-1",
  "spec": "spec/GKD-1.md",
  "format": 1,
  "vectors": [
    {
      "id": "gkd1-001",
      "operation": "gkd1-prk",
      "description": "…",
      "inputs": { "root_hex": "…" },
      "expected": { "prk_hex": "…" }
    }
  ]
}
```

- `operation` nombra la función a probar; `inputs` son sus argumentos y `expected` el resultado.
- Los bytes viajan en hex y las claves terminan en `_hex`; el resto son cadenas UTF-8, enteros o estructuras.
- Un rechazo se expresa como `"expected": { "error": "CODIGO" }`. Los códigos de cada spec son parte del contrato: una implementación debe poder reportar ese código (la excepción concreta es libre).
- Las operaciones `*-sequence` modelan estado (nonces, canjes, refresh): `expected.results` es la lista de resultados, uno por evento, `{ "accepted": true }` o `{ "error": … }`.
- **Aleatoriedad como input:** IV, kid, nonce, coeficientes de Shamir, bytes de OTP y sales entran como campos explícitos (`iv_hex`, `kid_hex`, `nonce_hex`, `coefficients_hex`, `random_u32`, `salt_hex`). Eso es **solo para vectores**: el código de producción usa CSPRNG y no admite aleatoriedad inyectada.
- Las firmas ECDSA (ES256) se verifican, no se comparan byte a byte. Ed25519 y HMAC sí son deterministas y se comparan.
- Sanidad de la primitiva: `hkdf.json` incluye los casos 1 a 3 de RFC 5869 y `otp.json` los de RFC 4226 (Apéndice D) y RFC 6238 (Apéndice B, SHA-1/256/512).

## Regenerar y verificar

```bash
python spec/reference/generate.py          # reescribe spec/vectors/*.json
python spec/reference/generate.py --check  # regenera en memoria; falla si difiere de lo commiteado
```

`--check` también falla si hay archivos `*.json` de más en `spec/vectors/` y en `spec/vectors/pq/` (el subdirectorio `cross/` no se toca). Los vectores `pq/` se verifican con `kyber-py` y `dilithium-py` (`pip install -r spec/reference/requirements-pq.txt`); sin ellas el generador avisa y los omite, y `--require-pq` convierte el aviso en error (es lo que debe usar la CI). Los KAT de NIST de `pq/` no se regeneran con `generate.py`: `acvp_select.py` los produce a partir de ACVP y `--check` los recalcula con la referencia. La CI (`ci-spec`) corre `--check` y rechaza el cambio si los vectores difieren.

## Regla de paridad

Todo cambio de algoritmo, formato o parámetro toca, **en el mismo PR**: la spec (`spec/<ALGORITMO>.md`), el generador (`spec/reference/`), los vectores regenerados, `node/packages/core` y `java/guardian-core`. Un PR que toca solo una de las cinco se rechaza. Detalle en `.context/rules/spec-parity.md` y en `.context/skills/spec-vector-update/SKILL.md`.

Cambiar `info`, AAD, orden de campos, longitud, codificación, alfabeto, un valor por defecto que afecte bytes, o agregar un `purpose`/`usage` cuenta como cambio de algoritmo. Un cambio incompatible sube el identificador del formato (`gee1` a `gee2`) y conserva la lectura del anterior mientras haya datos vivos.

## Cobertura de casos borde

Cada archivo incluye, donde aplica: unicode en segmentos y contextos, segmentos vacíos (rechazo), body vacío, query repetida, IV fijo (solo en vectores), CRC inválido, firma alterada, `ts` fuera de skew, generación vencida y versión `retired`.

## Decisiones sobre ambigüedades

Cada spec cierra con su sección de decisiones. Resumen de lo resuelto de la forma más simple y segura: canonical de GRS-1 con LF y prohibición de LF en componentes; clave HMAC de GRS-1 para credenciales GAK-1 derivada con HKDF del secreto; segmento `scope:ip` en GCT-1; refresh con cookie `__Secure-gdn_rt`; KCV de 6 caracteres hex; checksum, formato de share y de componente de SSS-1; `typ: at+jwt` obligatorio.
