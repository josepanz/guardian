# GHE-1 — Envelope híbrido y post-cuántico

Versión del formato: `ghe1`. Vectores: `spec/vectors/pq/ghe1.json` (más los de sus primitivas en `spec/vectors/pq/`). Depende de GKD-1 (convenciones `LP`, `b64u`, HKDF) y de PQ-PROFILES.

MUST, SHOULD y MAY según RFC 2119 / RFC 8174.

## 1. Alcance

Cifra datos hacia un destinatario que publica una clave pública, resistiendo a un atacante cuántico que registre hoy el tráfico para descifrarlo mañana. Usos: exportar claves GKB-1 a otra instancia, cifrar secretos para un integrador y respaldar la master key con shares cifrados por custodio.

No se inventa ningún combinador ni KEM: se usan **X-Wing** (draft-connolly-cfrg-xwing-kem-11, X25519 + ML-KEM-768) y **ML-KEM-1024** (FIPS 203) tal como están publicados. La estructura es la de HPKE (RFC 9180) en modo base: encapsular, derivar una clave con un `info` ligado al contexto y sellar con un AEAD.

## 2. KEM soportados

| `kemId`     | Perfil   | KEM                        | Clave pública | Ciphertext | Clave privada (formato de guardian) |
| ----------- | -------- | -------------------------- | ------------- | ---------- | ----------------------------------- |
| `xwing`     | `hybrid` | X-Wing (X25519+ML-KEM-768) | 1216 bytes    | 1120 bytes | semilla de 32 bytes                 |
| `mlkem1024` | `pq`     | ML-KEM-1024                | 1568 bytes    | 1568 bytes | semilla de 64 bytes (`d ‖ z`)       |

- La clave privada se guarda y circula como **semilla**; la clave de decapsulación se expande de forma determinista (X-Wing: `expandDecapsulationKey` del draft; ML-KEM: `KeyGen_internal(d, z)` de FIPS 203). Nunca se usa la clave de decapsulación expandida de 3168 bytes como formato de intercambio.
- Los `kemId` forman una lista cerrada. Agregar uno cambia el algoritmo (spec, vectores, Node, Java).
- La clave pública de X-Wing es `pk_M ‖ pk_X`; el ciphertext es `ct_M ‖ ct_X`; el secreto compartido son 32 bytes (draft-11 §5).

## 3. Construcción

```
(ss, kemCt) = KEM.Encaps(recipientPublicKey)                     ss: 32 bytes
info        = "ghe1" ‖ LP(kemId) ‖ LP(context)                   "ghe1" son 4 bytes ASCII sin LP
salt        = SHA-256("guardian/ghe/1")
key         = HKDF-Expand(HKDF-Extract(salt, ss), info, 32)
aad         = info ‖ LP(kemCt)
body        = AES-256-GCM(key, iv12, plaintext, AAD = aad)       ciphertext ‖ tag16
envelope    = "ghe1." kemId "." b64u(kemCt) "." b64u(iv12) "." b64u(body)
```

- `iv12` son 12 bytes de CSPRNG por sobre (fijo solo en vectores). Cada sobre usa una `ss` nueva, así que la clave AEAD nunca se repite.
- `context` es un texto no vacío, de hasta 255 bytes UTF-8 y sin caracteres de control (`INVALID_CONTEXT`). Liga el sobre a su uso (p. ej. `gkb1:export`, `integrator:acme/secret`): un sobre abierto con otro contexto no descifra.
- El `salt` de dominio (como en GKD-1) y el ciphertext del KEM dentro del AAD ligan la clave y el sobre al esquema y al encapsulado concretos.
- `kemId` es `[a-z0-9]{1,32}`.

## 4. Abrir

Orden de verificación, deteniéndose en el primer fallo:

1. El sobre tiene 5 partes separadas por `.` y la primera es `ghe1`; `kemId` cumple `[a-z0-9]{1,32}`; `kemCt`, `iv` y `body` son `b64u` estricto (sin padding, forma canónica). Si no: `BAD_FORMAT`.
2. `kemId` pertenece a la lista de §2: `UNKNOWN_KEM`.
3. Si el llamador pasó una lista de `kemId` permitidos (el perfil, ver PQ-PROFILES §2), el del sobre debe estar: `KEM_NOT_ALLOWED`. **El `kemId` sale de la política, nunca se confía en el sobre para elegir el algoritmo.**
4. `kemCt` con el largo de §2, `iv` de 12 bytes y `body` de al menos 16 bytes: `BAD_FORMAT`.
5. `context` válido (`INVALID_CONTEXT`) y semilla del destinatario del largo de §2 (`BAD_KEY_LENGTH`).
6. Decapsular, derivar `key` y descifrar con el AAD de §3. Cualquier fallo (tag inválido, `kemCt` alterado, contexto o destinatario equivocados) es un único `DECRYPT_FAILED`, sin distinguir el motivo.

ML-KEM y X-Wing aplican rechazo implícito: un `kemCt` alterado produce una `ss` pseudoaleatoria, no un error; el fallo aparece en el AEAD (`DECRYPT_FAILED`). Un implementador MUST NOT intentar distinguirlo.

## 5. Sellar

`seal` valida `context` (`INVALID_CONTEXT`), el `kemId` (`UNKNOWN_KEM`), el permitido (`KEM_NOT_ALLOWED`) y el largo de la clave pública (`BAD_KEY_LENGTH`). La encapsulación ML-KEM valida la clave pública (FIPS 203 §7.2); una clave inválida es `BAD_KEY`.

## 6. Consideraciones de seguridad

- **Híbrido:** X-Wing es seguro si X25519 **o** ML-KEM-768 resisten; es la opción de los datos de larga vida (`hybrid`). `mlkem1024` solo (`pq`) depende únicamente de ML-KEM: usarlo cuando la política exija PQ puro.
- **Sin autenticación del remitente:** como HPKE en modo base, el sobre no prueba quién lo cifró. Si hace falta, se firma por afuera (PQ-PROFILES, JWS híbrido) o se liga al contexto.
- **Higiene:** `fill(0)` / `Arrays.fill` de `ss`, `key` y la semilla tras usarlos; en Java, `byte[]`. Comparaciones en tiempo constante; mensajes de error genéricos.
- **No hay IV inyectable** ni `eseed` inyectable en la API pública; solo los vectores los usan.
- **Tamaño:** un sobre `xwing` pesa ≈ 1.5 KB más que el plaintext; `mlkem1024`, ≈ 2.1 KB.

## 7. Decisiones sobre ambigüedades

- El plan fija `info = "ghe1" ‖ LP(kemId) ‖ LP(context)` pero no la sal ni el AAD: se eligió una sal de dominio (`SHA-256("guardian/ghe/1")`, la práctica de GKD-1) y `AAD = info ‖ LP(kemCt)`.
- El plan no fija el formato de las claves privadas: se eligió la semilla, que es compacta y el formato nativo de X-Wing.
- Perfil `classic`: sin KEM; el perfil no permite sobres GHE-1 (PQ-PROFILES §2).

## 8. Vectores

`spec/vectors/pq/ghe1.json`: `ghe1-seal` (IV y `eseed` fijos solo en vectores; ambos KEM; plaintext vacío, largo y contexto unicode; rechazos de IV, `eseed`, kem y contexto) y `ghe1-open` (round trip, contexto y destinatario equivocados, `kemCt` y `body` alterados, formato, `KEM_NOT_ALLOWED`, `UNKNOWN_KEM`). Las primitivas se prueban con `xwing.json` (los 3 vectores del draft-11 más derivados), `mlkem.json` (ACVP) y `mldsa65.json` (ACVP). Procedencia: `spec/vectors/pq/SOURCES.md`.
