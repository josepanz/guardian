# GEE-1 — Cifrado en reposo con contexto

Versión del formato: `gee1`. Vectores: `spec/vectors/gee1.json`. Depende de GKD-1.

MUST, SHOULD y MAY según RFC 2119 / RFC 8174.

## 1. Alcance

Cifrado autenticado de valores sensibles guardados en base de datos (claves privadas, secretos TOTP, tokens de terceros). Corrige AES-GCM sin identificador de clave ni AAD: el blob lleva la versión de la master key y está ligado a la columna y a la fila.

## 2. Construcción

```
KEK    = SK("kek", v, ["ctx:" + context])           context = "<tabla>.<columna>" (p. ej. "signing_key.private_key")
IV     = 12 bytes aleatorios por cada cifrado (CSPRNG)
AAD    = "gee1" ‖ LP(dec(v)) ‖ LP(context) ‖ LP(recordId)
ct‖tag = AES-256-GCM(KEK, IV, plaintext, AAD)       tag de 16 bytes, al final del ciphertext
blob   = "gee1." dec(v) "." b64u(IV) "." b64u(ct‖tag)
```

- `context` MUST ser no vacío y cumplir las reglas de valor de segmento de GKD-1 §3.3 (sin caracteres de control, 255 bytes como máximo con el prefijo `ctx:`); si no, `INVALID_CONTEXT`. SHOULD tener la forma `<tabla>.<columna>`.
- `recordId` es el identificador estable de la fila (clave primaria o `publicId`). MUST ser no vacío, sin caracteres de control y de 255 bytes como máximo; si no, `INVALID_RECORD_ID`.
- `"gee1"` son 4 bytes ASCII sin LP. Los campos del AAD entran con LP (unicode en UTF-8, sin normalizar).
- `plaintext` puede ser vacío (el ciphertext queda en solo el tag de 16 bytes).
- El IV es siempre nuevo: el código de producción MUST NOT aceptar un IV inyectado. Los vectores fijan el IV con el único fin de reproducir bytes.
- Con la misma clave, repetir un IV rompe AES-GCM. Con IV aleatorios de 96 bits se SHOULD rotar la versión (`v`) antes de acercarse a 2^32 cifrados por KEK (por contexto y versión).

## 3. Descifrado

1. Separar por `.` y exigir 4 partes con la primera igual a `gee1`; la versión cumple `[1-9][0-9]{0,9}` y es ≤ 2^32 − 1. Si no: `BAD_FORMAT`. Un identificador distinto (`gee2`) MUST rechazarse hasta que exista una implementación de ese formato.
2. Estado de la versión: desconocida `UNKNOWN_VERSION`; `retired` `VERSION_RETIRED` (`active` y `verify-only` descifran).
3. Decodificar `IV` y `ct‖tag` con `b64u` estricto. `IV` MUST medir 12 bytes y `ct‖tag` al menos 16; si no, `BAD_FORMAT`.
4. Derivar `KEK` y reconstruir el AAD con el `context` y el `recordId` **esperados por el llamador** (no salen del blob). Si falla el tag: `DECRYPT_FAILED`.

Cifrar MUST usar solo una versión `active` (`VERSION_NOT_ACTIVE`; versión desconocida `UNKNOWN_VERSION`).

## 4. Re-cifrado en la rotación

Un job batch idempotente descifra cada blob de la versión `v` y lo cifra con `v+1` (con IV nuevo), en una transacción por fila. Es idempotente porque un blob ya en `v+1` se omite. La versión vieja pasa a `retired` cuando ninguna fila la referencia.

## 5. Consideraciones de seguridad

- **AAD con `recordId`:** impide mover un ciphertext de una fila a otra, o de una columna a otra (cambia `context`).
- **Versión en el AAD y en la KEK:** reetiquetar `gee1.1` como `gee1.2` falla (tag inválido), no degrada ni cambia de clave silenciosamente.
- **Una KEK por contexto:** comprometer una columna no revela las demás.
- **Errores:** hacia el exterior, un único error genérico. `DECRYPT_FAILED` MUST NOT distinguir el motivo (padding-oracle style).
- **Material en memoria:** `KEK` y `plaintext` SHOULD borrarse al terminar; ni logs ni excepciones los incluyen.
- **Confidencialidad de metadatos:** la versión, el IV y el largo del ciphertext son visibles; el largo revela el largo del plaintext.

## 6. Decisiones sobre ambigüedades

- `recordId` y `context` son datos que el llamador provee al descifrar; el blob no los contiene.
- No se impone una gramática estricta a `context` (solo las reglas de segmento), para admitir esquemas con unicode.

## 7. Vectores

`gee1.json`: `gee1-encrypt` (IV fijo solo en vectores; plaintext vacío, de 1 byte y de 1000 bytes; unicode en contexto y recordId; versión 2; rechazos de contexto, recordId, IV y versión) y `gee1-decrypt` (round trip, versión `verify-only`, recordId o contexto equivocados, ciphertext o tag alterados, versión reetiquetada, versión retirada o desconocida, formato `gee2`, ceros a la izquierda, partes de más, IV de 11 bytes, ciphertext menor que el tag, base64 con padding).
