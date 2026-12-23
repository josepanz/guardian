# GRS-1 — Firma de requests HTTP (HMAC o asimétrica) con anti-replay

Versión del formato: `1`. Vectores: `spec/vectors/grs1.json`. Depende de GKD-1.

MUST, SHOULD y MAY según RFC 2119 / RFC 8174.

## 1. Alcance

Firma de requests entrantes de integradores y de webhooks salientes. Cubre método, ruta, query, headers elegidos, timestamp, nonce y cuerpo. Esquemas: `GRS1-HMAC-SHA256`, `GRS1-ES256`, `GRS1-ED25519` y, post-cuántico, `GRS1-MLDSA65` (ver PQ-PROFILES §8).

## 2. Request canónico

```
canonical = "GRS1" LF METHOD LF path LF canonicalQuery LF signedHeaders LF ts LF nonce LF hex(SHA-256(body))
```

`LF` es el byte `0x0A`. No hay LF final. El canonical se codifica en UTF-8 y esa es la entrada de la firma.

- **METHOD:** el método HTTP se normaliza a mayúsculas ASCII antes de canonicalizar (`post` → `POST`); el resultado MUST cumplir `[A-Z]+`. Otro valor: `BAD_METHOD`.
- **path:** ver 2.1. **canonicalQuery:** ver 2.2.
- **signedHeaders:** una línea `nombre:valor` por cada header declarado, en el orden declarado, unidas por LF (ver 2.3).
- **ts:** segundos Unix en decimal sin ceros a la izquierda (`0|[1-9][0-9]{0,11}`).
- **nonce:** `b64u` de 16 bytes aleatorios (22 caracteres).
- **body:** hash SHA-256 en hex minúscula (64 caracteres) de los bytes crudos del cuerpo. Con cuerpo vacío es `e3b0c442…b855`. El cuerpo se hashea antes de cualquier parseo (JSON, formulario).

**Por qué LF y no LP.** El canonical usa LF por compatibilidad con el diseño normativo del plan. Para que sea tan inequívoco como LP, ningún componente puede contener LF: la ruta y la query salen percent-encoded (2.1, 2.2), los valores de headers con caracteres de control (incluido LF y CR) se rechazan (2.3), y `ts`, `nonce` y el hash tienen alfabeto cerrado. Con esas restricciones el cuerpo del canonical se descompone de una única manera.

### 2.1 Ruta canónica

1. La ruta MUST empezar con `/` y no contener `#` ni caracteres de control (`BAD_PATH`).
2. Se parte por `/` (se conservan los segmentos vacíos y finales, p. ej. `/a//b/`).
3. En cada segmento: se decodifica el percent-encoding a bytes (un `%` seguido de dos hex, mayúscula o minúscula; si no, `BAD_PERCENT_ENCODING`) y se vuelve a codificar: los bytes `A-Za-z0-9-._~` quedan literales; todos los demás se escriben `%XX` con hex mayúscula. Caracteres no ASCII se tratan por sus bytes UTF-8.
4. Se unen con `/`. `%2F` queda dentro del segmento (`%2F`) y no se confunde con `/`. No se resuelven `.` ni `..`.

### 2.2 Query canónica

1. Sin query: cadena vacía. Se parte por `&` y se ignoran los pares vacíos.
2. Cada par se parte en el primer `=` (sin `=`, el valor es vacío). Nombre y valor se decodifican y recodifican como en 2.1. El `+` NO es espacio: un `+` literal queda `%2B`.
3. Los pares codificados se ordenan de forma **estable por nombre**, comparando bytes (orden ASCII: mayúsculas antes que minúsculas). Una clave repetida conserva todas sus apariciones **en el orden en que aparecen en el request**: los valores NO se reordenan. Así el orden relativo de los valores repetidos (`a=1&a=2` frente a `a=2&a=1`) queda firmado, y solo se normaliza el orden entre claves distintas.
4. Se unen como `nombre=valor` con `&`.

### 2.3 Headers firmados

- La lista de nombres va en minúscula, `[a-z0-9-]+`, sin repetidos, y MUST incluir `host` (`HOST_NOT_SIGNED` / `BAD_SIGNED_HEADERS`). Se firma en el orden declarado.
- Cada nombre MUST aparecer exactamente una vez en el request (`MISSING_SIGNED_HEADER`, `DUPLICATE_SIGNED_HEADER`); la comparación del nombre no distingue mayúsculas.
- El valor se recorta de espacios y tabulaciones al inicio y al final. Si después contiene algún carácter de control (< 0x20 o 0x7F): `BAD_HEADER_VALUE`. No se colapsan espacios internos.
- Línea: `nombre:valor`.

## 3. Header `Authorization`

```
Authorization: GRS1-HMAC-SHA256 kid=<kid>,ts=<unix>,nonce=<b64u 16B>,headers=host;content-type,sig=<b64u>
```

También `GRS1-ES256`, `GRS1-ED25519` y `GRS1-MLDSA65`. Un único espacio tras el esquema; parámetros separados por `,` sin espacios; los cinco son obligatorios, en cualquier orden y sin repetirse (`BAD_AUTHORIZATION`). Esquema desconocido: `UNSUPPORTED_SCHEME`. `kid` cumple `[A-Za-z0-9._~-]{1,64}`. `headers` separa los nombres con `;`. `sig` es `b64u` estricto de 32 bytes (HMAC) o de 64 bytes (ES256: `r ‖ s` de 32 bytes cada uno, big-endian, como JWS; Ed25519: la firma de 64 bytes; ML-DSA-65: la firma de 3309 bytes); otro largo: `BAD_SIGNATURE_FORMAT`.

## 4. Firma

- **`GRS1-HMAC-SHA256`:** `sig = HMAC-SHA256(K_sig, canonical)`.
  - Webhook: `K_sig = SK("webhook", v, ["tenant:<t>", "endpoint:<e>"])`, compartida con el receptor en el registro del endpoint.
  - Credencial GAK-1: el cliente solo conoce el `secret` de su key, no `SK`. Entonces `M` = el entero de `secret` (b62) como 32 bytes big-endian y `K_sig = HKDF-Expand(M, info = "grs1" ‖ LP("apikey-hmac"), 32)`. El servidor recalcula `secret` con GAK-1 y deriva lo mismo.
- **`GRS1-ES256`:** ECDSA P-256 con SHA-256 sobre el canonical. Una implementación MAY firmar con k determinista (RFC 6979) o aleatorio.
- **`GRS1-ED25519`:** Ed25519 puro (RFC 8032) sobre el canonical. Determinista.
- **`GRS1-MLDSA65`:** ML-DSA-65 (FIPS 204, modo puro) sobre el canonical con contexto `GRS1-MLDSA65`. La firma es aleatoria (hedged) en producción: nunca se compara por bytes; solo la variante determinista se usa en vectores (`spec/vectors/pq/grs1-mldsa65.json`). Detalle en PQ-PROFILES §8 y §9.
- El esquema del header MUST coincidir con el algoritmo registrado para el `kid` (`ALG_MISMATCH`); el algoritmo nunca se toma del request.

## 5. Verificación

Orden obligatorio, deteniéndose en el primer fallo:

1. Parseo de `Authorization` (§3).
2. `kid` registrado (`UNKNOWN_KID`) y esquema acorde (`ALG_MISMATCH`).
3. Skew: `|now − ts| <= skew` (default 300 s, configurable); si no, `TS_OUT_OF_SKEW`. Los extremos son válidos.
4. Canonical (§2) y firma en tiempo constante; si no, `INVALID_SIGNATURE`.
5. **Recién ahora se consume el nonce**: `SET NX` con clave `(kid, nonce)` y TTL = 2 × skew. Si ya existía: `REPLAYED_NONCE`. Si no hay store de nonces disponible: `STORE_UNAVAILABLE` y el request responde **503** (fallo cerrado; nunca se acepta sin store).

Una firma inválida MUST NOT consumir el nonce (si no, un atacante quemaría nonces ajenos). El TTL de 2 × skew cubre toda la ventana en la que `ts` sigue siendo válido (`ts ± skew`), por lo que un replay nunca queda fuera del registro.

Hacia el exterior: 401 genérico para todos los errores de firma, 503 para `STORE_UNAVAILABLE`.

## 6. Consideraciones de seguridad

- **Anti-replay:** firma + ts + nonce de un solo uso. El store de nonces (Redis `SET NX PX`, o en memoria por proceso solo en desarrollo, con warning) es parte del trust boundary.
- **Cuerpo:** el hash cubre el cuerpo completo; un proxy que lo reescriba rompe la firma (esperado).
- **Headers no firmados** no tienen integridad. `host` es obligatorio; `content-type` y los headers que cambian la semántica SHOULD firmarse.
- **Canonicalización:** la normalización de 2.1 y 2.2 evita que dos rutas equivalentes firmen distinto y que dos distintas firmen igual.
- **Tiempo constante** en la comparación del HMAC; ES256 y Ed25519 se verifican con las primitivas de la plataforma, que MUST rechazar firmas malformadas sin lanzar excepciones no controladas.
- **Claves:** `K_sig` nunca se loguea. Una credencial revocada (GAK-1) o una versión `retired` (GKD-1) deja de verificar.
- **Skew:** reducirlo estrecha la ventana de replay; relojes sincronizados por NTP son requisito operativo.

## 7. Decisiones sobre ambigüedades

- El plan escribe el canonical con LF mientras exige LP en todo `info`/mensaje. Se mantiene la fórmula literal (LF) y se compensa prohibiendo LF en cualquier componente (§2).
- `K_sig` para credenciales GAK-1: la fórmula `SK("apikey", …)` no es computable por el cliente (solo conoce el secreto). Se deriva con HKDF a partir del secreto, con un `info` propio de GRS-1, de modo que firmar requests nunca expone el secreto de la key.
- Headers repetidos en el request: se rechazan en lugar de combinarse (fallo cerrado).
- **Orden de los valores repetidos (revisión 2026-12, guardian 1.12).** La versión inicial ordenaba los pares por (nombre, valor), de modo que invertir los valores de un parámetro repetido no invalidaba la firma (observación O-4 del pentest manual). Ahora el orden es estable por nombre y el de los valores repetidos queda firmado. **Es un cambio de canonicalización:** solo afecta a requests cuya query repite una clave con valores que no vienen ya en orden ascendente; las queries sin claves repetidas, o con los valores repetidos ya ordenados, firman exactamente igual que antes. Firmante y verificador deben actualizarse juntos (`@josepanz/guardian-core` y `guardian-core`/`guardian-client` de Java ≥ 1.12): firmante nuevo contra verificador viejo (y al revés) falla con `INVALID_SIGNATURE` solo en esos casos. Los vectores `grs1-canonical-query` y `grs1-verify` de `spec/vectors/grs1.json` se regeneraron con `spec/reference/generate.py`.
- `+` no se interpreta como espacio en la query: así el canonical no depende del parser del framework.

## 8. Vectores

`grs1.json`: `grs1-hmac-key`, `grs1-canonical-path`, `grs1-canonical-query` (query repetida, unicode, `+`, ordenamiento), `grs1-canonical-request` (body vacío, POST, método en minúscula, headers con espacios, rechazos), `grs1-sign` (HMAC y Ed25519, byte a byte), `grs1-verify` (válidos en los tres esquemas; ts en el borde y fuera de skew; firma, body, query, método y header alterados; kid, esquema y parámetros inválidos) y `grs1-verify-sequence` (replay, firma inválida que no consume nonce, store caído).

ECDSA: las firmas ES256 de los vectores se generaron con k determinista, pero una implementación NO debe compararlas byte a byte; MUST verificarlas con la clave pública del vector.
