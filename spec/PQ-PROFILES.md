# PQ-PROFILES — Perfiles criptográficos clásico, híbrido y post-cuántico

Vectores: `spec/vectors/pq/` (`mlkem`, `mldsa65`, `slhdsa`, `xwing`, `ghe1`, `jws`, `grs1-mldsa65`). Depende de GKD-1 (convenciones) y de GHE-1 (sobres). Extiende GRS-1 con el esquema `GRS1-MLDSA65`.

MUST, SHOULD y MAY según RFC 2119 / RFC 8174.

## 1. Alcance y advertencia

Lo simétrico de guardian (AES-256, HMAC-SHA256, HKDF) ya resiste a un atacante cuántico (Grover deja ≈ 128 bits efectivos), así que GKD, GAK, GRS-HMAC, GEE, GCT y GKB no cambian. Lo que se migra es lo asimétrico: firmas de tokens, intercambio de claves y transporte.

Se usan los estándares NIST: ML-KEM (FIPS 203), ML-DSA (FIPS 204) y SLH-DSA (FIPS 205), más X-Wing. **Advertencia:** PQC se estandarizó en 2024; las librerías son nuevas y JOSE para ML-DSA y el JOSE de X-Wing siguen en draft. Por eso el perfil por defecto es `classic`, con `hybrid` recomendado para datos de larga vida. El "cifrado cuántico" físico (QKD) queda fuera.

Referencias externas (drafts, versión usada): `draft-connolly-cfrg-xwing-kem-11`; ML-DSA en JOSE/COSE (`kty: "AKP"`, `alg: "ML-DSA-65"`, `pub`, `priv` = semilla de 32 bytes) según el draft vigente de IETF JOSE/COSE; RFC 7515 §7.2.1 (JWS JSON general); RFC 7638 (thumbprint).

## 2. Registro de algoritmos por perfil

Hay un único registro central; nada queda hardcodeado fuera de él. Los identificadores son listas cerradas.

| Perfil    | Firma de tokens           | Forma del token                                 | KEM (GHE-1) | Firma de larga vida |
| --------- | ------------------------- | ----------------------------------------------- | ----------- | ------------------- |
| `classic` | `ES256`                   | JWS compacto                                    | ninguno     | —                   |
| `hybrid`  | `ES256` **y** `ML-DSA-65` | JWS JSON general (§3) o compacto con `pqs` (§4) | `xwing`     | `SLH-DSA-SHA2-128s` |
| `pq`      | `ML-DSA-65`               | JWS compacto con `alg: "ML-DSA-65"` (§5)        | `mlkem1024` | `SLH-DSA-SHA2-128s` |

- **Por defecto: `classic`.** Un perfil se elige explícitamente.
- **Resolución:** `perfil = política.clientes[tenant, cliente] ?? política.tenants[tenant] ?? política.default`, con `default = classic`. Un valor desconocido es `UNKNOWN_PROFILE`; la política se valida al cargarla (fallo cerrado), no al primer uso.
- `classic` no ofrece KEM: pedir un sobre GHE-1 bajo `classic` es `PROFILE_FORBIDS`.
- Pasar de un perfil a otro nunca reinterpreta un identificador; solo cambia qué conjunto se exige al emitir y al verificar.
- SLH-DSA-SHA2-128s (FIPS 205) se expone como firma/verificación de bytes para raíces de confianza y releases (firmas pequeñas de clave, grandes y lentas de firmar); no se usa para tokens.

## 3. JWS híbrido, serialización JSON general

```
{"payload": b64u(payload),
 "signatures": [
   {"protected": b64u({"alg":"ES256","kid":kid1,"typ":typ}),      "signature": b64u(r ‖ s)},
   {"protected": b64u({"alg":"ML-DSA-65","kid":kid2,"typ":typ}),  "signature": b64u(sigMLDSA)} ]}
signing input (cada firma) = ASCII(protected) "." payload                     (RFC 7515 §5.1)
```

- Cada firma cubre **su propio** header protegido y el mismo payload. ML-DSA-65: modo puro (FIPS 204 §5.2), **contexto vacío**, firma de 3309 bytes. El firmante MUST emitir la de ES256 primero.
- El header protegido es JSON compacto con los miembros `alg`, `kid`, `typ` en ese orden (el verificador no depende del orden). `typ` MUST ser igual en todas las firmas. Sin header no protegido (`header`): su presencia es `BAD_JWS`. El documento tiene exactamente `payload` y `signatures` (1 a 4 entradas, un `alg` por entrada).

## 4. JWS compacto con `pqs`

Para clientes que solo aceptan la forma compacta. El token es un JWS compacto ES256 cuyo header protegido lleva además `pqk` (kid de la clave ML-DSA) y `pqs` (firma ML-DSA-65):

```
H0     = {"alg":"ES256","kid":kid,"typ":typ,"pqk":pqkid}              JSON compacto
pqs    = b64u(ML-DSA-65.Sign(skPQ, ASCII(b64u(H0) "." payload), ctx = ""))
H      = H0 sin la "}" final ‖ ,"pqs":"<pqs>"}                        pqs es el ÚLTIMO miembro
token  = b64u(H) "." payload "." b64u(ES256(b64u(H) "." payload))
```

- Es un **parámetro de header** (no un claim del payload): la firma PQ cubre el payload, así que no puede vivir dentro de él (sería circular).
- **Recuperación exacta de H0 (sin re-serializar):** el verificador toma los bytes de `H` como texto UTF-8; MUST terminar en `,"pqs":"<b64u>"}`; H0 es ese texto sin el sufijo, más `}`. Si el header no cumple (pqs no es el último miembro, falta `pqk`, `alg` distinto de ES256): `BAD_JWS`.
- ES256 firma el header **con** `pqs`: quitar o cambiar `pqs` invalida ES256 (no se puede degradar sin la clave clásica). Un verificador clásico ignora `pqs` (RFC 7515 §4: parámetros desconocidos se ignoran).
- El token compacto pesa ≈ 4.4 KB en header por la firma de 3309 bytes: verificar los límites de header HTTP (8 KB) antes de usarlo en `Authorization`.

## 5. Perfil `pq`: JWS compacto ML-DSA-65

`{"alg":"ML-DSA-65","kid":kid,"typ":typ}`, firma ML-DSA-65 (modo puro, contexto vacío) sobre `b64u(header) "." payload`. El `alg` sigue el identificador del draft JOSE para ML-DSA.

## 6. Verificación

El verificador recibe un **perfil** que define el conjunto de algoritmos exigido: `classic` = {ES256}, `hybrid` = {ES256, ML-DSA-65}, `pq` = {ML-DSA-65}. Para cada algoritmo exigido, por ese orden (ES256 primero):

1. Debe existir una firma de ese `alg` (JSON: la entrada; compacto: la firma, o `pqs` para ML-DSA-65). Si no: `CLASSIC_SIGNATURE_MISSING` o `PQ_SIGNATURE_MISSING`.
2. La clave sale del registro por `kid`, **y su `alg` registrado MUST coincidir con el del header** (`UNKNOWN_KID`, `ALG_MISMATCH`). El algoritmo nunca se toma del token.
3. La firma MUST verificar (`INVALID_SIGNATURE`).

Reglas comunes (se aplican a todo el token, antes de lo anterior): estructura inválida, `b64u` no canónico, JSON con miembros duplicados o formato de §3/§4 incumplido: `BAD_JWS`; `alg` fuera de {`ES256`, `ML-DSA-65`} (incluye `none`): `UNSUPPORTED_ALG`; header con `crit`: `UNSUPPORTED_CRIT`; perfil desconocido: `UNKNOWN_PROFILE`.

- Las firmas que el perfil no exige se ignoran **por diseño** ("un verificador que solo conoce lo clásico valida ES256"): un token híbrido verificado como `classic` no comprueba la firma PQ. Un verificador de un tenant en perfil `hybrid` o `pq` MUST verificar con ese perfil: la política decide, no el emisor del token.
- El resultado informa qué algoritmos se verificaron.
- Las claims (`exp`, `aud`, `iss`…) se validan después, como en TOKENS.

### 6.1 Tokens de acceso y de ID bajo un perfil (auth-server)

El auth-server aplica el registro de §2 a sus propios tokens. El perfil sale de la política (`cliente ?? tenant ?? classic`) y decide la forma:

| Perfil    | Access token (`typ: at+jwt`) e ID token (`typ: JWT`)                                     |
| --------- | ---------------------------------------------------------------------------------------- |
| `classic` | JWS compacto ES256 (sin cambios)                                                         |
| `hybrid`  | JWS compacto ES256 con `pqk` y `pqs` en el header (§4); un verificador clásico lo acepta |
| `pq`      | JWS compacto `alg: "ML-DSA-65"` (§5)                                                     |

- Solo la forma **compacta** viaja como token: es la que entra en `Authorization` y en cookies. La serialización JSON general (§3) es válida para JWS en general pero un verificador de access tokens la rechaza con `BAD_JWS` (Node y Java por igual).
- Verificación de un access token con perfil: §6 (firmas exigidas por el perfil, claves de la JWKS por `kid`, `alg` de la clave) y después los claims de TOKENS §1.1 (`typ` igual a `at+jwt`, `BAD_TYP` si no; `iss`, `aud`, `exp`, `iat`, `nbf`, `jti`, `tid`, `client_id`). El ID token se verifica solo en la firma; sus claims los valida el cliente OIDC.
- El servidor verifica sus propios tokens (introspección, userinfo) con el perfil **de la política del cliente del token** (`client_id` leído sin verificar solo para elegir la política; la firma decide después): un ES256 pelado contra un cliente `hybrid` o `pq` no es un token activo, y cambiar el perfil de un cliente invalida sus access tokens vigentes.
- `hybrid` firma ES256 con la clave clásica: con `SIGNING_ALG=RS256` no se puede cumplir y el servidor falla cerrado (no emite algo más débil). Los clientes de sesión BFF quedan en `classic`: un access token PQ pesa ≈ 6 KB y no entra en una cookie de 4 KB.
- Las claves ML-DSA-65 del servidor se guardan como bloque GKB-1 (`alg raw`, la semilla de 32 bytes), rotan en dos tiempos como las clásicas y se publican como `AKP` en la JWKS solo cuando algún tenant o cliente usa `hybrid` o `pq`.
- El límite de longitud de un Bearer sube de 4096 a 16384 caracteres en los core y en el servidor (un token `pq` mide ≈ 4.5 KB y uno `hybrid` ≈ 6 KB).

## 7. Claves JWK `AKP`

```
public : {"kty":"AKP","alg":"ML-DSA-65","kid":kid,"use":"sig","pub":b64u(pk 1952 bytes)}
private: igual + "priv": b64u(semilla ξ de 32 bytes)
thumbprint (RFC 7638) = b64u(SHA-256({"alg":"ML-DSA-65","kty":"AKP","pub":"…"}))   miembros en orden lexicográfico
```

- La clave privada es la **semilla** de 32 bytes; la clave expandida de 4032 bytes se deriva con `ML-DSA.KeyGen_internal(ξ)`.
- Importar valida: `kty = AKP` (`UNSUPPORTED_KEY`), `alg = ML-DSA-65` (`UNSUPPORTED_ALG`), `pub` y `priv` en `b64u` estricto y del largo correcto (`BAD_KEY`, `BAD_KEY_LENGTH`) y que `priv` derive `pub` (`KEY_MISMATCH`).
- La JWKS publica claves `AKP` junto a las `EC`. Una misma clave `AKP` no debe compartirse entre tokens y GRS-1: hay que registrar claves distintas con `kid` distinto (el contexto de §8 igual separa los dominios).

## 8. `GRS1-MLDSA65` (extiende GRS-1)

- Esquema nuevo de GRS-1: `Authorization: GRS1-MLDSA65 kid=…,ts=…,nonce=…,headers=…,sig=<b64u 3309 bytes>`.
- `sig = ML-DSA-65.Sign(sk, canonical, ctx = "GRS1-MLDSA65")`, modo puro; `canonical` es el de GRS-1 §2 en UTF-8. El **contexto de dominio** hace que una firma de JWS (contexto vacío) o de otro uso no valga como firma de request.
- Verificación: igual que GRS-1 §5 (parseo, `kid`, `ALG_MISMATCH`, skew, firma, y recién después el nonce). La firma de largo distinto de 3309 es `BAD_SIGNATURE_FORMAT`; el esquema registrado para el `kid` MUST ser `mldsa65` (`ALG_MISMATCH`).
- Un cliente M2M (GAK-1A) registra su clave pública como JWK `AKP`; sirve para `private_key_jwt` (JWT firmado con ML-DSA-65, perfil `pq`) y para `GRS1-MLDSA65`.
- La cabecera `Authorization` mide ≈ 4.5 KB: los gateways con límite de 4 KB la rechazarán; configurar el límite en consecuencia.

## 9. Firmas ML-DSA no deterministas

FIPS 204 firma por defecto de forma **hedged** (aleatoria): dos firmas del mismo mensaje difieren. Por eso:

- Producción usa la variante por defecto (aleatoria, CSPRNG de la librería).
- Los vectores usan la variante **determinista** (`rnd = 0^32`, FIPS 204 §3.4) y comparan bytes **solo** ahí (`mldsa-sign-det`, `grs1-sign`); todo el resto (`mldsa-verify`, `jws-verify`, `grs1-verify`) verifica firmas dadas.
- Una implementación NUNCA compara una firma ML-DSA producida en producción contra bytes esperados.

## 10. Detección de soporte nativo y librerías

- **Node:** se sondea `node:crypto` en tiempo de ejecución (claves `ml-kem-*` / `ml-dsa-*`; Node ≥ 24.7 con OpenSSL ≥ 3.5). Si no está, o si no sirve para la operación pedida (semilla, aleatoriedad inyectada), se usa `@noble/post-quantum`. En Node 22.16 no hay soporte nativo y se usa noble. noble es solo ESM y se carga de forma perezosa con `require(esm)`, disponible sin flag en todo el rango soportado (Node ≥ 22.12).
- **Java:** se sondea el proveedor nativo del JDK (JEP 496 y 497, JDK 24 o superior) por reflexión; si no está se usa BouncyCastle `bcprov-jdk18on` ≥ 1.87 (compatible con Java 8). Hoy se ejecuta el camino BouncyCastle en todos los JDK probados (8, 11, 17, 21).
- Detectar el soporte no cambia los bytes: la salida es la de la spec.
- **TLS:** grupo híbrido `X25519MLKEM768`. Node 22 con OpenSSL 3.5 lo trae si está compilado así (se detecta en runtime y se documenta); en Java, BouncyCastle JSSE o nativo desde JDK 24; en el ingress de k8s, un ejemplo nginx/envoy con ese grupo (oleada de DevOps).

## 11. Consideraciones de seguridad

- **Downgrade:** el perfil lo fija la política del verificador, no el token. Un verificador `hybrid` rechaza un token con solo ES256 (`PQ_SIGNATURE_MISSING`), con lo que quitar la firma PQ no sirve.
- **Algoritmo desde la clave:** el `alg` de la clave registrada manda; el del header solo se compara (`ALG_MISMATCH`). `alg: none` se rechaza.
- **Higiene:** semillas y claves privadas como `byte[]`/`Uint8Array` con `fill(0)` al terminar; `toString`/`toJSON` enmascarados; nada de material de claves en logs ni errores.
- **Tamaños:** ML-DSA-65: pk 1952, sig 3309; ML-KEM-1024: ek 1568, ct 1568; X-Wing: pk 1216, ct 1120; SLH-DSA-SHA2-128s: pk 32, sig 7856. Verificar límites de header, cookies y almacenamiento.

## 12. Decisiones sobre ambigüedades

- El plan habla del "claim `pqs`": se implementa como **parámetro de header protegido** (§4), porque la firma cubre el payload.
- El plan no fija el contexto de ML-DSA: JOSE usa contexto vacío; `GRS1-MLDSA65` usa `"GRS1-MLDSA65"` como separación de dominios.
- La clave privada AKP es la semilla de 32 bytes (la expansión es determinista), no la clave expandida.
- `classic` no incluye KEM: el plan solo define KEM para `hybrid` y `pq`.
- La resolución de perfil por tenant y cliente es una función pura sobre una política inmutable; cargarla desde la base es trabajo del auth-server.

## 13. Vectores

- `mlkem.json`, `mldsa65.json`, `slhdsa.json`: KAT oficiales de NIST (ACVP), subconjunto fijo: ML-KEM-768/1024 (keyGen, encapsulation, decapsulation, 10 por parámetro), ML-DSA-65 (keyGen 10, firma determinista 10, verificación 12) y SLH-DSA-SHA2-128s (keyGen 10, verificación 10). La referencia Python los recalcula; SLH-DSA no tiene referencia independiente en Python y se toma verbatim de NIST.
- `xwing.json`: los tres vectores del apéndice C del draft-11 más derivados (rechazo implícito, largos inválidos).
- `ghe1.json`, `jws.json` (AKP y JWS híbrido), `grs1-mldsa65.json`: los genera la referencia.
- `spec/vectors/pq/cross/`: fixtures de interoperabilidad que escriben los tests de Node y de Java (un sobre GHE-1 y tokens híbridos de cada lado); cada lado verifica y abre los del otro. `auth-server.json` lo escribe el e2e `token-profiles` del servidor (`GUARDIAN_WRITE_CROSS=1`): access e ID token reales de un cliente `classic`, `hybrid` y `pq` con la JWKS que los verifica; lo cargan el core Node (`pq.server-tokens.test.ts`) y el core Java (`AuthServerTokensTest`).
- Procedencia, versiones y URLs: `spec/vectors/pq/SOURCES.md`.
