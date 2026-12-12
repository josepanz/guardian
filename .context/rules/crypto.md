# Regla: criptografía

## Principio

**No se inventan primitivas.** Los algoritmos propios de guardian son _construcciones_ sobre primitivas estándar y auditadas. La originalidad está en el diseño, no en la matemática. Si una necesidad parece pedir una primitiva nueva, se rediseña con las existentes o se abre una propuesta.

Primitivas permitidas: HKDF y HMAC con SHA-256, AES-256-GCM, ECDSA P-256 (ES256), Ed25519, Argon2id, CRC32 solo como chequeo de typos (nunca como control de seguridad) y, para PQC, ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) y X-Wing (X25519 + ML-KEM-768) con el combinador publicado.

## Convenciones comunes (spec/)

- `LP(x)` = longitud `uint16` big-endian + bytes UTF-8 de `x`. **Todo** `info`, AAD o mensaje a firmar se arma solo con LP. Prohibidas las concatenaciones con separadores (`|`, `:`), que son ambiguas.
- `b64u` = base64url sin padding. `b62` = `0-9A-Za-z`, big-endian, largo fijo, relleno con `0` a la izquierda.
- Comparación de MAC, hash o token **siempre en tiempo constante**: `crypto.timingSafeEqual` (Node), `MessageDigest.isEqual` (Java).
- Aleatoriedad solo de CSPRNG: `crypto.randomBytes` o `SecureRandom`. Prohibido `Math.random`, `java.util.Random` y semillas fijas fuera de vectores.

## Algoritmos (resumen normativo; el detalle va en spec/)

| Algoritmo | Qué resuelve                              | Reglas que no se rompen                                                                                                                                                                                                                     |
| --------- | ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **GKD-1** | Derivación jerárquica desde la master key | `PRK = HKDF-Extract(salt = SHA-256("guardian/gkd/1"), IKM = ROOT_v)`; la ROOT nunca se usa directo; `purpose` es una lista cerrada; segmentos `tipo:valor`; versiones `active`, `verify-only` y `retired`                                   |
| **GAK-1** | API key derivada y rotable                | `prefix_env_kid_secret_check`; modo derivado sin secreto en DB; modo importado con HMAC con clave (no SHA-256 pelado); validación de la más barata a la más cara; revocación con push SSE y caché positiva <= 60 s sin stale para revocadas |
| **GRS-1** | Firma de requests HTTP con anti-replay    | Canonical con LP; skew +-300 s; **primero se verifica la firma y después se consume el nonce** (`SET NX`, TTL 2 x skew); sin store de nonces responde 503                                                                                   |
| **GEE-1** | Cifrado en reposo                         | `KEK = SK("kek", v, ["ctx:<tabla>.<columna>"])`; AES-256-GCM, IV de 12 bytes aleatorio por cifrado; AAD con versión, contexto y `recordId`; blob `gee1.v.iv.ct`                                                                             |
| **GCT-1** | Token de captcha de un solo uso           | HMAC con clave derivada por sitio; canje único por `cid` en `captcha_redemption`; `ipH` con HMAC y fecha, nunca IP en claro                                                                                                                 |
| **GKB-1** | Key block con atributos ligados           | Header autenticado como AAD; `usage`, `mode` y `exportability` se **hacen cumplir** al desenvolver; KCV = `HMAC-SHA256(key, "gkb1-kcv")[0..6]`, nunca AES-ECB de ceros                                                                      |
| **SSS-1** | Shamir k-de-n para master key             | GF(256) byte a byte, checksum HMAC del secreto; shares impresos una sola vez                                                                                                                                                                |
| **GHE-1** | Envelope híbrido                          | KEM X-Wing (perfil `hybrid`) o ML-KEM-1024 (perfil `pq`), HKDF con `info = "ghe1"                                                                                                                                                           |     | LP(kemId) |     | LP(context)`, AES-256-GCM |

Los defectos que estas construcciones corrigen (salt vacío, una sola clave para AES y HKDF, derivación sin contexto, AES-GCM sin keyId ni AAD, `|` ambiguo) **no se reintroducen** bajo ningún pretexto de simplificación.

## Reglas de implementación

1. **Dominios separados:** una clave derivada sirve para un solo propósito. Reutilizar la misma clave para AES y para HKDF es un defecto.
2. **IV/nonce:** nunca reutilizar con la misma clave. IV fijo **solo** en vectores de prueba y marcado como tal; el código de producción no admite IV inyectado.
3. **Contraseñas:** Argon2id (m = 19 MiB, t = 2, p = 1), rehash transparente al cambiar parámetros; el usuario inexistente se compara contra un hash señuelo.
4. **Tokens:** ES256 por defecto, con `kid`; rechazar `alg: none` y confusión de algoritmos (el `alg` sale de la clave registrada, no del header).
5. **Higiene de claves:** `fill(0)` / `Arrays.fill` al terminar; en Java, `byte[]`/`char[]` y nunca `String`; `toString`/`toJSON` enmascaran; ningún secreto en logs, excepciones ni métricas.
6. **Auditoría:** generate, import, export, rotate y destroy de claves se registran en `audit-chain` con actor, KCV y motivo.
7. **`MasterKeyProvider`:** `env` solo para desarrollo, con warning; `pkcs11` declarado pero lanza `NotImplemented` con mensaje claro hasta la etapa HSM. No se implementa nada de pagos (PIN, DUKPT, ZPK, TR-31 de pagos).
8. **PQC:** el perfil por defecto es `classic`; `hybrid` para datos de larga vida; `pq` explícito. Las firmas ML-DSA no son deterministas por defecto: los vectores usan la variante determinista o verifican firmas dadas, nunca comparan bytes de una firma aleatoria.

## Qué hacer ante una duda criptográfica

Detenerse, no improvisar un esquema. Revisar con el agente `crypto-reviewer`, escribir la propuesta en `openspec/` y, si cambia un formato, seguir `spec-parity.md` y el skill `spec-vector-update`.
